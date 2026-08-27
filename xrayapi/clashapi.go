package xrayapi

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/core"
)

var (
	activeClashServer *ClashServer
	clashMu           sync.Mutex
	upgrader          = websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}
)

type ClashServer struct {
	server       *http.Server
	instance     *core.Instance
	addr         string
	uiPath       string
	selectedTag  string
	proxyTags    []string
	delayHistory map[string]int32
	mu           sync.RWMutex
}

func StartClashServer(instance *core.Instance, addr string, uiPath string, downloadURL string, proxyTags []string) (*ClashServer, error) {
	clashMu.Lock()
	defer clashMu.Unlock()

	if activeClashServer != nil {
		activeClashServer.Close()
		activeClashServer = nil
	}

	if addr == "" {
		addr = "127.0.0.1:9090"
	}
	if uiPath == "" {
		uiPath = "ui"
	}

	cs := &ClashServer{
		instance:     instance,
		addr:         addr,
		uiPath:       uiPath,
		proxyTags:    proxyTags,
		delayHistory: make(map[string]int32),
	}

	if len(proxyTags) > 0 {
		cs.selectedTag = proxyTags[0]
	}

	go cs.checkAndDownloadUI(downloadURL)

	mux := http.NewServeMux()

	// 1. 静态 Web 面板
	uiDir, _ := filepath.Abs(uiPath)
	fileServer := http.FileServer(http.Dir(uiDir))
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/ui")
		if r.URL.Path == "" || r.URL.Path == "/" {
			r.URL.Path = "/index.html"
		}
		fileServer.ServeHTTP(w, r)
	})

	// 2. 基础接口
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]string{"version": "xray-core/nekoray", "premium": "false"})
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"port": 1080, "socks-port": 1080, "mode": "rule", "allow-lan": true})
	})
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"rules": []string{}})
	})
	mux.HandleFunc("/providers/rules", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"providers": map[string]interface{}{}})
	})
	mux.HandleFunc("/memory", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"inuse": 0, "os": 0})
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"connections": []string{}, "downloadTotal": 0, "uploadTotal": 0})
	})

	// 3. 节点管理
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		cs.handleProxies(w, r)
	})
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, r *http.Request) {
		cs.handleProxyDetail(w, r)
	})
	mux.HandleFunc("/providers/proxies", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"providers": map[string]interface{}{}})
	})

	// 4. 实时统计 (WebSocket 支持)
	mux.HandleFunc("/traffic", func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			cs.handleTrafficWS(w, r)
		} else {
			cs.handleTrafficHTTP(w, r)
		}
	})
	mux.HandleFunc("/logs", func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			cs.handleLogsWS(w, r)
		} else {
			cs.handleLogsHTTP(w, r)
		}
	})

	server := &http.Server{
		Addr:    addr,
		Handler: corsMiddleware(mux),
	}
	cs.server = server

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}

	fmt.Printf("[ClashAPI] Listening at http://%s (Web UI: http://%s/ui/)\n", addr, addr)
	go server.Serve(listener)

	activeClashServer = cs
	return cs, nil
}

func jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func (cs *ClashServer) Close() {
	if cs.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cs.server.Shutdown(ctx)
	}
}

func (cs *ClashServer) GetSelectedTag() string {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.selectedTag
}

func (cs *ClashServer) SetSelectedTag(tag string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.selectedTag = tag
	fmt.Printf("[ClashAPI] Switched to: %s\n", tag)
}

func (cs *ClashServer) handleProxies(w http.ResponseWriter, r *http.Request) {
	cs.mu.RLock()
	allTags := append([]string{}, cs.proxyTags...)
	currentTag := cs.selectedTag
	cs.mu.RUnlock()

	if currentTag == "" && len(allTags) > 0 {
		currentTag = allTags[0]
		cs.SetSelectedTag(currentTag)
	}

	proxies := make(map[string]interface{})
	proxies["GLOBAL"] = map[string]interface{}{
		"name": "GLOBAL",
		"type": "Selector",
		"now":  currentTag,
		"all":  allTags,
	}

	cs.mu.RLock()
	for _, tag := range allTags {
		history := []map[string]interface{}{}
		if delay, ok := cs.delayHistory[tag]; ok {
			history = append(history, map[string]interface{}{"time": time.Now().Format(time.RFC3339), "delay": delay})
		}
		proxies[tag] = map[string]interface{}{
			"name":    tag,
			"type":    "Vless",
			"udp":     true,
			"history": history,
		}
	}
	cs.mu.RUnlock()

	proxies["DIRECT"] = map[string]interface{}{"name": "DIRECT", "type": "Direct"}
	proxies["REJECT"] = map[string]interface{}{"name": "REJECT", "type": "Reject"}

	jsonResponse(w, map[string]interface{}{"proxies": proxies})
}

func (cs *ClashServer) handleProxyDetail(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/proxies/")
	parts := strings.Split(path, "/")
	name := parts[0]

	// 1. 切换节点: PUT /proxies/GLOBAL {"name": "..."}
	if r.Method == http.MethodPut && name == "GLOBAL" {
		var req struct{ Name string `json:"name"` }
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
			cs.SetSelectedTag(req.Name)
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	// 2. 测速: GET /proxies/{name}/delay?url=...&timeout=...
	if len(parts) > 1 && parts[1] == "delay" {
		cs.handleDelay(w, r, name)
		return
	}

	// 3. 节点详情
	jsonResponse(w, map[string]interface{}{"name": name, "type": "Vless", "now": cs.GetSelectedTag()})
}

func (cs *ClashServer) handleDelay(w http.ResponseWriter, r *http.Request, name string) {
	query := r.URL.Query()
	testURL := query.Get("url")
	timeoutMs, _ := strconv.Atoi(query.Get("timeout"))
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}

	// 简单实现：使用路由到指定节点的客户端测速
	// 对于完美的单节点测速，需要 Xray Routing 支持根据 Tag 路由。
	// 这里目前作为 Clash 占位返回快速成功或统一走当前连接。
	// 为满足面板交互，我们进行一次基础连通性测试并存入 history。

	httpClient := CreateHttpClient(cs.instance)
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "GET", testURL, nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		w.WriteHeader(http.StatusGatewayTimeout)
		jsonResponse(w, map[string]string{"message": err.Error()})
		return
	}
	resp.Body.Close()
	delay := int32(time.Since(start).Milliseconds())

	cs.mu.Lock()
	cs.delayHistory[name] = delay
	cs.mu.Unlock()

	jsonResponse(w, map[string]int32{"delay": delay})
}

func (cs *ClashServer) handleTrafficWS(w http.ResponseWriter, r *http.Request) {
	c, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer c.Close()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			tag := cs.GetSelectedTag()
			if tag == "" {
				tag = "proxy"
			}
			up, _ := GetNekoStats(cs.instance, "outbound>>>"+tag+">>>traffic>>>uplink", true)
			down, _ := GetNekoStats(cs.instance, "outbound>>>"+tag+">>>traffic>>>downlink", true)
			if err := c.WriteJSON(map[string]int64{"up": up, "down": down}); err != nil {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}

func (cs *ClashServer) handleTrafficHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Transfer-Encoding", "chunked")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported!", http.StatusInternalServerError)
		return
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			tag := cs.GetSelectedTag()
			if tag == "" {
				tag = "proxy"
			}
			up, _ := GetNekoStats(cs.instance, "outbound>>>"+tag+">>>traffic>>>uplink", true)
			down, _ := GetNekoStats(cs.instance, "outbound>>>"+tag+">>>traffic>>>downlink", true)
			data, _ := json.Marshal(map[string]int64{
				"up":   up,
				"down": down,
			})
			fmt.Fprintf(w, "%s\n", data)
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}


func (cs *ClashServer) handleLogsWS(w http.ResponseWriter, r *http.Request) {
	c, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer c.Close()

	c.WriteJSON(map[string]string{"type": "info", "payload": "Connected to Xray-core log stream"})
	for {
		if _, _, err := c.ReadMessage(); err != nil {
			break
		}
	}
}

func (cs *ClashServer) handleLogsHTTP(w http.ResponseWriter, r *http.Request) {
	jsonResponse(w, map[string]string{"type": "info", "payload": "HTTP log stream not implemented"})
}

func (cs *ClashServer) checkAndDownloadUI(downloadURL string) {
	if _, err := os.Stat(cs.uiPath); err == nil {
		return
	}
	_ = os.MkdirAll(cs.uiPath, 0755)
	if downloadURL == "" {
		downloadURL = "https://mirror.ghproxy.com/https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip"
	}
	fmt.Printf("[ClashAPI] Downloading UI: %s\n", downloadURL)
	resp, err := CreateHttpClient(cs.instance).Get(downloadURL)
	if err != nil {
		resp, err = http.Get(downloadURL)
	}
	if err != nil || resp.StatusCode != 200 {
		return
	}
	defer resp.Body.Close()
	tmpZip := filepath.Join(os.TempDir(), "ui.zip")
	f, _ := os.Create(tmpZip)
	io.Copy(f, resp.Body)
	f.Close()
	unzipToDir(tmpZip, cs.uiPath)
	os.Remove(tmpZip)
	fmt.Printf("[ClashAPI] UI installed to %s\n", cs.uiPath)
}

func unzipToDir(zipFile, destDir string) error {
	r, err := zip.OpenReader(zipFile)
	if err != nil {
		return err
	}
	defer r.Close()
	var root string
	if len(r.File) > 0 {
		root = strings.Split(r.File[0].Name, "/")[0] + "/"
	}
	for _, f := range r.File {
		name := strings.TrimPrefix(f.Name, root)
		if name == "" {
			continue
		}
		path := filepath.Join(destDir, name)
		if f.FileInfo().IsDir() {
			os.MkdirAll(path, os.ModePerm)
			continue
		}
		os.MkdirAll(filepath.Dir(path), os.ModePerm)
		dst, _ := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
		src, _ := f.Open()
		io.Copy(dst, src)
		dst.Close()
		src.Close()
	}
	return nil
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func init() {
	core.OnInstanceClose = func() {
		clashMu.Lock()
		defer clashMu.Unlock()
		if activeClashServer != nil {
			activeClashServer.Close()
			activeClashServer = nil
		}
	}
}
