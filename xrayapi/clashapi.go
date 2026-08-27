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
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/core"
)

var (
	activeClashServer *ClashServer
	clashMu           sync.Mutex
)

type ClashServer struct {
	server      *http.Server
	instance    *core.Instance
	addr        string
	uiPath      string
	selectedTag string
	proxyTags   []string
	mu          sync.RWMutex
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
		instance:  instance,
		addr:      addr,
		uiPath:    uiPath,
		proxyTags: proxyTags,
	}

	if len(proxyTags) > 0 {
		cs.selectedTag = proxyTags[0]
	}

	// 自动检查并下载 UI 资源（如 Yacd / MetaCubeX Dash）
	go cs.checkAndDownloadUI(downloadURL)

	mux := http.NewServeMux()

	// 1. 静态 Web 面板 (Yacd / Dash)
	uiDir, _ := filepath.Abs(uiPath)
	fileServer := http.FileServer(http.Dir(uiDir))
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/ui")
		if r.URL.Path == "" || r.URL.Path == "/" {
			r.URL.Path = "/index.html"
		}
		fileServer.ServeHTTP(w, r)
	})

	// 2. Clash REST API 握手接口
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"version": "xray-core/nekoray",
			"premium": "false",
		})
	})

	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"port":        1080,
			"socks-port":  1080,
			"mode":        "rule",
			"allow-lan":   true,
			"log-level":   "info",
			"sniffing":    true,
		})
	})

	// 3. 节点列表接口 (/proxies)
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		cs.handleProxies(w, r)
	})

	// 4. 单节点和切节点接口 (/proxies/*)
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, r *http.Request) {
		cs.handleProxyDetail(w, r)
	})

	// 5. 实时流量统计 (/traffic)
	mux.HandleFunc("/traffic", func(w http.ResponseWriter, r *http.Request) {
		cs.handleTraffic(w, r)
	})

	server := &http.Server{
		Addr:    addr,
		Handler: corsMiddleware(mux),
	}
	cs.server = server

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Printf("[ClashAPI] Listen error on %s: %v\n", addr, err)
		return nil, err
	}

	fmt.Printf("[ClashAPI] RESTful API listening at http://%s (Web UI at http://%s/ui/)\n", addr, addr)

	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			fmt.Printf("[ClashAPI] Server error: %v\n", err)
		}
	}()

	activeClashServer = cs
	return cs, nil
}

func (cs *ClashServer) Close() {
	if cs.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = cs.server.Shutdown(ctx)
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
	fmt.Printf("[ClashAPI] Switched active node to: %s\n", tag)
}

func (cs *ClashServer) handleProxies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// 构建 GLOBAL Selector 节点组
	allTags := cs.collectProxyTags()
	currentTag := cs.GetSelectedTag()
	if currentTag == "" && len(allTags) > 0 {
		currentTag = allTags[0]
		cs.SetSelectedTag(currentTag)
	}

	proxies := make(map[string]interface{})

	// GLOBAL Selector
	globalGroup := map[string]interface{}{
		"name": "GLOBAL",
		"type": "Selector",
		"now":  currentTag,
		"all":  allTags,
	}
	proxies["GLOBAL"] = globalGroup

	// 各代理节点详情
	for _, tag := range allTags {
		proxies[tag] = map[string]interface{}{
			"name": tag,
			"type": "Vless", // 泛指代理类型
			"udp":  true,
			"history": []map[string]interface{}{
				{"delay": 50},
			},
		}
	}

	// Direct & Block
	proxies["DIRECT"] = map[string]interface{}{"name": "DIRECT", "type": "Direct"}
	proxies["REJECT"] = map[string]interface{}{"name": "REJECT", "type": "Reject"}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"proxies": proxies,
	})
}

func (cs *ClashServer) handleProxyDetail(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/proxies/")

	if r.Method == http.MethodPut {
		// 切节点操作：PUT /proxies/GLOBAL {"name": "target_tag"}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.Name != "" {
			cs.SetSelectedTag(req.Name)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if path == "GLOBAL" {
		currentTag := cs.GetSelectedTag()
		allTags := cs.collectProxyTags()
		json.NewEncoder(w).Encode(map[string]interface{}{
			"name": "GLOBAL",
			"type": "Selector",
			"now":  currentTag,
			"all":  allTags,
		})
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"name": path,
		"type": "Vless",
		"udp":  true,
	})
}

func (cs *ClashServer) handleTraffic(w http.ResponseWriter, r *http.Request) {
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
		case <-r.Context().Done():
			return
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
		}
	}
}

func (cs *ClashServer) collectProxyTags() []string {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.proxyTags
}

// 自动检查并下载 Web UI 资源（参考 sing-box 逻辑）
func (cs *ClashServer) checkAndDownloadUI(downloadURL string) {
	if cs.uiPath == "" {
		return
	}

	entries, err := os.ReadDir(cs.uiPath)
	if err == nil && len(entries) > 0 {
		return // 已存在面板资源，无需重复下载
	}

	_ = os.MkdirAll(cs.uiPath, 0755)

	if downloadURL == "" {
		downloadURL = "https://mirror.ghproxy.com/https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip"
	}

	fmt.Printf("[ClashAPI] UI folder empty, downloading Yacd Web UI from %s ...\n", downloadURL)

	client := CreateHttpClient(cs.instance)
	resp, err := client.Get(downloadURL)
	if err != nil {
		// 备用直连尝试
		resp, err = http.Get("https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip")
		if err != nil {
			fmt.Printf("[ClashAPI] Download UI failed: %v\n", err)
			return
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		fmt.Printf("[ClashAPI] Download UI HTTP error: %s\n", resp.Status)
		return
	}

	// 写入临时 zip 文件并解压
	tmpZip := filepath.Join(os.TempDir(), "yacd-ui.zip")
	out, err := os.Create(tmpZip)
	if err != nil {
		return
	}
	_, err = io.Copy(out, resp.Body)
	out.Close()
	defer os.Remove(tmpZip)

	if err := unzipToDir(tmpZip, cs.uiPath); err != nil {
		fmt.Printf("[ClashAPI] Unzip UI failed: %v\n", err)
	} else {
		fmt.Printf("[ClashAPI] Web UI successfully installed to %s!\n", cs.uiPath)
	}
}

func unzipToDir(zipFile, destDir string) error {
	r, err := zip.OpenReader(zipFile)
	if err != nil {
		return err
	}
	defer r.Close()

	// 检查 zip 内是否包含单级根目录
	var rootPrefix string
	if len(r.File) > 0 {
		parts := strings.Split(r.File[0].Name, "/")
		if len(parts) > 1 {
			rootPrefix = parts[0] + "/"
		}
	}

	for _, f := range r.File {
		name := f.Name
		if rootPrefix != "" && strings.HasPrefix(name, rootPrefix) {
			name = strings.TrimPrefix(name, rootPrefix)
		}
		if name == "" {
			continue
		}

		fpath := filepath.Join(destDir, name)
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(fpath, os.ModePerm)
			continue
		}

		if err := os.MkdirAll(filepath.Dir(fpath), os.ModePerm); err != nil {
			return err
		}

		outFile, err := os.OpenFile(fpath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
		if err != nil {
			return err
		}

		rc, err := f.Open()
		if err != nil {
			outFile.Close()
			return err
		}

		_, err = io.Copy(outFile, rc)
		rc.Close()
		outFile.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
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
