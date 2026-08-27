package xrayapi

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	connIDCounter uint64
)

type ClashRule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

type TrackedConn struct {
	ID          string                 `json:"id"`
	Metadata    map[string]interface{} `json:"metadata"`
	Upload      int64                  `json:"upload"`
	Download    int64                  `json:"download"`
	Start       time.Time              `json:"start"`
	Chains      []string               `json:"chains"`
	Rule        string                 `json:"rule"`
	RulePayload string                 `json:"rulePayload"`
}

type ClashServer struct {
	server       *http.Server
	instance     *core.Instance
	addr         string
	uiPath       string
	selectedTag  string
	mode         string
	proxyTags    []string
	rules        []ClashRule
	delayHistory map[string]int32
	activeConns  map[string]*TrackedConn
	connMu       sync.RWMutex
	mu           sync.RWMutex
}

func StartClashServer(instance *core.Instance, addr string, uiPath string, downloadURL string, proxyTags []string, rules []ClashRule) (*ClashServer, error) {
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
		mode:         "rule",
		proxyTags:    proxyTags,
		rules:        rules,
		delayHistory: make(map[string]int32),
		activeConns:  make(map[string]*TrackedConn),
	}

	if len(proxyTags) > 0 {
		cs.selectedTag = proxyTags[0]
	}

	go cs.checkAndDownloadUI(downloadURL)

	mux := http.NewServeMux()

	// 1. 静态 Web 面板 (Yacd / MetaCubeX Dash)
	uiDir, _ := filepath.Abs(uiPath)
	fileServer := http.FileServer(http.Dir(uiDir))
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/ui")
		if r.URL.Path == "" || r.URL.Path == "/" {
			r.URL.Path = "/index.html"
		}
		fileServer.ServeHTTP(w, r)
	})

	// 2. 基础配置与元数据接口 (100% 对齐 sing-box)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			jsonResponse(w, map[string]string{"hello": "xray-core/nekoray"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{
			"version": "xray-core/nekoray",
			"meta":    true,
			"premium": true,
		})
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		cs.handleConfigs(w, r)
	})
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		cs.handleRules(w, r)
	})
	mux.HandleFunc("/providers/rules", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"providers": []interface{}{}})
	})
	mux.HandleFunc("/memory", func(w http.ResponseWriter, r *http.Request) {
		cs.handleMemory(w, r)
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		cs.handleConnections(w, r)
	})
	mux.HandleFunc("/connections/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	// 3. 节点与分组接口 (/proxies & /group)
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		cs.handleProxies(w, r)
	})
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, r *http.Request) {
		cs.handleProxyDetail(w, r)
	})
	mux.HandleFunc("/group", func(w http.ResponseWriter, r *http.Request) {
		cs.handleGroups(w, r)
	})
	mux.HandleFunc("/group/", func(w http.ResponseWriter, r *http.Request) {
		cs.handleGroupDetail(w, r)
	})
	mux.HandleFunc("/providers/proxies", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"providers": map[string]interface{}{}})
	})

	// 4. 其它辅助接口
	mux.HandleFunc("/cache", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{})
	})
	mux.HandleFunc("/script", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{})
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{})
	})
	mux.HandleFunc("/dns/query", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"Status": 0})
	})

	// 5. 实时流量与日志流接口
	mux.HandleFunc("/traffic", func(w http.ResponseWriter, r *http.Request) {
		cs.handleTraffic(w, r)
	})
	mux.HandleFunc("/logs", func(w http.ResponseWriter, r *http.Request) {
		cs.handleLogs(w, r)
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

	// 启动 2 秒后自动在后台触发 auto select，选择并切换到最快最稳的代理节点
	go func() {
		time.Sleep(2 * time.Second)
		cs.TriggerStartupAutoSelect()
	}()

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

func (cs *ClashServer) GetMode() string {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.mode
}

func (cs *ClashServer) SetMode(mode string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.mode = mode
	fmt.Printf("[ClashAPI] Switched mode to: %s\n", mode)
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
	fmt.Printf("[ClashAPI] Switched node to: %s\n", tag)
}

func (cs *ClashServer) handleConfigs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPatch || r.Method == http.MethodPut {
		var req struct {
			Mode     string `json:"mode"`
			LogLevel string `json:"log-level"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.Mode != "" {
			cs.SetMode(req.Mode)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	mode := cs.GetMode()
	if mode == "" {
		mode = "rule"
	}

	jsonResponse(w, map[string]interface{}{
		"port":         1080,
		"socks-port":   1080,
		"redir-port":   0,
		"tproxy-port":  0,
		"mixed-port":   1080,
		"allow-lan":    true,
		"bind-address": "*",
		"mode":         mode,
		"mode-list":    []string{"rule", "global", "direct"},
		"log-level":    "info",
		"ipv6":         true,
		"sniffing":     true,
		"tun":          map[string]interface{}{"enable": false},
	})
}

func (cs *ClashServer) handleRules(w http.ResponseWriter, r *http.Request) {
	cs.mu.RLock()
	rules := cs.rules
	cs.mu.RUnlock()

	jsonResponse(w, map[string]interface{}{
		"rules": rules,
	})
}

func (cs *ClashServer) handleMemory(w http.ResponseWriter, r *http.Request) {
	sendMem := func(c *websocket.Conn) error {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		inuse := m.Alloc
		return c.WriteJSON(map[string]uint64{
			"inuse":   inuse,
			"oslimit": 0,
		})
	}

	if websocket.IsWebSocketUpgrade(r) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()

		if err := sendMem(c); err != nil {
			return
		}

		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				if err := sendMem(c); err != nil {
					return
				}
			case <-r.Context().Done():
				return
			}
		}
	} else {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		jsonResponse(w, map[string]uint64{
			"inuse":   m.Alloc,
			"oslimit": 0,
		})
	}
}

func (cs *ClashServer) RegisterConnection(network, addr, rule, proxyTag string) (string, func(up, down int64)) {
	id := fmt.Sprintf("conn_%d_%d", time.Now().UnixNano(), atomic.AddUint64(&connIDCounter, 1))
	host, port, _ := net.SplitHostPort(addr)
	if host == "" {
		host = addr
	}
	if port == "" {
		port = "80"
	}

	tc := &TrackedConn{
		ID: id,
		Metadata: map[string]interface{}{
			"network":         strings.ToUpper(network),
			"type":            "TCP",
			"sourceIP":        "127.0.0.1",
			"destinationIP":   host,
			"sourcePort":      "1080",
			"destinationPort": port,
			"host":            host,
			"dnsMode":         "normal",
			"processPath":     "",
		},
		Upload:      0,
		Download:    0,
		Start:       time.Now(),
		Chains:      []string{proxyTag},
		Rule:        rule,
		RulePayload: "",
	}

	cs.connMu.Lock()
	cs.activeConns[id] = tc
	cs.connMu.Unlock()

	updateFunc := func(up, down int64) {
		cs.connMu.Lock()
		if conn, ok := cs.activeConns[id]; ok {
			conn.Upload += up
			conn.Download += down
		}
		cs.connMu.Unlock()
	}

	return id, updateFunc
}

func (cs *ClashServer) UnregisterConnection(id string) {
	cs.connMu.Lock()
	delete(cs.activeConns, id)
	cs.connMu.Unlock()
}

func (cs *ClashServer) handleConnections(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		cs.connMu.Lock()
		cs.activeConns = make(map[string]*TrackedConn)
		cs.connMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}

	getSnapshot := func() map[string]interface{} {
		tag := cs.GetSelectedTag()
		if tag == "" {
			tag = "proxy"
		}
		upTotal, _ := GetNekoStats(cs.instance, "outbound>>>"+tag+">>>traffic>>>uplink", false)
		downTotal, _ := GetNekoStats(cs.instance, "outbound>>>"+tag+">>>traffic>>>downlink", false)

		cs.connMu.RLock()
		conns := make([]*TrackedConn, 0, len(cs.activeConns))
		for _, c := range cs.activeConns {
			conns = append(conns, c)
		}
		cs.connMu.RUnlock()

		var m runtime.MemStats
		runtime.ReadMemStats(&m)

		return map[string]interface{}{
			"downloadTotal": downTotal,
			"uploadTotal":   upTotal,
			"memory":        m.Alloc,
			"connections":   conns,
		}
	}

	if websocket.IsWebSocketUpgrade(r) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()

		_ = c.WriteJSON(getSnapshot())

		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				if err := c.WriteJSON(getSnapshot()); err != nil {
					return
				}
			case <-r.Context().Done():
				return
			}
		}
	} else {
		jsonResponse(w, getSnapshot())
	}
}

func detectProxyType(tag string) string {
	lower := strings.ToLower(tag)
	if strings.Contains(lower, "vmess") || strings.Contains(lower, "vms") {
		return "VMess"
	}
	if strings.Contains(lower, "ss") || strings.Contains(lower, "shadowsocks") {
		return "Shadowsocks"
	}
	if strings.Contains(lower, "hysteria") || strings.Contains(lower, "hyt") || strings.Contains(lower, "hy2") {
		return "Hysteria2"
	}
	if strings.Contains(lower, "trojan") {
		return "Trojan"
	}
	return "VLESS"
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

	// 1. "proxy" Selector
	proxies["proxy"] = map[string]interface{}{
		"name":    "proxy",
		"type":    "Selector",
		"now":     currentTag,
		"all":     append([]string{"auto"}, allTags...),
		"udp":     true,
		"history": []interface{}{},
	}

	// 2. "auto" URLTest
	proxies["auto"] = map[string]interface{}{
		"name":    "auto",
		"type":    "URLTest",
		"now":     currentTag,
		"all":     allTags,
		"udp":     true,
		"history": []interface{}{},
	}

	// 3. "GLOBAL" Fallback
	globalAll := append([]string{"proxy"}, allTags...)
	globalAll = append(globalAll, "auto")
	proxies["GLOBAL"] = map[string]interface{}{
		"name":    "GLOBAL",
		"type":    "Fallback",
		"now":     "proxy",
		"all":     globalAll,
		"udp":     true,
		"history": []interface{}{},
	}

	// 4. Detail Nodes
	cs.mu.RLock()
	for _, tag := range allTags {
		history := []map[string]interface{}{}
		if delay, ok := cs.delayHistory[tag]; ok {
			history = append(history, map[string]interface{}{"time": time.Now().Format(time.RFC3339), "delay": delay})
		}
		proxies[tag] = map[string]interface{}{
			"name":    tag,
			"type":    detectProxyType(tag),
			"udp":     true,
			"history": history,
		}
	}
	cs.mu.RUnlock()

	jsonResponse(w, map[string]interface{}{"proxies": proxies})
}

func (cs *ClashServer) handleProxyDetail(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/proxies/")
	parts := strings.Split(path, "/")
	name := parts[0]

	if r.Method == http.MethodPut && (name == "proxy" || name == "GLOBAL" || name == "auto") {
		var req struct{ Name string `json:"name"` }
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.Name != "" {
			if req.Name != "proxy" && req.Name != "auto" {
				cs.SetSelectedTag(req.Name)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	if len(parts) > 1 && parts[1] == "delay" {
		cs.handleDelay(w, r, name)
		return
	}

	pType := "VLESS"
	if name == "proxy" || name == "GLOBAL" {
		pType = "Selector"
	} else if name == "auto" {
		pType = "URLTest"
	} else {
		pType = detectProxyType(name)
	}

	jsonResponse(w, map[string]interface{}{"name": name, "type": pType, "now": cs.GetSelectedTag()})
}

func (cs *ClashServer) handleGroups(w http.ResponseWriter, r *http.Request) {
	cs.handleProxies(w, r)
}

func (cs *ClashServer) handleGroupDetail(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/group/")
	parts := strings.Split(path, "/")
	name := parts[0]

	if len(parts) > 1 && parts[1] == "delay" {
		cs.handleGroupDelay(w, r)
		return
	}

	jsonResponse(w, map[string]interface{}{
		"name": name,
		"type": "Selector",
		"now":  cs.GetSelectedTag(),
		"all":  cs.proxyTags,
	})
}

func (cs *ClashServer) handleGroupDelay(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	testURL := query.Get("url")
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	timeoutMs, _ := strconv.Atoi(query.Get("timeout"))
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}

	cs.mu.RLock()
	tags := append([]string{}, cs.proxyTags...)
	cs.mu.RUnlock()

	result := make(map[string]int32)
	var resMu sync.Mutex

	semaphore := make(chan struct{}, 10)
	var wg sync.WaitGroup

	for _, tag := range tags {
		wg.Add(1)
		go func(nodeTag string) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			client := &http.Client{
				Timeout: time.Duration(timeoutMs) * time.Millisecond,
				Transport: &http.Transport{
					TLSHandshakeTimeout:   4 * time.Second,
					ResponseHeaderTimeout: 5 * time.Second,
					IdleConnTimeout:       10 * time.Second,
					DisableKeepAlives:     true,
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						return DialOutboundContext(cs.instance, ctx, nodeTag, network, addr)
					},
				},
			}

			start := time.Now()
			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutMs)*time.Millisecond)
			defer cancel()

			req, err := http.NewRequestWithContext(ctx, "GET", testURL, nil)
			if err != nil {
				return
			}

			resp, err := client.Do(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()

			delay := int32(time.Since(start).Milliseconds())
			if delay <= 0 {
				delay = 1
			}

			resMu.Lock()
			result[nodeTag] = delay
			cs.mu.Lock()
			cs.delayHistory[nodeTag] = delay
			cs.mu.Unlock()
			resMu.Unlock()
		}(tag)
	}

	wg.Wait()
	jsonResponse(w, result)
}

func (cs *ClashServer) handleDelay(w http.ResponseWriter, r *http.Request, name string) {
	query := r.URL.Query()
	testURL := query.Get("url")
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	timeoutMs, _ := strconv.Atoi(query.Get("timeout"))
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}

	client := &http.Client{
		Timeout: time.Duration(timeoutMs) * time.Millisecond,
		Transport: &http.Transport{
			TLSHandshakeTimeout:   4 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
			IdleConnTimeout:       10 * time.Second,
			DisableKeepAlives:     true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return DialOutboundContext(cs.instance, ctx, name, network, addr)
			},
		},
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", testURL, nil)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		jsonResponse(w, map[string]string{"message": err.Error()})
		return
	}

	resp, err := client.Do(req)
	if err != nil {
		w.WriteHeader(http.StatusGatewayTimeout)
		jsonResponse(w, map[string]string{"message": err.Error()})
		return
	}
	_ = resp.Body.Close()

	delay := int32(time.Since(start).Milliseconds())
	if delay <= 0 {
		delay = 1
	}

	cs.mu.Lock()
	cs.delayHistory[name] = delay
	cs.mu.Unlock()

	jsonResponse(w, map[string]int32{"delay": delay})
}

func (cs *ClashServer) handleTraffic(w http.ResponseWriter, r *http.Request) {
	sendTraffic := func(c *websocket.Conn) error {
		tag := cs.GetSelectedTag()
		if tag == "" {
			tag = "proxy"
		}
		up, _ := GetNekoStats(cs.instance, "outbound>>>"+tag+">>>traffic>>>uplink", true)
		down, _ := GetNekoStats(cs.instance, "outbound>>>"+tag+">>>traffic>>>downlink", true)
		return c.WriteJSON(map[string]int64{"up": up, "down": down})
	}

	if websocket.IsWebSocketUpgrade(r) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()

		if err := sendTraffic(c); err != nil {
			return
		}

		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				if err := sendTraffic(c); err != nil {
					return
				}
			case <-r.Context().Done():
				return
			}
		}
	} else {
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
}

func (cs *ClashServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()

		_ = c.WriteJSON(map[string]string{
			"type":    "info",
			"payload": fmt.Sprintf("[Xray] Core initialized, %d proxy outbounds and %d rules loaded", len(cs.proxyTags), len(cs.rules)),
		})

		var lastPos int64 = 0
		if info, err := os.Stat("neko.log"); err == nil {
			if info.Size() > 4096 {
				lastPos = info.Size() - 4096
			}
		}

		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				file, err := os.Open("neko.log")
				if err == nil {
					file.Seek(lastPos, io.SeekStart)
					scanner := bufio.NewScanner(file)
					for scanner.Scan() {
						line := scanner.Text()
						if strings.TrimSpace(line) != "" {
							logType := "info"
							if strings.Contains(line, "[Warning]") {
								logType = "warning"
							} else if strings.Contains(line, "[Error]") {
								logType = "error"
							} else if strings.Contains(line, "[Debug]") {
								logType = "debug"
							}
							_ = c.WriteJSON(map[string]string{
								"type":    logType,
								"payload": line,
							})
						}
					}
					lastPos, _ = file.Seek(0, io.SeekCurrent)
					file.Close()
				}
			case <-r.Context().Done():
				return
			}
		}
	} else {
		jsonResponse(w, map[string]string{
			"type":    "info",
			"payload": "Please connect via WebSocket (ws://) to stream real-time logs",
		})
	}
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
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type CountedConn struct {
	net.Conn
	id         string
	updateFunc func(up, down int64)
}

func (c *CountedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.updateFunc(0, int64(n))
	}
	return n, err
}

func (c *CountedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.updateFunc(int64(n), 0)
	}
	return n, err
}

func (c *CountedConn) Close() error {
	if activeClashServer != nil {
		activeClashServer.UnregisterConnection(c.id)
	}
	return c.Conn.Close()
}

func WrapTrackedConn(conn net.Conn, network, addr, rule, tag string) net.Conn {
	if activeClashServer == nil {
		return conn
	}
	if tag == "" {
		tag = activeClashServer.GetSelectedTag()
	}
	id, updateFunc := activeClashServer.RegisterConnection(network, addr, rule, tag)
	return &CountedConn{
		Conn:       conn,
		id:         id,
		updateFunc: updateFunc,
	}
}

func (cs *ClashServer) TriggerStartupAutoSelect() {
	tags := cs.proxyTags
	if len(tags) == 0 {
		return
	}

	fmt.Printf("[ClashAPI] Triggering background URLTest startup auto-select for %d nodes...\n", len(tags))
	semaphore := make(chan struct{}, 10)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bestTag := ""
	var lowestDelay int32 = 999999

	for _, tag := range tags {
		wg.Add(1)
		go func(nodeTag string) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			client := &http.Client{
				Timeout: 3 * time.Second,
				Transport: &http.Transport{
					TLSHandshakeTimeout:   2 * time.Second,
					ResponseHeaderTimeout: 3 * time.Second,
					DisableKeepAlives:     true,
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						return DialOutboundContext(cs.instance, ctx, nodeTag, network, addr)
					},
				},
			}

			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			req, err := http.NewRequestWithContext(ctx, "GET", "https://www.gstatic.com/generate_204", nil)
			if err != nil {
				return
			}

			resp, err := client.Do(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()

			delay := int32(time.Since(start).Milliseconds())
			if delay <= 0 {
				delay = 1
			}

			mu.Lock()
			cs.delayHistory[nodeTag] = delay
			if delay < lowestDelay {
				lowestDelay = delay
				bestTag = nodeTag
			}
			mu.Unlock()
		}(tag)
	}
	wg.Wait()

	if bestTag != "" {
		cs.SetSelectedTag(bestTag)
		fmt.Printf("[ClashAPI] Startup auto-select chose fastest node: %s (%dms)\n", bestTag, lowestDelay)
	}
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
