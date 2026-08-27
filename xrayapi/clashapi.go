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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common/buf"
	v2net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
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
	uploadTotal  int64
	downloadTotal int64
	uploadTemp    int64
	downloadTemp  int64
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

	cs.selectedTag = "auto"

	go cs.checkAndDownloadUI(downloadURL)

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			jsonResponse(w, map[string]string{"hello": "xray-core/nekoray"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/ui")
		if r.URL.Path == "" || r.URL.Path == "/" {
			r.URL.Path = "/index.html"
		}
		uiDir, _ := filepath.Abs(uiPath)
		http.FileServer(http.Dir(uiDir)).ServeHTTP(w, r)
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"version": "xray-core/nekoray", "meta": true, "premium": true})
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		cs.handleConfigs(w, r)
	})
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		cs.handleRules(w, r)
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
	mux.HandleFunc("/traffic", func(w http.ResponseWriter, r *http.Request) {
		cs.handleTraffic(w, r)
	})
	mux.HandleFunc("/logs", func(w http.ResponseWriter, r *http.Request) {
		cs.handleLogs(w, r)
	})
	mux.HandleFunc("/providers/rules", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"providers": []interface{}{}})
	})
	mux.HandleFunc("/providers/proxies", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"providers": map[string]interface{}{}})
	})

	server := &http.Server{Addr: addr, Handler: corsMiddleware(mux)}
	cs.server = server

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	fmt.Printf("[ClashAPI] Listening at http://%s\n", addr)
	go server.Serve(listener)

	activeClashServer = cs
	core.WrapTrackedLink = WrapTrackedLink
	core.GetManualSelectorTag = func() string {
		return cs.GetSelectedTag()
	}

	go func() {
		time.Sleep(2 * time.Second)
		cs.TriggerStartupAutoSelect()
	}()

	return cs, nil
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
}

func (cs *ClashServer) handleConfigs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPatch || r.Method == http.MethodPut {
		var req struct{ Mode string `json:"mode"` }
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.Mode != "" {
			cs.SetMode(req.Mode)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	jsonResponse(w, map[string]interface{}{
		"port": 1080, "socks-port": 1080, "mixed-port": 1080,
		"allow-lan": true, "bind-address": "*", "mode": cs.GetMode(),
		"mode-list": []string{"rule", "global", "direct"},
		"log-level": "info", "ipv6": true, "tun": map[string]interface{}{"enable": false},
	})
}

func (cs *ClashServer) handleRules(w http.ResponseWriter, r *http.Request) {
	cs.mu.RLock()
	rules := cs.rules
	cs.mu.RUnlock()
	jsonResponse(w, map[string]interface{}{"rules": rules})
}

func (cs *ClashServer) handleMemory(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		c, _ := upgrader.Upgrade(w, r, nil)
		defer c.Close()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if err := c.WriteJSON(map[string]uint64{"inuse": m.Alloc, "oslimit": 0}); err != nil {
				return
			}
			select {
			case <-ticker.C:
			case <-r.Context().Done():
				return
			}
		}
	} else {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		jsonResponse(w, map[string]uint64{"inuse": m.Alloc, "oslimit": 0})
	}
}

func (cs *ClashServer) RegisterConnection(network, addr, rule, proxyTag string) (string, func(up, down int64)) {
	id := fmt.Sprintf("conn_%d_%d", time.Now().UnixNano(), atomic.AddUint64(&connIDCounter, 1))
	host, port, _ := net.SplitHostPort(addr)
	if host == "" { host = addr }
	if port == "" { port = "80" }
	tc := &TrackedConn{
		ID: id,
		Metadata: map[string]interface{}{
			"network": strings.ToUpper(network), "type": "TCP", "sourceIP": "127.0.0.1",
			"destinationIP": host, "sourcePort": "1080", "destinationPort": port,
			"host": host, "dnsMode": "normal",
		},
		Upload: 0, Download: 0, Start: time.Now(), Chains: []string{proxyTag}, Rule: rule,
	}
	cs.connMu.Lock()
	cs.activeConns[id] = tc
	cs.connMu.Unlock()
	return id, func(up, down int64) {
		cs.connMu.Lock()
		if conn, ok := cs.activeConns[id]; ok {
			conn.Upload += up
			conn.Download += down
		}
		cs.connMu.Unlock()
		atomic.AddInt64(&cs.uploadTotal, up)
		atomic.AddInt64(&cs.downloadTotal, down)
		atomic.AddInt64(&cs.uploadTemp, up)
		atomic.AddInt64(&cs.downloadTemp, down)
	}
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
		cs.connMu.RLock()
		conns := make([]*TrackedConn, 0, len(cs.activeConns))
		for _, c := range cs.activeConns { conns = append(conns, c) }
		cs.connMu.RUnlock()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return map[string]interface{}{
			"downloadTotal": atomic.LoadInt64(&cs.downloadTotal),
			"uploadTotal":   atomic.LoadInt64(&cs.uploadTotal),
			"memory":        m.Alloc,
			"connections":   conns,
		}
	}
	if websocket.IsWebSocketUpgrade(r) {
		c, _ := upgrader.Upgrade(w, r, nil)
		defer c.Close()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			if err := c.WriteJSON(getSnapshot()); err != nil { return }
			select {
			case <-ticker.C:
			case <-r.Context().Done():
				return
			}
		}
	} else {
		jsonResponse(w, getSnapshot())
	}
}

func (cs *ClashServer) handleProxies(w http.ResponseWriter, r *http.Request) {
	cs.mu.RLock()
	allTags := append([]string{}, cs.proxyTags...)
	currentTag := cs.selectedTag
	cs.mu.RUnlock()
	proxies := make(map[string]interface{})
	proxies["proxy"] = map[string]interface{}{
		"name": "proxy", "type": "Selector", "now": currentTag, "all": append([]string{"auto"}, allTags...), "udp": true, "history": []interface{}{},
	}
	bestAutoTag := ""; var lowestAutoDelay int32 = 999999
	for _, tag := range allTags {
		if d, ok := cs.delayHistory[tag]; ok && d > 0 && d < lowestAutoDelay {
			lowestAutoDelay = d; bestAutoTag = tag
		}
	}
	if bestAutoTag == "" && len(allTags) > 0 { bestAutoTag = allTags[0] }
	autoHistory := []map[string]interface{}{}
	if lowestAutoDelay < 999999 {
		autoHistory = append(autoHistory, map[string]interface{}{"time": time.Now().Format(time.RFC3339), "delay": lowestAutoDelay})
	}
	proxies["auto"] = map[string]interface{}{
		"name": "auto", "type": "URLTest", "now": bestAutoTag, "all": allTags, "udp": true, "history": autoHistory,
	}
	globalAll := append([]string{"proxy", "auto"}, allTags...)
	proxies["GLOBAL"] = map[string]interface{}{
		"name": "GLOBAL", "type": "Fallback", "now": "proxy", "all": globalAll, "udp": true, "history": []interface{}{},
	}
	cs.mu.RLock()
	for _, tag := range allTags {
		h := []map[string]interface{}{}
		if d, ok := cs.delayHistory[tag]; ok {
			h = append(h, map[string]interface{}{"time": time.Now().Format(time.RFC3339), "delay": d})
		}
		proxies[tag] = map[string]interface{}{"name": tag, "type": detectProxyType(tag), "udp": true, "history": h}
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
			if req.Name != "proxy" && req.Name != "auto" { cs.SetSelectedTag(req.Name) }
			w.WriteHeader(http.StatusNoContent); return
		}
	}
	if len(parts) > 1 && parts[1] == "delay" {
		cs.handleDelay(w, r, name); return
	}
	pType := detectProxyType(name)
	if name == "proxy" || name == "GLOBAL" { pType = "Selector" } else if name == "auto" { pType = "URLTest" }
	jsonResponse(w, map[string]interface{}{"name": name, "type": pType, "now": cs.GetSelectedTag()})
}

func (cs *ClashServer) handleGroups(w http.ResponseWriter, r *http.Request) { cs.handleProxies(w, r) }
func (cs *ClashServer) handleGroupDetail(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/group/")
	parts := strings.Split(path, "/")
	name := parts[0]
	if len(parts) > 1 && parts[1] == "delay" { cs.handleGroupDelay(w, r); return }
	jsonResponse(w, map[string]interface{}{"name": name, "type": "Selector", "now": cs.GetSelectedTag(), "all": cs.proxyTags})
}

func (cs *ClashServer) handleGroupDelay(w http.ResponseWriter, r *http.Request) {
	cs.mu.RLock(); tags := append([]string{}, cs.proxyTags...); cs.mu.RUnlock()
	result := make(map[string]int32); var resMu sync.Mutex; sem := make(chan struct{}, 10); var wg sync.WaitGroup
	for _, tag := range tags {
		wg.Add(1)
		go func(t string) {
			defer wg.Done(); sem <- struct{}{}; defer func() { <-sem }()
			d := cs.performDelayTest(t)
			if d > 0 { resMu.Lock(); result[t] = d; cs.mu.Lock(); cs.delayHistory[t] = d; cs.mu.Unlock(); resMu.Unlock() }
		}(tag)
	}
	wg.Wait(); jsonResponse(w, result)
}

func (cs *ClashServer) handleDelay(w http.ResponseWriter, r *http.Request, name string) {
	d := cs.performDelayTest(name)
	if d > 0 { cs.mu.Lock(); cs.delayHistory[name] = d; cs.mu.Unlock(); jsonResponse(w, map[string]int32{"delay": d})
	} else { w.WriteHeader(http.StatusGatewayTimeout) }
}

func (cs *ClashServer) performDelayTest(name string) int32 {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) { return DialOutboundContext(cs.instance, ctx, name, n, a) }}}
	start := time.Now()
	resp, err := client.Get("https://www.gstatic.com/generate_204")
	if err != nil { return 0 }
	resp.Body.Close()
	return int32(time.Since(start).Milliseconds())
}

func (cs *ClashServer) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		c, _ := upgrader.Upgrade(w, r, nil)
		defer c.Close()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			up := atomic.SwapInt64(&cs.uploadTemp, 0); down := atomic.SwapInt64(&cs.downloadTemp, 0)
			if err := c.WriteJSON(map[string]int64{"up": up, "down": down}); err != nil { return }
			select { case <-ticker.C: case <-r.Context().Done(): return }
		}
	}
}

func (cs *ClashServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		c, _ := upgrader.Upgrade(w, r, nil)
		defer c.Close()
		var lastPos int64 = 0
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			file, err := os.Open("neko.log")
			if err == nil {
				file.Seek(lastPos, io.SeekStart); scanner := bufio.NewScanner(file)
				for scanner.Scan() {
					line := scanner.Text()
					if line != "" { _ = c.WriteJSON(map[string]string{"type": "info", "payload": line}) }
				}
				lastPos, _ = file.Seek(0, io.SeekCurrent); file.Close()
			}
			select { case <-ticker.C: case <-r.Context().Done(): return }
		}
	}
}

func (cs *ClashServer) checkAndDownloadUI(downloadURL string) {
	if _, err := os.Stat(cs.uiPath); err == nil { return }
	resp, _ := http.Get(downloadURL)
	if resp != nil && resp.StatusCode == 200 {
		defer resp.Body.Close(); tmpZip := filepath.Join(os.TempDir(), "ui.zip"); f, _ := os.Create(tmpZip); io.Copy(f, resp.Body); f.Close()
		unzipToDir(tmpZip, cs.uiPath); os.Remove(tmpZip)
	}
}

func unzipToDir(zipFile, destDir string) error {
	r, _ := zip.OpenReader(zipFile); defer r.Close(); root := ""
	if len(r.File) > 0 { root = strings.Split(r.File[0].Name, "/")[0] + "/" }
	for _, f := range r.File {
		name := strings.TrimPrefix(f.Name, root)
		if name == "" { continue }
		path := filepath.Join(destDir, name)
		if f.FileInfo().IsDir() { os.MkdirAll(path, os.ModePerm); continue }
		os.MkdirAll(filepath.Dir(path), os.ModePerm); dst, _ := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode()); src, _ := f.Open(); io.Copy(dst, src); dst.Close(); src.Close()
	}
	return nil
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*"); w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS"); w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == "OPTIONS" { w.WriteHeader(http.StatusOK); return }
		next.ServeHTTP(w, r)
	})
}

type TrackedReader struct { buf.Reader; updateFunc func(up, down int64) }
func (r *TrackedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if err == nil && !mb.IsEmpty() { r.updateFunc(0, int64(mb.Len())) }
	return mb, err
}
type TrackedWriter struct { buf.Writer; updateFunc func(up, down int64) }
func (w *TrackedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if !mb.IsEmpty() { w.updateFunc(int64(mb.Len()), 0) }
	return w.Writer.WriteMultiBuffer(mb)
}
func WrapTrackedLink(ctx context.Context, link *transport.Link, dest v2net.Destination, tag string) *transport.Link {
	if activeClashServer == nil { return link }
	id, updateFunc := activeClashServer.RegisterConnection("TCP", dest.String(), "Match", tag)
	return &transport.Link{
		Reader: &TrackedReader{Reader: link.Reader, updateFunc: func(up, down int64) {
			if up == -1 && down == -1 { activeClashServer.UnregisterConnection(id); return }
			updateFunc(up, down)
		}},
		Writer: &TrackedWriter{Writer: link.Writer, updateFunc: updateFunc},
	}
}

func (cs *ClashServer) TriggerStartupAutoSelect() {
	tags := cs.proxyTags; if len(tags) == 0 { return }
	bestTag := ""; var lowestDelay int32 = 999999; sem := make(chan struct{}, 10); var wg sync.WaitGroup; var mu sync.Mutex
	for _, tag := range tags {
		wg.Add(1); go func(t string) {
			defer wg.Done(); sem <- struct{}{}; defer func() { <-sem }()
			d := cs.performDelayTest(t)
			if d > 0 { mu.Lock(); cs.delayHistory[t] = d; if d < lowestDelay { lowestDelay = d; bestTag = t }; mu.Unlock() }
		}(tag)
	}
	wg.Wait()
	if bestTag != "" { cs.SetSelectedTag(bestTag); fmt.Printf("[ClashAPI] Selected fastest: %s (%dms)\n", bestTag, lowestDelay) }
}

func detectProxyType(tag string) string {
	l := strings.ToLower(tag)
	if strings.Contains(l, "vmess") { return "VMess" }
	if strings.Contains(l, "ss") { return "Shadowsocks" }
	if strings.Contains(l, "hysteria") || strings.Contains(l, "hy2") { return "Hysteria2" }
	if strings.Contains(l, "trojan") { return "Trojan" }
	return "VLESS"
}

func jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(data)
}

func init() {
	core.OnInstanceClose = func() {
		core.WrapTrackedLink = nil; core.GetManualSelectorTag = nil
		clashMu.Lock(); defer clashMu.Unlock()
		if activeClashServer != nil { activeClashServer.Close(); activeClashServer = nil }
	}
}
