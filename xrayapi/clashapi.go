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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	common_log "github.com/xtls/xray-core/common/log"
	v2net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
)

var (
	activeClashServerVal atomic.Pointer[ClashServer]
	clashMu              sync.Mutex
	upgrader             = websocket.Upgrader{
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
	Upload      atomic.Int64           `json:"upload"`
	Download    atomic.Int64           `json:"download"`
	Start       time.Time              `json:"start"`
	Chains      []string               `json:"chains"`
	Rule        string                 `json:"rule"`
	RulePayload string                 `json:"rulePayload"`
	closeFunc   func()
}

func (tc *TrackedConn) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]interface{}{
		"id":          tc.ID,
		"metadata":    tc.Metadata,
		"upload":      tc.Upload.Load(),
		"download":    tc.Download.Load(),
		"start":       tc.Start.Format(time.RFC3339),
		"chains":      tc.Chains,
		"rule":        tc.Rule,
		"rulePayload": tc.RulePayload,
	})
}

type ClashServer struct {
	server         *http.Server
	instance       *core.Instance
	addr           string
	uiPath         string
	secret         string
	selectedTagVal atomic.Pointer[string]
	mode           string
	proxyTags      []string
	proxyProtocols map[string]string
	rules          []ClashRule
	delayHistory   map[string]int32
	activeConns    map[string]*TrackedConn
	uploadTotal    atomic.Int64
	downloadTotal  atomic.Int64
	connMu         sync.RWMutex
	mu             sync.RWMutex
}

func StartClashServer(instance *core.Instance, addr string, uiPath string, downloadURL string, secret string, proxyTags []string, proxyProtocols map[string]string, rules []ClashRule) (*ClashServer, error) {
	clashMu.Lock()
	defer clashMu.Unlock()

	if prev := activeClashServerVal.Load(); prev != nil {
		prev.Close()
		activeClashServerVal.Store(nil)
	}

	if addr == "" {
		addr = "127.0.0.1:9090"
	}
	if uiPath == "" {
		uiPath = "ui"
	}

	cs := &ClashServer{
		instance:       instance,
		addr:           addr,
		uiPath:         uiPath,
		secret:         secret,
		mode:           "rule",
		proxyTags:      proxyTags,
		proxyProtocols: proxyProtocols,
		rules:          rules,
		delayHistory:   make(map[string]int32),
		activeConns:    make(map[string]*TrackedConn),
	}

	defaultTag := "auto"
	cs.selectedTagVal.Store(&defaultTag)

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
		cs.handleConnectionDetail(w, r)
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
		if r.Method == http.MethodDelete {
			globalLogHub.Clear()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		cs.handleLogs(w, r)
	})
	mux.HandleFunc("/providers/rules", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"providers": []interface{}{}})
	})
	mux.HandleFunc("/providers/proxies", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{"providers": map[string]interface{}{}})
	})

	server := &http.Server{Addr: addr, Handler: cs.corsAndAuthMiddleware(mux)}
	cs.server = server

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	fmt.Printf("[ClashAPI] Listening at http://%s\n", addr)
	go server.Serve(listener)

	activeClashServerVal.Store(cs)
	_ = globalLogHub.SetLogPath("neko.log")
	common_log.RegisterHandler(globalLogHub)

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
		_ = cs.server.Shutdown(ctx)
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
	if p := cs.selectedTagVal.Load(); p != nil {
		return *p
	}
	return "auto"
}

func (cs *ClashServer) SetSelectedTag(tag string) {
	cs.selectedTagVal.Store(&tag)
}

func (cs *ClashServer) corsAndAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		if cs.secret != "" && !strings.HasPrefix(r.URL.Path, "/ui") {
			token := r.URL.Query().Get("token")
			auth := r.Header.Get("Authorization")
			expectedBearer := "Bearer " + cs.secret
			if token != cs.secret && auth != expectedBearer && auth != cs.secret {
				w.WriteHeader(http.StatusUnauthorized)
				jsonResponse(w, map[string]string{"message": "Unauthorized"})
				return
			}
		}

		next.ServeHTTP(w, r)
	})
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
	jsonResponse(w, map[string]interface{}{"rules": cs.rules})
}

func (cs *ClashServer) getMemoryInUse() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	mem := m.StackInuse + m.HeapInuse + m.HeapIdle - m.HeapReleased
	if mem == 0 {
		mem = m.Alloc
	}
	return mem
}

func (cs *ClashServer) getMemoryStats() map[string]uint64 {
	return map[string]uint64{
		"inuse":   cs.getMemoryInUse(),
		"oslimit": 0,
	}
}

func (cs *ClashServer) handleMemory(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if err := c.WriteJSON(cs.getMemoryStats()); err != nil {
				return
			}
			time.Sleep(1 * time.Second)
		}
	} else {
		jsonResponse(w, cs.getMemoryStats())
	}
}

func (cs *ClashServer) RegisterConnection(ctx context.Context, dest v2net.Destination, tag string, closeFunc func()) (*TrackedConn, func()) {
	id := fmt.Sprintf("conn_%d_%d", time.Now().UnixNano(), atomic.AddUint64(&connIDCounter, 1))

	network := strings.ToLower(dest.Network.String())
	if network == "" || network == "unknown" {
		network = "tcp"
	}

	host := dest.Address.String()
	port := fmt.Sprintf("%d", dest.Port.Value())
	destIP := ""
	if dest.Address.Family().IsIP() {
		destIP = dest.Address.IP().String()
	}

	srcIP := "127.0.0.1"
	srcPort := "0"
	inboundType := "TCP"
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		if inbound.Tag != "" {
			inboundType = inbound.Tag
		}
		if inbound.Source.IsValid() {
			srcIP = inbound.Source.Address.String()
			srcPort = fmt.Sprintf("%d", inbound.Source.Port.Value())
		}
	}

	chains := []string{tag}
	if tag != "direct" && tag != "block" && tag != "reject" {
		if cs.GetSelectedTag() == "auto" {
			chains = []string{tag, "auto", "proxy"}
		} else {
			chains = []string{tag, "proxy"}
		}
	}

	metadata := map[string]interface{}{
		"network":         network,
		"type":            inboundType,
		"sourceIP":        srcIP,
		"destinationIP":   destIP,
		"sourcePort":      srcPort,
		"destinationPort": port,
		"host":            host,
		"dnsMode":         "normal",
		"processPath":     "",
	}

	tc := &TrackedConn{
		ID:          id,
		Metadata:    metadata,
		Start:       time.Now(),
		Chains:      chains,
		Rule:        "Match",
		RulePayload: "",
		closeFunc:   closeFunc,
	}

	cs.connMu.Lock()
	cs.activeConns[id] = tc
	cs.connMu.Unlock()

	unregister := func() {
		cs.connMu.Lock()
		delete(cs.activeConns, id)
		cs.connMu.Unlock()
	}

	return tc, unregister
}

func (cs *ClashServer) handleConnections(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		cs.connMu.Lock()
		conns := make([]*TrackedConn, 0, len(cs.activeConns))
		for _, c := range cs.activeConns {
			conns = append(conns, c)
		}
		cs.activeConns = make(map[string]*TrackedConn)
		cs.connMu.Unlock()

		for _, c := range conns {
			if c.closeFunc != nil {
				c.closeFunc()
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	getSnapshot := func() map[string]interface{} {
		cs.connMu.RLock()
		conns := make([]*TrackedConn, 0, len(cs.activeConns))
		for _, c := range cs.activeConns {
			conns = append(conns, c)
		}
		cs.connMu.RUnlock()

		return map[string]interface{}{
			"downloadTotal": cs.downloadTotal.Load(),
			"uploadTotal":   cs.uploadTotal.Load(),
			"memory":        cs.getMemoryInUse(),
			"connections":   conns,
		}
	}

	if websocket.IsWebSocketUpgrade(r) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()

		interval := 1000
		if intervalStr := r.URL.Query().Get("interval"); intervalStr != "" {
			if t, err := strconv.Atoi(intervalStr); err == nil && t > 0 {
				interval = t
			}
		}

		for {
			if err := c.WriteJSON(getSnapshot()); err != nil {
				return
			}
			time.Sleep(time.Duration(interval) * time.Millisecond)
		}
	} else {
		jsonResponse(w, getSnapshot())
	}
}

func (cs *ClashServer) handleConnectionDetail(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/connections/")
	id := strings.Trim(path, "/")
	if r.Method == http.MethodDelete && id != "" {
		cs.connMu.Lock()
		conn, ok := cs.activeConns[id]
		if ok {
			delete(cs.activeConns, id)
		}
		cs.connMu.Unlock()
		if ok && conn != nil && conn.closeFunc != nil {
			conn.closeFunc()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (cs *ClashServer) handleProxies(w http.ResponseWriter, r *http.Request) {
	cs.mu.RLock()
	allTags := append([]string{}, cs.proxyTags...)
	cs.mu.RUnlock()
	currentTag := cs.GetSelectedTag()

	proxies := make(map[string]interface{})
	proxies["proxy"] = map[string]interface{}{
		"name": "proxy", "type": "Selector", "now": currentTag, "all": append([]string{"auto"}, allTags...), "udp": true, "history": []interface{}{},
	}

	bestAutoTag := ""
	var lowestAutoDelay int32 = 999999
	for _, tag := range allTags {
		if d, ok := cs.delayHistory[tag]; ok && d > 0 && d < lowestAutoDelay {
			lowestAutoDelay = d
			bestAutoTag = tag
		}
	}
	if bestAutoTag == "" && len(allTags) > 0 {
		bestAutoTag = allTags[0]
	}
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
		proxies[tag] = map[string]interface{}{"name": tag, "type": cs.detectProxyType(tag), "udp": true, "history": h}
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
	pType := cs.detectProxyType(name)
	if name == "proxy" || name == "GLOBAL" {
		pType = "Selector"
	} else if name == "auto" {
		pType = "URLTest"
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
	jsonResponse(w, map[string]interface{}{"name": name, "type": "Selector", "now": cs.GetSelectedTag(), "all": cs.proxyTags})
}

func (cs *ClashServer) handleGroupDelay(w http.ResponseWriter, r *http.Request) {
	cs.mu.RLock()
	tags := append([]string{}, cs.proxyTags...)
	cs.mu.RUnlock()

	result := make(map[string]int32)
	var resMu sync.Mutex
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup

	for _, tag := range tags {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			d := cs.performDelayTest(t)
			if d > 0 {
				resMu.Lock()
				result[t] = d
				cs.mu.Lock()
				cs.delayHistory[t] = d
				cs.mu.Unlock()
				resMu.Unlock()
			}
		}(tag)
	}
	wg.Wait()
	jsonResponse(w, result)
}

func (cs *ClashServer) handleDelay(w http.ResponseWriter, r *http.Request, name string) {
	d := cs.performDelayTest(name)
	if d > 0 {
		cs.mu.Lock()
		cs.delayHistory[name] = d
		cs.mu.Unlock()
		jsonResponse(w, map[string]int32{"delay": d})
	} else {
		w.WriteHeader(http.StatusGatewayTimeout)
	}
}

func (cs *ClashServer) performDelayTest(name string) int32 {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
				return DialOutboundContext(cs.instance, ctx, name, n, a)
			},
		},
	}
	start := time.Now()
	resp, err := client.Get("https://www.gstatic.com/generate_204")
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return int32(time.Since(start).Milliseconds())
}

func (cs *ClashServer) handleTraffic(w http.ResponseWriter, r *http.Request) {
	uploadTotal := cs.uploadTotal.Load()
	downloadTotal := cs.downloadTotal.Load()

	if websocket.IsWebSocketUpgrade(r) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			newUp := cs.uploadTotal.Load()
			newDown := cs.downloadTotal.Load()
			upDiff := newUp - uploadTotal
			downDiff := newDown - downloadTotal
			if upDiff < 0 {
				upDiff = 0
			}
			if downDiff < 0 {
				downDiff = 0
			}
			uploadTotal = newUp
			downloadTotal = newDown

			if err := c.WriteJSON(map[string]int64{"up": upDiff, "down": downDiff}); err != nil {
				return
			}
			time.Sleep(1 * time.Second)
		}
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Transfer-Encoding", "chunked")
		flusher, ok := w.(http.Flusher)
		if !ok {
			jsonResponse(w, map[string]int64{"up": 0, "down": 0})
			return
		}
		for {
			newUp := cs.uploadTotal.Load()
			newDown := cs.downloadTotal.Load()
			upDiff := newUp - uploadTotal
			downDiff := newDown - downloadTotal
			if upDiff < 0 {
				upDiff = 0
			}
			if downDiff < 0 {
				downDiff = 0
			}
			uploadTotal = newUp
			downloadTotal = newDown

			data, _ := json.Marshal(map[string]int64{"up": upDiff, "down": downDiff})
			w.Write(append(data, '\n'))
			flusher.Flush()
			time.Sleep(1 * time.Second)
		}
	}
}

func (cs *ClashServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	ch, unsubscribe := globalLogHub.Subscribe()
	defer unsubscribe()

	if websocket.IsWebSocketUpgrade(r) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for entry := range ch {
			if err := c.WriteJSON(entry); err != nil {
				return
			}
		}
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Transfer-Encoding", "chunked")
		flusher, ok := w.(http.Flusher)
		if !ok {
			return
		}
		for entry := range ch {
			data, _ := json.Marshal(entry)
			w.Write(append(data, '\n'))
			flusher.Flush()
		}
	}
}

func (cs *ClashServer) checkAndDownloadUI(downloadURL string) {
	uiIndex := filepath.Join(cs.uiPath, "index.html")
	if _, err := os.Stat(uiIndex); err == nil {
		return
	}
	_ = os.MkdirAll(cs.uiPath, 0755)
	zipPath := filepath.Join(cs.uiPath, "ui.zip")
	resp, err := http.Get(downloadURL)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	out, err := os.Create(zipPath)
	if err != nil {
		return
	}
	_, _ = io.Copy(out, resp.Body)
	_ = out.Close()

	_ = unzip(zipPath, cs.uiPath)
	_ = os.Remove(zipPath)
}

func unzip(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()

	for _, f := range r.File {
		name := f.Name
		parts := strings.Split(name, "/")
		if len(parts) > 1 {
			name = strings.Join(parts[1:], "/")
		}
		if name == "" {
			continue
		}
		fpath := filepath.Join(dest, name)
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(fpath, os.ModePerm)
			continue
		}
		if err = os.MkdirAll(filepath.Dir(fpath), os.ModePerm); err != nil {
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
		outFile.Close()
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

type TrackedReader struct {
	reader       buf.Reader
	connUpload   *atomic.Int64
	serverUpload *atomic.Int64
	onClose      func()
}

func (r *TrackedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.reader.ReadMultiBuffer()
	if !mb.IsEmpty() {
		n := int64(mb.Len())
		r.connUpload.Add(n)
		r.serverUpload.Add(n)
	}
	if err != nil && r.onClose != nil {
		r.onClose()
	}
	return mb, err
}

func (r *TrackedReader) Interrupt() {
	if r.onClose != nil {
		r.onClose()
	}
	if c, ok := r.reader.(common.Interruptible); ok {
		c.Interrupt()
	}
}

type TrackedWriter struct {
	writer         buf.Writer
	connDownload   *atomic.Int64
	serverDownload *atomic.Int64
	onClose        func()
}

func (w *TrackedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if !mb.IsEmpty() {
		n := int64(mb.Len())
		w.connDownload.Add(n)
		w.serverDownload.Add(n)
	}
	err := w.writer.WriteMultiBuffer(mb)
	if err != nil && w.onClose != nil {
		w.onClose()
	}
	return err
}

func (w *TrackedWriter) Close() error {
	if w.onClose != nil {
		w.onClose()
	}
	if c, ok := w.writer.(common.Closable); ok {
		return c.Close()
	}
	return nil
}

func WrapTrackedLink(ctx context.Context, link *transport.Link, dest v2net.Destination, tag string) *transport.Link {
	cs := GetActiveClashServer()
	if cs == nil {
		return link
	}

	inst := core.FromContext(ctx)
	if inst != cs.instance {
		return link
	}

	var closeOnce sync.Once
	var unregisterFunc func()

	closeConn := func() {
		closeOnce.Do(func() {
			if unregisterFunc != nil {
				unregisterFunc()
			}
		})
	}

	closeAction := func() {
		closeConn()
		if c, ok := link.Writer.(common.Closable); ok {
			_ = c.Close()
		}
		if c, ok := link.Reader.(common.Interruptible); ok {
			c.Interrupt()
		}
	}

	conn, unreg := cs.RegisterConnection(ctx, dest, tag, closeAction)
	unregisterFunc = unreg

	return &transport.Link{
		Reader: &TrackedReader{
			reader:       link.Reader,
			connUpload:   &conn.Upload,
			serverUpload: &cs.uploadTotal,
			onClose:      closeConn,
		},
		Writer: &TrackedWriter{
			writer:         link.Writer,
			connDownload:   &conn.Download,
			serverDownload: &cs.downloadTotal,
			onClose:        closeConn,
		},
	}
}

func (cs *ClashServer) TriggerStartupAutoSelect() {
	tags := cs.proxyTags
	if len(tags) == 0 {
		return
	}
	bestTag := ""
	var lowestDelay int32 = 999999
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, tag := range tags {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			d := cs.performDelayTest(t)
			if d > 0 {
				mu.Lock()
				cs.delayHistory[t] = d
				if d < lowestDelay {
					lowestDelay = d
					bestTag = t
				}
				mu.Unlock()
			}
		}(tag)
	}
	wg.Wait()
	if bestTag != "" {
		cs.SetSelectedTag(bestTag)
		fmt.Printf("[ClashAPI] Selected fastest: %s (%dms)\n", bestTag, lowestDelay)
	}
}

func (cs *ClashServer) detectProxyType(tag string) string {
	if cs.proxyProtocols != nil {
		if p, ok := cs.proxyProtocols[tag]; ok && p != "" {
			switch strings.ToLower(p) {
			case "vless":
				return "VLESS"
			case "vmess":
				return "VMess"
			case "shadowsocks":
				return "Shadowsocks"
			case "hysteria", "hysteria2", "hy2":
				return "Hysteria2"
			case "trojan":
				return "Trojan"
			case "wireguard":
				return "WireGuard"
			case "socks":
				return "Socks5"
			case "http":
				return "HTTP"
			default:
				return strings.ToUpper(p)
			}
		}
	}
	l := strings.ToLower(tag)
	if strings.Contains(l, "vmess") {
		return "VMess"
	}
	if strings.Contains(l, "ss") || strings.Contains(l, "shadowsocks") {
		return "Shadowsocks"
	}
	if strings.Contains(l, "hysteria") || strings.Contains(l, "hy2") {
		return "Hysteria2"
	}
	if strings.Contains(l, "trojan") {
		return "Trojan"
	}
	return "VLESS"
}

func jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func init() {
	core.OnInstanceClose = func(instance *core.Instance) {
		clashMu.Lock()
		defer clashMu.Unlock()
		cs := activeClashServerVal.Load()
		if cs != nil && cs.instance == instance {
			core.WrapTrackedLink = nil
			core.GetManualSelectorTag = nil
			cs.Close()
			activeClashServerVal.Store(nil)
			globalLogHub.Close()
		}
	}
}

func GetActiveClashServer() *ClashServer {
	return activeClashServerVal.Load()
}

func (cs *ClashServer) GetConnectionsJSON() string {
	cs.connMu.RLock()
	conns := make([]*TrackedConn, 0, len(cs.activeConns))
	for _, c := range cs.activeConns {
		conns = append(conns, c)
	}
	cs.connMu.RUnlock()

	data, err := json.Marshal(conns)
	if err != nil {
		return "[]"
	}
	return string(data)
}

type LogEntry struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

type LogHub struct {
	mu          sync.RWMutex
	subscribers map[chan LogEntry]bool
	recentLogs  []LogEntry
	file        *os.File
	logPath     string
}

var globalLogHub = &LogHub{
	subscribers: make(map[chan LogEntry]bool),
	recentLogs:  make([]LogEntry, 0, 200),
}

func (h *LogHub) SetLogPath(path string) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.file != nil {
		_ = h.file.Close()
		h.file = nil
	}
	h.logPath = path
	if path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		h.file = f
	}
	return nil
}

func (h *LogHub) Handle(msg common_log.Message) {
	h.mu.Lock()
	defer h.mu.Unlock()

	s := "info"
	severity := common_log.Severity_Info
	msgStr := ""

	if gm, ok := msg.(*common_log.GeneralMessage); ok {
		severity = gm.Severity
		switch gm.Severity {
		case common_log.Severity_Debug:
			s = "debug"
		case common_log.Severity_Info:
			s = "info"
		case common_log.Severity_Warning:
			s = "warning"
		case common_log.Severity_Error:
			s = "error"
		}
		if gm.Content != nil {
			msgStr = fmt.Sprint(gm.Content)
		} else {
			msgStr = msg.String()
		}
	} else {
		msgStr = msg.String()
	}

	entry := LogEntry{Type: s, Payload: msgStr}

	if len(h.recentLogs) >= 200 {
		h.recentLogs = h.recentLogs[1:]
	}
	h.recentLogs = append(h.recentLogs, entry)

	for ch := range h.subscribers {
		select {
		case ch <- entry:
		default:
		}
	}

	formattedLine := fmt.Sprintf("%s [%s] %s\n", time.Now().Format("2006/01/02 15:04:05"), severity, msgStr)
	fmt.Fprint(os.Stderr, formattedLine)
	if h.file != nil {
		fmt.Fprint(h.file, formattedLine)
	}
}

func (h *LogHub) Subscribe() (chan LogEntry, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := make(chan LogEntry, 300)
	h.subscribers[ch] = true

	// Push recent logs to new subscriber
	for _, entry := range h.recentLogs {
		select {
		case ch <- entry:
		default:
		}
	}

	return ch, func() {
		h.mu.Lock()
		delete(h.subscribers, ch)
		h.mu.Unlock()
	}
}

func (h *LogHub) Clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recentLogs = make([]LogEntry, 0, 200)
	if h.file != nil {
		_ = h.file.Truncate(0)
		_, _ = h.file.Seek(0, io.SeekStart)
	}
}

func (h *LogHub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.file != nil {
		_ = h.file.Close()
		h.file = nil
	}
}

func (cs *ClashServer) GetUploadTotal() int64 {
	return cs.uploadTotal.Load()
}

func (cs *ClashServer) GetDownloadTotal() int64 {
	return cs.downloadTotal.Load()
}
