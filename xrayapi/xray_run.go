package xrayapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	v2net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"

	// Register all Xray features, proxy protocols, transports and config loaders.
	_ "github.com/xtls/xray-core/main/distro/all"
)

// Create builds and starts an Xray instance from a JSON config.
// The caller is responsible for closing the returned instance when done.
func Create(nekoConfigContent []byte) (*core.Instance, error) {
	config, err := core.LoadConfig("json", bytes.NewReader(nekoConfigContent))
	if err != nil {
		return nil, errors.New("decode config: " + err.Error())
	}
	instance, err := core.New(config)
	if err != nil {
		return nil, errors.New("create instance: " + err.Error())
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return nil, errors.New("start instance: " + err.Error())
	}

	// 自动并在 Xray 核心内原生启动 Clash API REST 服务与 Web UI
	var rawCfg struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
		Experimental struct {
			ClashAPI struct {
				ExternalController    string `json:"external_controller"`
				ExternalUI            string `json:"external_ui"`
				ExternalUIDownloadURL string `json:"external_ui_download_url"`
				Secret                string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	_ = json.Unmarshal(nekoConfigContent, &rawCfg)

	var proxyTags []string
	for _, ob := range rawCfg.Outbounds {
		if ob.Tag != "direct" && ob.Tag != "block" && ob.Tag != "dns-out" {
			proxyTags = append(proxyTags, ob.Tag)
		}
	}

	addr := rawCfg.Experimental.ClashAPI.ExternalController
	if addr == "" {
		// 如果未配置 external_controller，说明该配置没有启用 Clash API（例如测速实例等），则不启动面板
		return instance, nil
	}
	uiPath := rawCfg.Experimental.ClashAPI.ExternalUI
	if uiPath == "" {
		uiPath = "ui"
	}
	downloadURL := rawCfg.Experimental.ClashAPI.ExternalUIDownloadURL
	if downloadURL == "" {
		downloadURL = "https://mirror.ghproxy.com/https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip"
	}

	go StartClashServer(instance, addr, uiPath, downloadURL, proxyTags)

	return instance, nil
}

// DialContext dials addr through the instance's dispatcher, i.e. through the
// configured proxy chain. A nil instance falls back to a direct dial.
func DialContext(instance *core.Instance, ctx context.Context, network, addr string) (net.Conn, error) {
	if instance == nil {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	dispatcher, ok := instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	if !ok || dispatcher == nil {
		return nil, errors.New("no dispatcher available")
	}
	dest, err := v2net.ParseDestination(network + ":" + addr)
	if err != nil {
		return nil, err
	}
	// The outbound handler requires the instance to be reachable from the context.
	ctx = core.WithContext(ctx, instance)
	link, err := dispatcher.Dispatch(ctx, dest)
	if err != nil {
		return nil, err
	}
	var readerOpt cnc.ConnectionOption
	if dest.Network == v2net.Network_TCP {
		readerOpt = cnc.ConnectionOutputMulti(link.Reader)
	} else {
		readerOpt = cnc.ConnectionOutputMultiUDP(link.Reader)
	}
	return cnc.NewConnection(cnc.ConnectionInputMulti(link.Writer), readerOpt), nil
}

// GetNekoStats reads a stats counter of the instance. When reset is true the
// counter is atomically swapped to zero (returning the previous value), so the
// caller can sample per-interval traffic. Returns an error when the counter is
// not registered yet (e.g. no traffic yet, or stats not enabled in the config).
func GetNekoStats(instance *core.Instance, name string, reset bool) (int64, error) {
	statsManager, ok := instance.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok || statsManager == nil {
		return 0, errors.New("no stats manager available")
	}
	counter := statsManager.GetCounter(name)
	if counter == nil {
		return 0, errors.New(name + " not found")
	}
	if reset {
		return counter.Set(0), nil // Set returns the previous value
	}
	return counter.Value(), nil
}

// CreateHttpClient returns an http.Client whose connections are routed through
// the given instance (proxy chain). A nil instance produces a direct client.
func CreateHttpClient(instance *core.Instance) *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			IdleConnTimeout:       30 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return DialContext(instance, ctx, network, addr)
			},
		},
	}
}
