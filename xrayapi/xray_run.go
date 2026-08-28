package xrayapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	v2net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"

	// Register all Xray features, proxy protocols, transports and config loaders.
	_ "github.com/xtls/xray-core/main/distro/all"
)

// Create builds and starts an Xray instance from a JSON config.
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
		Routing struct {
			Rules []struct {
				Type        string   `json:"type"`
				Domain      []string `json:"domain"`
				IP          []string `json:"ip"`
				Port        string   `json:"port"`
				Network     string   `json:"network"`
				Protocol    []string `json:"protocol"`
				OutboundTag string   `json:"outboundTag"`
				BalancerTag string   `json:"balancerTag"`
			} `json:"rules"`
		} `json:"routing"`
		Observatory struct {
			SubjectSelector []string `json:"subjectSelector"`
		} `json:"observatory"`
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
	if len(rawCfg.Observatory.SubjectSelector) > 0 {
		proxyTags = rawCfg.Observatory.SubjectSelector
	} else {
		for _, ob := range rawCfg.Outbounds {
			if ob.Tag != "direct" && ob.Tag != "block" && ob.Tag != "dns-out" && !strings.HasSuffix(ob.Tag, "_relay") {
				proxyTags = append(proxyTags, ob.Tag)
			}
		}
	}

	var rules []ClashRule
	for _, r := range rawCfg.Routing.Rules {
		target := r.OutboundTag
		if target == "" {
			target = r.BalancerTag
		}
		if target == "" {
			target = "proxy"
		}
		if target == "block" {
			target = "reject"
		}

		if len(r.Domain) == 0 && len(r.IP) == 0 && r.Network != "" {
			// 默认 / Match 兜底规则 (对齐 sing-box default/Match 规则)
			rules = append(rules, ClashRule{Type: "Match", Payload: "", Proxy: target})
			continue
		}

		for _, d := range r.Domain {
			rules = append(rules, ClashRule{Type: "Domain", Payload: d, Proxy: target})
		}
		for _, ip := range r.IP {
			rules = append(rules, ClashRule{Type: "IPCIDR", Payload: ip, Proxy: target})
		}
	}

	addr := rawCfg.Experimental.ClashAPI.ExternalController
	if addr == "" {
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

	proxyProtocols := make(map[string]string)
	for _, ob := range rawCfg.Outbounds {
		if ob.Tag != "" && ob.Protocol != "" {
			proxyProtocols[ob.Tag] = ob.Protocol
		}
	}

	secret := rawCfg.Experimental.ClashAPI.Secret
	go StartClashServer(instance, addr, uiPath, downloadURL, secret, proxyTags, proxyProtocols, rules)

	return instance, nil
}

// DialContext dials addr through the instance's dispatcher, i.e. through the configured proxy chain.
func DialContext(instance *core.Instance, ctx context.Context, network, addr string) (net.Conn, error) {
	return DialOutboundContext(instance, ctx, "", network, addr)
}

// DialOutboundContext dials directly through a specific outbound handler by forced tag.
func DialOutboundContext(instance *core.Instance, ctx context.Context, tag string, network, addr string) (net.Conn, error) {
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
	ctx = core.WithContext(ctx, instance)
	if tag != "" {
		ctx = session.SetForcedOutboundTagToContext(ctx, tag)
	}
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

// GetNekoStats reads a stats counter of the instance.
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
		return counter.Set(0), nil
	}
	return counter.Value(), nil
}

// CreateHttpClient returns an http.Client routed through the instance dispatcher.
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
