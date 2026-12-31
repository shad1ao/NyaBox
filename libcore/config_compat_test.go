package libcore

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

const generatedNyaBoxConfig = `{
  "log": {"level": "warn"},
  "dns": {
    "servers": [
      {"type": "local", "tag": "dns-local"},
      {"type": "https", "tag": "dns-direct", "server": "223.5.5.5", "path": "/dns-query"},
      {"type": "https", "tag": "dns-remote", "server": "dns.google", "path": "/dns-query", "domain_resolver": "dns-direct"},
      {"type": "fakeip", "tag": "dns-fake", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"}
    ],
    "rules": [
      {"domain": ["dns.google"], "server": "dns-direct"},
      {"outbound": ["any"], "server": "dns-direct"},
      {"inbound": ["tun-in"], "query_type": ["A", "AAAA"], "server": "dns-fake"},
      {"domain": ["blocked.example"], "action": "predefined", "rcode": "NOERROR"}
    ],
    "final": "dns-remote",
    "strategy": "prefer_ipv4",
    "independent_cache": true
  },
  "inbounds": [
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}
  ],
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["node"], "default": "node"},
    {
      "type": "mieru",
      "tag": "node",
      "server": "1.2.3.4",
      "server_port": 6666,
      "transport": "TCP",
      "username": "baozi",
      "password": "manlianpenfen"
    },
    {"type": "direct", "tag": "direct"},
    {"type": "direct", "tag": "bypass"}
  ],
  "route": {
    "auto_detect_interface": true,
    "default_domain_resolver": "dns-direct",
    "rules": [
      {"inbound": ["mixed-in"], "action": "sniff"},
      {"inbound": ["mixed-in"], "action": "resolve", "strategy": "prefer_ipv4"},
      {"port": [53], "action": "hijack-dns"},
      {"protocol": ["dns"], "action": "hijack-dns"},
      {"ip_cidr": ["224.0.0.0/3", "ff00::/8"], "action": "reject"}
    ],
    "final": "proxy"
  }
}`

const legacyDirectDNSDetourConfig = `{
  "log": {"level": "warn"},
  "dns": {
    "servers": [
      {"type": "local", "tag": "dns-local", "detour": "direct"},
      {"type": "https", "tag": "dns-direct", "server": "223.5.5.5", "path": "/dns-query", "detour": "direct"},
      {"type": "https", "tag": "dns-remote", "server": "dns.google", "path": "/dns-query", "domain_resolver": "dns-direct"},
      {"type": "udp", "tag": "dns-udp", "server": "223.5.5.5", "detour": "direct"},
      {"type": "tcp", "tag": "dns-tcp", "server": "223.5.5.5", "detour": "direct"},
      {"type": "tls", "tag": "dns-tls", "server": "223.5.5.5", "detour": "direct"},
      {"type": "fakeip", "tag": "dns-fake", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"}
    ],
    "rules": [
      {"domain": ["dns.google"], "server": "dns-direct"},
      {"outbound": ["any"], "server": "dns-direct"},
      {"query_type": ["A", "AAAA"], "server": "dns-fake"}
    ],
    "final": "dns-remote",
    "strategy": "prefer_ipv4"
  },
  "inbounds": [
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2081}
  ],
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["node"], "default": "node"},
    {
      "type": "mieru",
      "tag": "node",
      "server": "1.2.3.4",
      "server_port": 6666,
      "transport": "TCP",
      "username": "baozi",
      "password": "manlianpenfen"
    },
    {"type": "direct", "tag": "direct"},
    {"type": "direct", "tag": "bypass"}
  ],
  "route": {
    "auto_detect_interface": true,
    "default_domain_resolver": "dns-direct",
    "final": "proxy"
  }
}`

func TestGeneratedConfigShapeStarts(t *testing.T) {
	startBoxConfig(t, generatedNyaBoxConfig)
}

func TestLegacyDirectDNSDetourStartsAfterSanitize(t *testing.T) {
	if err := startBoxConfigErr(legacyDirectDNSDetourConfig); err == nil {
		t.Fatal("legacy detour:direct config started without sanitizing")
	} else if !strings.Contains(err.Error(), "detour to an empty direct outbound makes no sense") {
		t.Fatalf("legacy start error = %v", err)
	}

	sanitized := stripDNSDetourToEmptyDirect([]byte(legacyDirectDNSDetourConfig))
	if strings.Contains(string(sanitized), `"detour"`) {
		t.Fatalf("sanitized config still has detour: %s", sanitized)
	}
	startBoxConfig(t, string(sanitized))
}

func TestNonEmptyDirectDNSDetourIsPreserved(t *testing.T) {
	const config = `{
  "dns": {
    "servers": [
      {"type": "https", "tag": "dns-direct", "server": "223.5.5.5", "path": "/dns-query", "detour": "direct"}
    ],
    "final": "dns-direct"
  },
  "inbounds": [
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2082}
  ],
  "outbounds": [
    {"type": "direct", "tag": "direct", "bind_interface": "lo"}
  ]
}`
	sanitized := stripDNSDetourToEmptyDirect([]byte(config))
	if !strings.Contains(string(sanitized), `"detour":"direct"`) && !strings.Contains(string(sanitized), `"detour": "direct"`) {
		t.Fatalf("non-empty direct detour was stripped: %s", sanitized)
	}
	startBoxConfig(t, string(sanitized))
}

func TestProxyDNSDetourIsPreserved(t *testing.T) {
	const config = `{
  "dns": {
    "servers": [
      {"type": "udp", "tag": "dns-remote", "server": "8.8.8.8", "detour": "proxy"}
    ],
    "final": "dns-remote"
  },
  "outbounds": [
    {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 1080},
    {"type": "direct", "tag": "direct"}
  ]
}`
	sanitized := stripDNSDetourToEmptyDirect([]byte(config))
	var root map[string]any
	if err := json.Unmarshal(sanitized, &root); err != nil {
		t.Fatal(err)
	}
	dns := root["dns"].(map[string]any)
	server := dns["servers"].([]any)[0].(map[string]any)
	if server["detour"] != "proxy" {
		t.Fatalf("proxy detour = %#v", server["detour"])
	}
}

func startBoxConfig(t *testing.T, config string) {
	t.Helper()
	if err := startBoxConfigErr(config); err != nil {
		t.Fatal(err)
	}
}

func startBoxConfigErr(config string) error {
	ctx := context.Background()
	ctx = box.Context(ctx,
		nekoboxAndroidInboundRegistry(), nekoboxAndroidOutboundRegistry(), nekoboxAndroidEndpointRegistry(),
		nekoboxAndroidDNSTransportRegistry(nil), nekoboxAndroidServiceRegistry(),
		nekoboxAndroidCertificateRegistry(),
	)
	ctx = service.ContextWithDefaultRegistry(ctx)

	var options option.Options
	if err := options.UnmarshalJSONContext(ctx, []byte(config)); err != nil {
		return err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return err
	}
	defer instance.Close()
	return instance.Start()
}
