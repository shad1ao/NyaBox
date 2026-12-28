package libcore

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

func TestGeneratedConfigShapeStarts(t *testing.T) {
	const config = `{
  "log": {"level": "warn"},
  "dns": {
    "servers": [
      {"type": "local", "tag": "dns-local", "detour": "direct"},
      {"type": "https", "tag": "dns-direct", "server": "223.5.5.5", "path": "/dns-query", "detour": "direct"},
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
    {
      "type": "tun",
      "tag": "tun-in",
      "stack": "mixed",
      "mtu": 9000,
      "address": ["172.19.0.1/28", "fdfe:dcba:9876::1/126"]
    },
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}
  ],
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["node"], "default": "node"},
    {"type": "socks", "tag": "node", "server": "127.0.0.1", "server_port": 1080},
    {"type": "direct", "tag": "direct"},
    {"type": "direct", "tag": "bypass"}
  ],
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "wg",
      "mtu": 1408,
      "address": ["10.0.0.2/32"],
      "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "peers": [
        {
          "address": "127.0.0.1",
          "port": 51820,
          "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "allowed_ips": ["0.0.0.0/0", "::/0"],
          "reserved": [1, 2, 3]
        }
      ]
    }
  ],
  "route": {
    "auto_detect_interface": true,
    "default_domain_resolver": "dns-direct",
    "rules": [
      {"inbound": ["tun-in", "mixed-in"], "action": "sniff"},
      {"inbound": ["tun-in", "mixed-in"], "action": "resolve", "strategy": "prefer_ipv4"},
      {"port": [53], "action": "hijack-dns"},
      {"protocol": ["dns"], "action": "hijack-dns"},
      {"ip_cidr": ["224.0.0.0/3", "ff00::/8"], "action": "reject"}
    ],
    "final": "proxy"
  }
}`

	ctx := context.Background()
	ctx = box.Context(ctx,
		nekoboxAndroidInboundRegistry(), nekoboxAndroidOutboundRegistry(), nekoboxAndroidEndpointRegistry(),
		nekoboxAndroidDNSTransportRegistry(nil), nekoboxAndroidServiceRegistry(),
		nekoboxAndroidCertificateRegistry(),
	)
	ctx = service.ContextWithDefaultRegistry(ctx)

	var options option.Options
	if err := options.UnmarshalJSONContext(ctx, []byte(config)); err != nil {
		t.Fatalf("decode generated config: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatalf("create service: %v", err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
}
