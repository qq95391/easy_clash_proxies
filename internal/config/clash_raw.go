package config

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// mihomoRawProxyTypes lists Clash/mihomo proxy types that can be passed to the
// kernel directly from Clash YAML without a standard share-link URI.
var mihomoRawProxyTypes = map[string]bool{
	"ss": true, "ssr": true, "socks5": true, "http": true, "vmess": true,
	"vless": true, "snell": true, "trojan": true, "hysteria": true,
	"hysteria2": true, "wireguard": true, "tuic": true, "shadowquic": true,
	"gost-relay": true, "ssh": true, "mieru": true, "anytls": true,
	"sudoku": true, "masque": true, "trusttunnel": true, "naive": true,
	"openvpn": true, "tailscale": true, "zerotier": true, "easytier": true,
}

func portFromAny(value any) int {
	switch v := value.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	}
	return 0
}

// clashRawProxyNode preserves a Clash YAML proxy mapping verbatim so the
// mihomo kernel can build protocols that have no standard URI representation
// (Snell, WireGuard, Mieru, SSH, ...). A synthetic clash:// URI carries the
// server endpoint for GeoIP lookup and a stable identity hash for NodeKey.
func clashRawProxyNode(raw yaml.Node, name, fallbackName string) (NodeConfig, bool) {
	var mapping map[string]any
	if err := raw.Decode(&mapping); err != nil || len(mapping) == 0 {
		return NodeConfig{}, false
	}
	typ, _ := mapping["type"].(string)
	typ = strings.ToLower(strings.TrimSpace(typ))
	if !mihomoRawProxyTypes[typ] {
		return NodeConfig{}, false
	}
	server, _ := mapping["server"].(string)
	server = strings.TrimSpace(server)
	port := portFromAny(mapping["port"])
	if server == "" || port < 1 || port > 65535 {
		return NodeConfig{}, false
	}
	name = strings.TrimSpace(name)
	if name == "" {
		if rawName, ok := mapping["name"].(string); ok {
			name = strings.TrimSpace(rawName)
		}
	}
	if name == "" {
		name = strings.TrimSpace(fallbackName)
	}
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", typ, server, port)
	}
	data, err := json.Marshal(mapping)
	if err != nil {
		return NodeConfig{}, false
	}
	var normalized map[string]any
	if err := json.Unmarshal(data, &normalized); err != nil {
		return NodeConfig{}, false
	}
	sum := sha256.Sum256(data)
	hostPort := net.JoinHostPort(server, strconv.Itoa(port))
	uri := fmt.Sprintf("clash://%s?type=%s&h=%x#%s", hostPort, url.QueryEscape(typ), sum[:8], url.QueryEscape(name))
	return NodeConfig{Name: name, URI: uri, RawProxy: normalized}, true
}
