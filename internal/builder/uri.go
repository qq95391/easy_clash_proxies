package builder

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/ssuri"
)

// buildNodeMapping converts a node configuration into a Clash/mihomo proxy
// mapping. Clash YAML nodes with preserved raw mappings take precedence over
// URI parsing.
func buildNodeMapping(node config.NodeConfig, tag string, skipCertVerify bool) (map[string]any, error) {
	var (
		mapping map[string]any
		err     error
	)
	if len(node.RawProxy) > 0 {
		mapping, err = normalizeProxyMap(node.RawProxy)
		if err != nil {
			return nil, err
		}
		if typ, ok := mapping["type"].(string); ok {
			mapping["type"] = strings.ToLower(strings.TrimSpace(typ))
		}
		if skipCertVerify {
			mapping["skip-cert-verify"] = true
		}
	} else {
		mapping, err = buildURIMapping(node.URI, skipCertVerify)
		if err != nil {
			return nil, err
		}
	}
	mapping["name"] = tag
	return mapping, nil
}

// buildURIMapping parses a standard share-link URI into a mihomo proxy mapping.
func buildURIMapping(rawURI string, skipCertVerify bool) (map[string]any, error) {
	if isShadowsocksURI(rawURI) {
		return buildShadowsocksMapping(rawURI)
	}

	parsed, err := url.Parse(rawURI)
	if err != nil {
		normalizedURI, normalized := normalizeHysteria2PortHoppingURI(rawURI)
		if !normalized {
			return nil, fmt.Errorf("parse uri: %w", uriParseCause(err))
		}
		parsed, err = url.Parse(normalizedURI)
		if err != nil {
			return nil, fmt.Errorf("parse uri: %w", uriParseCause(err))
		}
	}
	switch strings.ToLower(parsed.Scheme) {
	case "vless":
		return buildVLESSMapping(parsed, skipCertVerify)
	case "hysteria2", "hy2":
		return buildHysteria2Mapping(parsed, skipCertVerify)
	case "trojan":
		return buildTrojanMapping(parsed, skipCertVerify)
	case "anytls":
		return buildAnyTLSMapping(parsed, skipCertVerify)
	case "tuic":
		return buildTUICMapping(parsed, skipCertVerify)
	case "vmess":
		return buildVMessMapping(rawURI, skipCertVerify)
	case "socks5", "socks5h", "socks":
		return buildSOCKSMapping(parsed)
	case "http", "https":
		return buildHTTPProxyMapping(parsed, skipCertVerify)
	case "ssr", "shadowsocksr":
		return buildShadowsocksRMapping(rawURI)
	case "hysteria":
		return buildHysteriaMapping(parsed, skipCertVerify)
	default:
		return nil, fmt.Errorf("unsupported scheme %q", parsed.Scheme)
	}
}

func buildVLESSMapping(u *url.URL, skipCertVerify bool) (map[string]any, error) {
	if u.User == nil {
		return nil, errors.New("vless uri missing uuid in userinfo")
	}
	uuid := u.User.Username()
	if uuid == "" {
		return nil, errors.New("vless uri missing uuid in userinfo")
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return nil, err
	}
	query := u.Query()

	// Pre-validate flow - reject unsupported XTLS flows
	if flow := query.Get("flow"); flow != "" {
		unsupportedFlows := []string{"xtls-rprx-direct", "xtls-rprx-origin", "xtls-rprx-splice"}
		flowLower := strings.ToLower(flow)
		for _, unsupported := range unsupportedFlows {
			if flowLower == unsupported {
				return nil, fmt.Errorf("unsupported flow: %s (deprecated XTLS)", flow)
			}
		}
	}
	packetEncoding := query.Get("packetEncoding")
	switch packetEncoding {
	case "", "packetaddr", "xudp":
	default:
		return nil, fmt.Errorf("unsupported packetEncoding: %s", packetEncoding)
	}

	m := baseProxyMapping("vless", server, port)
	m["uuid"] = uuid
	m["udp"] = true
	if flow := query.Get("flow"); flow != "" {
		m["flow"] = flow
	}
	if packetEncoding != "" {
		m["packet-encoding"] = packetEncoding
	}
	if encryption := query.Get("encryption"); encryption != "" {
		m["encryption"] = encryption
	}
	if err := applyTransport(m, query, true, true); err != nil {
		return nil, err
	}
	if err := applyClientTLS(m, query, "servername", true, false, skipCertVerify, ""); err != nil {
		return nil, err
	}
	return m, nil
}

func buildHysteria2Mapping(u *url.URL, skipCertVerify bool) (map[string]any, error) {
	if u.User == nil {
		return nil, errors.New("hysteria2 authentication is missing")
	}
	password := u.User.Username()
	if suffix, present := u.User.Password(); present {
		password += ":" + suffix
	}
	server, port, hopPorts, err := hysteria2HostPort(u, 443)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	hopPorts = appendUniqueStrings(hopPorts, parseHysteria2Ports(query.Get("ports"))...)
	hopPorts = appendUniqueStrings(hopPorts, parseHysteria2Ports(query.Get("server_ports"))...)
	hopPorts = appendUniqueStrings(hopPorts, parseHysteria2Ports(query.Get("mport"))...)

	m := baseProxyMapping("hysteria2", server, port)
	m["password"] = password
	if len(hopPorts) > 0 {
		m["ports"] = strings.Join(hopPorts, ",")
	}
	if hopInterval := query.Get("hop_interval"); hopInterval != "" {
		d, err := time.ParseDuration(hopInterval)
		if err != nil {
			return nil, fmt.Errorf("invalid hop_interval %q: %w", hopInterval, err)
		}
		m["hop-interval"] = strconv.Itoa(int(d.Seconds()))
	} else if hopInterval := query.Get("hopInterval"); hopInterval != "" {
		d, err := time.ParseDuration(hopInterval)
		if err != nil {
			return nil, fmt.Errorf("invalid hopInterval %q: %w", hopInterval, err)
		}
		m["hop-interval"] = strconv.Itoa(int(d.Seconds()))
	}
	if up := query.Get("upMbps"); up != "" {
		if n := atoiDefault(up); n > 0 {
			m["up"] = fmt.Sprintf("%d Mbps", n)
		}
	}
	if down := query.Get("downMbps"); down != "" {
		if n := atoiDefault(down); n > 0 {
			m["down"] = fmt.Sprintf("%d Mbps", n)
		}
	}
	if obfs := query.Get("obfs"); obfs != "" {
		m["obfs"] = obfs
		if pwd := query.Get("obfs-password"); pwd != "" {
			m["obfs-password"] = pwd
		}
	}
	applyHysteriaTLS(m, query, server, skipCertVerify, true)
	return m, nil
}

func buildTrojanMapping(u *url.URL, skipCertVerify bool) (map[string]any, error) {
	if u.User == nil {
		return nil, errors.New("trojan uri missing password in userinfo")
	}
	password := u.User.Username()
	if password == "" {
		return nil, errors.New("trojan uri missing password in userinfo")
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	m := baseProxyMapping("trojan", server, port)
	m["password"] = password
	m["udp"] = true
	peer := query.Get("peer")
	if peer == "" {
		peer = query.Get("sni")
	}
	if err := applyClientTLS(m, query, "sni", false, true, skipCertVerify, peer); err != nil {
		return nil, err
	}
	if err := applyTransport(m, query, false, false); err != nil {
		return nil, err
	}
	return m, nil
}

func buildAnyTLSMapping(u *url.URL, skipCertVerify bool) (map[string]any, error) {
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if password == "" {
			password, _ = u.User.Password()
		}
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	m := baseProxyMapping("anytls", server, port)
	m["password"] = password
	m["udp"] = true
	sni := query.Get("sni")
	if sni == "" {
		sni = server
	}
	if err := applyClientTLS(m, query, "sni", false, true, skipCertVerify, sni); err != nil {
		return nil, err
	}
	if _, hasReality := m["reality-opts"]; hasReality {
		return nil, errors.New("reality security is not supported for anytls by mihomo")
	}
	return m, nil
}

func buildTUICMapping(u *url.URL, skipCertVerify bool) (map[string]any, error) {
	uuid, password := "", ""
	if u.User != nil {
		uuid = u.User.Username()
		password, _ = u.User.Password()
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	m := baseProxyMapping("tuic", server, port)
	m["uuid"] = uuid
	m["password"] = password
	if cc := query.Get("congestion_control"); cc != "" {
		m["congestion-controller"] = cc
	}
	if mode := query.Get("udp_relay_mode"); mode != "" {
		m["udp-relay-mode"] = mode
	}
	applyHysteriaTLS(m, query, server, skipCertVerify, true)
	return m, nil
}

func buildSOCKSMapping(u *url.URL) (map[string]any, error) {
	server, port, err := hostPort(u, 1080)
	if err != nil {
		return nil, err
	}
	m := baseProxyMapping("socks5", server, port)
	m["udp"] = true
	if u.User != nil {
		m["username"] = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			m["password"] = pass
		}
	}
	return m, nil
}

func buildHTTPProxyMapping(u *url.URL, skipCertVerify bool) (map[string]any, error) {
	defaultPort := 8080
	if strings.EqualFold(u.Scheme, "https") {
		defaultPort = 443
	}
	server, port, err := hostPort(u, defaultPort)
	if err != nil {
		return nil, err
	}
	m := baseProxyMapping("http", server, port)
	if u.User != nil {
		m["username"] = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			m["password"] = pass
		}
	}
	if strings.EqualFold(u.Scheme, "https") {
		m["tls"] = true
		m["sni"] = server
		if skipCertVerify {
			m["skip-cert-verify"] = true
		}
	}
	return m, nil
}

func buildShadowsocksMapping(rawURI string) (map[string]any, error) {
	parsed, err := ssuri.Parse(rawURI)
	if err != nil {
		return nil, err
	}
	method := normalizeShadowsocksMethod(parsed.Method)
	if plugin := parsed.Query.Get("plugin"); plugin != "" {
		// The project keeps rejecting external Shadowsocks plugins; mihomo's
		// built-in plugin support is reachable through preserved Clash YAML.
		return nil, fmt.Errorf("shadowsocks plugin not supported: %s (requires external binary)", plugin)
	}
	m := baseProxyMapping("ss", parsed.Server, parsed.Port)
	m["cipher"] = method
	m["password"] = parsed.Password
	m["udp"] = true
	return m, nil
}

func isShadowsocksURI(rawURI string) bool {
	lower := strings.ToLower(rawURI)
	return strings.HasPrefix(lower, "ss://") || strings.HasPrefix(lower, "shadowsocks://")
}

// vmessJSON represents the JSON structure of a VMess URI
type vmessJSON struct {
	V    interface{} `json:"v"`    // Version, can be string or int
	PS   string      `json:"ps"`   // Remarks/name
	Add  string      `json:"add"`  // Server address
	Port interface{} `json:"port"` // Server port, can be string or int
	ID   string      `json:"id"`   // UUID
	Aid  interface{} `json:"aid"`  // Alter ID, can be string or int
	Scy  string      `json:"scy"`  // Security/cipher
	Net  string      `json:"net"`  // Network type (tcp, ws, etc.)
	Type string      `json:"type"` // Header type
	Host string      `json:"host"` // Host header
	Path string      `json:"path"` // Path
	TLS  string      `json:"tls"`  // TLS (tls or empty)
	SNI  string      `json:"sni"`  // SNI
	ALPN string      `json:"alpn"` // ALPN
	FP   string      `json:"fp"`   // Fingerprint
}

func (v *vmessJSON) GetPort() int {
	switch p := v.Port.(type) {
	case float64:
		return int(p)
	case int:
		return p
	case string:
		port, _ := strconv.Atoi(p)
		return port
	}
	return 443
}

func (v *vmessJSON) GetAlterId() int {
	switch a := v.Aid.(type) {
	case float64:
		return int(a)
	case int:
		return a
	case string:
		aid, _ := strconv.Atoi(a)
		return aid
	}
	return 0
}

func buildVMessMapping(rawURI string, skipCertVerify bool) (map[string]any, error) {
	encoded := strings.TrimPrefix(rawURI, "vmess://")
	if strings.Contains(encoded, "@") {
		return buildVMessMappingFromURL(rawURI, skipCertVerify)
	}
	if index := strings.Index(encoded, "#"); index != -1 {
		encoded = encoded[:index]
	}
	var decoded []byte
	var decodeErr error
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		decoded, decodeErr = encoding.DecodeString(encoded)
		if decodeErr == nil {
			break
		}
	}
	if decodeErr != nil {
		return nil, errors.New("invalid VMess base64 payload")
	}
	var vmess vmessJSON
	if err := json.Unmarshal(decoded, &vmess); err != nil {
		return nil, fmt.Errorf("parse vmess json: %w", err)
	}
	if vmess.Add == "" {
		return nil, errors.New("vmess missing server address")
	}
	if vmess.ID == "" {
		return nil, errors.New("vmess missing uuid")
	}
	port := vmess.GetPort()
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("VMess port must be between 1 and 65535")
	}
	cipher := strings.TrimSpace(vmess.Scy)
	if cipher == "" {
		cipher = "auto"
	}
	m := baseProxyMapping("vmess", vmess.Add, port)
	m["uuid"] = vmess.ID
	m["alterId"] = vmess.GetAlterId()
	m["cipher"] = cipher
	m["udp"] = true

	netType := strings.ToLower(strings.TrimSpace(vmess.Net))
	if netType != "" && netType != "tcp" {
		switch netType {
		case "ws", "websocket":
			ws := map[string]any{}
			path, ed := splitWSEarlyData(vmess.Path)
			if path != "" {
				ws["path"] = path
			}
			if vmess.Host != "" {
				ws["headers"] = map[string]any{"Host": vmess.Host}
			}
			if ed > 0 {
				ws["max-early-data"] = ed
				ws["early-data-header-name"] = "Sec-WebSocket-Protocol"
			}
			m["network"] = "ws"
			if len(ws) > 0 {
				m["ws-opts"] = ws
			}
		case "httpupgrade":
			ws := map[string]any{"v2ray-http-upgrade": true}
			if vmess.Path != "" {
				ws["path"] = vmess.Path
			}
			if vmess.Host != "" {
				ws["headers"] = map[string]any{"Host": vmess.Host}
			}
			m["network"] = "ws"
			m["ws-opts"] = ws
		case "h2":
			h2 := map[string]any{}
			if vmess.Path != "" {
				h2["path"] = vmess.Path
			}
			if vmess.Host != "" {
				h2["host"] = []string{vmess.Host}
			}
			m["network"] = "h2"
			if len(h2) > 0 {
				m["h2-opts"] = h2
			}
		case "grpc":
			m["network"] = "grpc"
			m["grpc-opts"] = map[string]any{"grpc-service-name": vmess.Path}
		case "http":
			httpOpts := map[string]any{}
			if vmess.Path != "" {
				httpOpts["path"] = []string{vmess.Path}
			}
			if vmess.Host != "" {
				httpOpts["headers"] = map[string]any{"Host": []string{vmess.Host}}
			}
			m["network"] = "http"
			if len(httpOpts) > 0 {
				m["http-opts"] = httpOpts
			}
		case "kcp", "mkcp", "quic":
			return nil, fmt.Errorf("unsupported transport type: %s", netType)
		default:
			return nil, fmt.Errorf("unsupported transport type %q", netType)
		}
	}

	if strings.EqualFold(strings.TrimSpace(vmess.TLS), "tls") {
		m["tls"] = true
		sni := vmess.SNI
		if sni == "" {
			sni = vmess.Host
		}
		if sni != "" {
			m["servername"] = sni
		}
		if skipCertVerify {
			m["skip-cert-verify"] = true
		}
		if alpn := splitCSV(vmess.ALPN); len(alpn) > 0 {
			m["alpn"] = alpn
		}
		if vmess.FP != "" {
			m["client-fingerprint"] = vmess.FP
		}
	}
	return m, nil
}

func buildVMessMappingFromURL(rawURI string, skipCertVerify bool) (map[string]any, error) {
	parsed, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("parse vmess url: %w", uriParseCause(err))
	}
	if parsed.User == nil {
		return nil, errors.New("vmess uri missing uuid")
	}
	uuid := parsed.User.Username()
	if uuid == "" {
		return nil, errors.New("vmess uri missing uuid")
	}
	server, port, err := hostPort(parsed, 443)
	if err != nil {
		return nil, err
	}
	query := parsed.Query()
	cipher := query.Get("encryption")
	if cipher == "" {
		cipher = "auto"
	}
	alterID, _ := strconv.Atoi(query.Get("alterId"))
	m := baseProxyMapping("vmess", server, port)
	m["uuid"] = uuid
	m["alterId"] = alterID
	m["cipher"] = cipher
	m["udp"] = true
	if err := applyTransport(m, query, true, false); err != nil {
		return nil, err
	}
	if err := applyClientTLS(m, query, "servername", true, false, skipCertVerify, ""); err != nil {
		return nil, err
	}
	return m, nil
}

// applyTransport maps V2Ray-style transport query parameters to mihomo fields.
// h2 controls whether HTTP/2 ("http"/"h2") is supported by the protocol,
// xhttp controls whether XHTTP is native (otherwise it degrades to
// HTTPUpgrade with a warning, matching the previous behaviour).
func applyTransport(m map[string]any, query url.Values, h2 bool, xhttp bool) error {
	transportType := strings.ToLower(strings.TrimSpace(query.Get("type")))
	if transportType == "" || transportType == "tcp" {
		return nil
	}
	host := query.Get("host")
	switch transportType {
	case "ws", "websocket":
		ws := map[string]any{}
		path, ed := splitWSEarlyData(query.Get("path"))
		if path != "" {
			ws["path"] = path
		}
		if host != "" {
			ws["headers"] = map[string]any{"Host": host}
		}
		if ed > 0 {
			ws["max-early-data"] = ed
			ws["early-data-header-name"] = "Sec-WebSocket-Protocol"
		}
		m["network"] = "ws"
		if len(ws) > 0 {
			m["ws-opts"] = ws
		}
	case "httpupgrade":
		ws := map[string]any{"v2ray-http-upgrade": true}
		if path := query.Get("path"); path != "" {
			ws["path"] = path
		}
		if host != "" {
			ws["headers"] = map[string]any{"Host": host}
		}
		m["network"] = "ws"
		m["ws-opts"] = ws
	case "http", "h2":
		if !h2 {
			return fmt.Errorf("unsupported transport type %q", transportType)
		}
		h2Opts := map[string]any{}
		if path := query.Get("path"); path != "" {
			h2Opts["path"] = path
		}
		if host != "" {
			h2Opts["host"] = []string{host}
		}
		m["network"] = "h2"
		if len(h2Opts) > 0 {
			m["h2-opts"] = h2Opts
		}
	case "grpc":
		m["network"] = "grpc"
		m["grpc-opts"] = map[string]any{"grpc-service-name": query.Get("serviceName")}
	case "xhttp":
		if !xhttp {
			log.Printf("⚠️  XHTTP transport is not supported for this protocol by mihomo, falling back to HTTPUpgrade")
			ws := map[string]any{"v2ray-http-upgrade": true}
			if path := query.Get("path"); path != "" {
				ws["path"] = path
			}
			if host != "" {
				ws["headers"] = map[string]any{"Host": host}
			}
			m["network"] = "ws"
			m["ws-opts"] = ws
			return nil
		}
		xhttpOpts := map[string]any{}
		if path := query.Get("path"); path != "" {
			xhttpOpts["path"] = path
		}
		if host != "" {
			xhttpOpts["host"] = host
		}
		if mode := query.Get("mode"); mode != "" {
			xhttpOpts["mode"] = mode
		}
		m["network"] = "xhttp"
		if len(xhttpOpts) > 0 {
			m["xhttp-opts"] = xhttpOpts
		}
	case "kcp", "raw", "quic":
		return fmt.Errorf("unsupported transport type: %s", transportType)
	default:
		return fmt.Errorf("unsupported transport type %q", transportType)
	}
	return nil
}

// applyClientTLS maps standard URI TLS parameters onto a mihomo proxy mapping.
// setTLSKey controls whether a boolean "tls" field is emitted (VMess/VLESS);
// Trojan/AnyTLS always run TLS and ignore the flag.
func applyClientTLS(m map[string]any, query url.Values, serverNameKey string, setTLSKey bool, forceTLS bool, skipCertVerify bool, fallbackSNI string) error {
	security := strings.ToLower(strings.TrimSpace(query.Get("security")))
	tlsEnabled := security != "" && security != "none"
	if forceTLS {
		tlsEnabled = true
	}
	if setTLSKey && tlsEnabled {
		m["tls"] = true
	}
	if !tlsEnabled {
		return nil
	}
	sni := query.Get("sni")
	if sni == "" {
		sni = fallbackSNI
	}
	if sni != "" {
		m[serverNameKey] = sni
	}
	insecure := skipCertVerify
	if v := query.Get("allowInsecure"); v != "" {
		insecure = parseLooseBool(v)
	} else if v := query.Get("insecure"); v != "" {
		insecure = parseLooseBool(v)
	}
	if insecure {
		m["skip-cert-verify"] = true
	}
	if alpn := splitCSV(query.Get("alpn")); len(alpn) > 0 {
		m["alpn"] = alpn
	}
	fp := strings.TrimSpace(query.Get("fp"))
	if security == "reality" {
		pbk, err := normalizeRealityPublicKey(query.Get("pbk"))
		if err != nil {
			return err
		}
		m["reality-opts"] = map[string]any{
			"public-key": pbk,
			"short-id":   query.Get("sid"),
		}
		if fp == "" {
			fp = "chrome"
		}
	}
	if fp != "" {
		m["client-fingerprint"] = fp
	}
	return nil
}

func applyHysteriaTLS(m map[string]any, query url.Values, server string, skipCertVerify bool, overrideWithInsecure bool) {
	if _, exists := m["sni"]; !exists {
		sni := query.Get("sni")
		if sni == "" {
			sni = server
		}
		if sni != "" {
			m["sni"] = sni
		}
	}
	insecure := skipCertVerify
	if overrideWithInsecure {
		if v := query.Get("insecure"); v != "" {
			insecure = parseLooseBool(v)
		} else if v := query.Get("allowInsecure"); v != "" {
			insecure = parseLooseBool(v)
		}
	} else if parseLooseBool(query.Get("insecure")) {
		insecure = true
	}
	if insecure {
		m["skip-cert-verify"] = true
	}
	if alpn := splitCSV(query.Get("alpn")); len(alpn) > 0 {
		m["alpn"] = alpn
	}
}

func normalizeRealityPublicKey(pbk string) (string, error) {
	if pbk == "" {
		return "", fmt.Errorf("reality security requires public_key (pbk parameter)")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(pbk)
	if err != nil {
		decoded, err = base64.StdEncoding.DecodeString(pbk)
		if err != nil {
			return "", fmt.Errorf("invalid reality public_key: %w", err)
		}
	}
	if len(decoded) != 32 {
		return "", fmt.Errorf("invalid reality public_key: expected 32 bytes, got %d", len(decoded))
	}
	// mihomo requires unpadded URL-safe base64.
	return base64.RawURLEncoding.EncodeToString(decoded), nil
}

func baseProxyMapping(proxyType, server string, port int) map[string]any {
	return map[string]any{
		"type":   proxyType,
		"server": server,
		"port":   port,
	}
}

func splitCSV(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func splitWSEarlyData(path string) (string, int) {
	idx := strings.Index(path, "?ed=")
	if idx == -1 {
		return path, 0
	}
	edPart := path[idx+4:]
	path = path[:idx]
	if ampIdx := strings.Index(edPart, "&"); ampIdx != -1 {
		edPart = edPart[:ampIdx]
	}
	ed, err := strconv.Atoi(edPart)
	if err != nil || ed <= 0 {
		return path, 0
	}
	return path, ed
}

func parseLooseBool(v string) bool {
	v = strings.TrimSpace(v)
	return v == "1" || strings.EqualFold(v, "true")
}

func hostPort(u *url.URL, defaultPort int) (string, int, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, errors.New("missing host")
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = strconv.Itoa(defaultPort)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("port must be between 1 and 65535")
	}
	return host, port, nil
}

func normalizeHysteria2PortHoppingURI(rawURI string) (string, bool) {
	lowerURI := strings.ToLower(rawURI)
	if !strings.HasPrefix(lowerURI, "hysteria2://") && !strings.HasPrefix(lowerURI, "hy2://") {
		return "", false
	}
	schemeSep := strings.Index(rawURI, "://")
	if schemeSep == -1 {
		return "", false
	}
	scheme := rawURI[:schemeSep]
	rest := rawURI[schemeSep+3:]
	fragment := ""
	if idx := strings.Index(rest, "#"); idx != -1 {
		fragment = rest[idx:]
		rest = rest[:idx]
	}
	rawQuery := ""
	if idx := strings.Index(rest, "?"); idx != -1 {
		rawQuery = rest[idx+1:]
		rest = rest[:idx]
	}
	atIdx := strings.LastIndex(rest, "@")
	if atIdx == -1 {
		return "", false
	}
	userInfo := rest[:atIdx]
	authority := rest[atIdx+1:]
	portSep := strings.LastIndex(authority, ":")
	if portSep == -1 {
		return "", false
	}
	host := authority[:portSep]
	rawPort := strings.TrimSpace(authority[portSep+1:])
	if host == "" || rawPort == "" {
		return "", false
	}
	if _, err := strconv.Atoi(rawPort); err == nil {
		return "", false
	}
	if !looksLikeHysteria2PortSet(rawPort) {
		return "", false
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		values = url.Values{}
	}
	if strings.TrimSpace(values.Get("ports")) == "" && strings.TrimSpace(values.Get("server_ports")) == "" && strings.TrimSpace(values.Get("mport")) == "" {
		values.Set("ports", rawPort)
	}
	normalizedURI := fmt.Sprintf("%s://%s@%s:%d", scheme, userInfo, host, 443)
	if encoded := values.Encode(); encoded != "" {
		normalizedURI += "?" + encoded
	}
	normalizedURI += fragment
	return normalizedURI, true
}

func looksLikeHysteria2PortSet(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if (r >= '0' && r <= '9') || r == '-' || r == ',' {
			continue
		}
		return false
	}
	return true
}

func hysteria2HostPort(u *url.URL, defaultPort int) (string, int, []string, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, nil, errors.New("missing host")
	}
	port := defaultPort
	var hopPorts []string
	rawPort := strings.TrimSpace(u.Port())
	if rawPort == "" {
		return host, port, hopPorts, nil
	}
	if numericPort, err := strconv.Atoi(rawPort); err == nil {
		if numericPort < 1 || numericPort > 65535 {
			return "", 0, nil, errors.New("hysteria2 port must be between 1 and 65535")
		}
		return host, numericPort, hopPorts, nil
	}
	hopPorts = append(hopPorts, mihomoPortRange(rawPort))
	return host, port, hopPorts, nil
}

// parseHysteria2Ports parses comma-separated port/range values and normalizes
// them to mihomo's "start-end" range syntax.
func parseHysteria2Ports(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	ports := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			ports = append(ports, mihomoPortRange(part))
		}
	}
	return ports
}

func mihomoPortRange(portRange string) string {
	portRange = strings.TrimSpace(portRange)
	portRange = strings.Trim(portRange, "[]")
	if strings.Contains(portRange, ":") {
		return strings.Replace(portRange, ":", "-", 1)
	}
	return portRange
}

func appendUniqueStrings(base []string, values ...string) []string {
	if len(values) == 0 {
		return base
	}
	seen := make(map[string]struct{}, len(base))
	for _, item := range base {
		seen[item] = struct{}{}
	}
	for _, item := range values {
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		base = append(base, item)
	}
	return base
}

// normalizeShadowsocksMethod maps common Shadowsocks method aliases to the
// canonical names expected by mihomo.
func normalizeShadowsocksMethod(method string) string {
	aliases := map[string]string{
		"chacha20-poly1305": "chacha20-ietf-poly1305",
		"chacha20":          "chacha20-ietf",
		"auto":              "aes-128-gcm", // "auto" is not valid in mihomo, default to aes-128-gcm
	}
	if canonical, ok := aliases[strings.ToLower(method)]; ok {
		return canonical
	}
	return method
}

func sanitizeTag(name string) string {
	lower := strings.ToLower(name)
	lower = strings.TrimSpace(lower)
	if lower == "" {
		return ""
	}
	segments := strings.FieldsFunc(lower, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	result := strings.Join(segments, "-")
	result = strings.Trim(result, "-")
	return result
}

func atoiDefault(value string) int {
	if strings.HasSuffix(value, "mbps") {
		value = strings.TrimSuffix(value, "mbps")
	}
	if strings.HasSuffix(value, "Mbps") {
		value = strings.TrimSuffix(value, "Mbps")
	}
	v, _ := strconv.Atoi(value)
	return v
}

func maskedProxyURL(scheme, address string, port uint16, username string) string {
	if address == "" || address == "0.0.0.0" || address == "::" {
		address = "127.0.0.1"
	}
	u := url.URL{Scheme: scheme, Host: net.JoinHostPort(address, strconv.Itoa(int(port)))}
	if username != "" {
		u.User = url.UserPassword(username, "********")
	}
	return u.String()
}

// ---------------------------------------------------------------------------
// ShadowsocksR (SSR) URI parser
// ---------------------------------------------------------------------------
// SSR URI format: ssr://base64(host:port:protocol:method:obfs:base64(password)/?params)
// Params (base64-encoded values): obfsparam, protoparam, remarks, group

func buildShadowsocksRMapping(rawURI string) (map[string]any, error) {
	payload := strings.TrimPrefix(rawURI, "ssr://")
	payload = strings.TrimPrefix(payload, "SSR://")
	if idx := strings.Index(payload, "#"); idx != -1 {
		payload = payload[:idx]
	}
	payload = strings.TrimSpace(payload)
	decoded, err := base64Decode(payload)
	if err != nil {
		return nil, fmt.Errorf("ssr base64 decode: %w", err)
	}
	mainPart := decoded
	paramStr := ""
	if idx := strings.Index(decoded, "/?"); idx != -1 {
		mainPart = decoded[:idx]
		paramStr = decoded[idx+2:]
	} else if idx := strings.Index(decoded, "/"); idx != -1 && idx == len(decoded)-1 {
		mainPart = decoded[:idx]
	}
	parts := strings.Split(mainPart, ":")
	if len(parts) < 6 {
		return nil, fmt.Errorf("ssr: expected at least 6 colon-separated fields, got %d", len(parts))
	}
	n := len(parts)
	host := strings.Join(parts[:n-5], ":")
	portStr := parts[n-5]
	protocol := parts[n-4]
	method := parts[n-3]
	obfs := parts[n-2]
	passwordB64 := parts[n-1]
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("ssr: invalid port %q", portStr)
	}
	password, err := base64Decode(passwordB64)
	if err != nil {
		return nil, fmt.Errorf("ssr password base64: %w", err)
	}
	m := baseProxyMapping("ssr", host, port)
	m["cipher"] = method
	m["password"] = password
	m["protocol"] = protocol
	m["obfs"] = obfs
	m["udp"] = true
	if paramStr != "" {
		params, _ := url.ParseQuery(paramStr)
		if v := params.Get("obfsparam"); v != "" {
			if d, err := base64Decode(v); err == nil {
				m["obfs-param"] = d
			}
		}
		if v := params.Get("protoparam"); v != "" {
			if d, err := base64Decode(v); err == nil {
				m["protocol-param"] = d
			}
		}
	}
	return m, nil
}

// base64Decode tries standard, URL-safe, raw-standard and raw-URL-safe decodings.
func base64Decode(s string) (string, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	padded := s
	if m := len(padded) % 4; m != 0 {
		padded += strings.Repeat("=", 4-m)
	}
	if b, err := base64.StdEncoding.DecodeString(padded); err == nil {
		return string(b), nil
	}
	if b, err := base64.URLEncoding.DecodeString(padded); err == nil {
		return string(b), nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return string(b), nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return string(b), nil
	}
	return "", errors.New("invalid base64 value")
}

// url.Parse wraps its cause with the complete input, including proxy passwords.
// Keep the diagnostic cause without copying credentialed URIs into build logs.
func uriParseCause(err error) error {
	var parseError *url.Error
	if errors.As(err, &parseError) {
		return parseError.Err
	}
	return err
}

// ---------------------------------------------------------------------------
// Hysteria v1 URI parser
// ---------------------------------------------------------------------------
// hysteria://host:port?protocol=udp&auth=xxx&peer=sni&insecure=1&upmbps=N&downmbps=N&alpn=h3&obfs=xplus&obfsParam=xxx#name

func buildHysteriaMapping(u *url.URL, skipCertVerify bool) (map[string]any, error) {
	server, port, err := hostPort(u, 443)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	m := baseProxyMapping("hysteria", server, port)
	if auth := query.Get("auth-str"); auth != "" {
		m["auth-str"] = auth
	} else if auth := query.Get("auth"); auth != "" {
		m["auth-str"] = auth
	}
	if auth := query.Get("auth"); auth != "" {
		if _, set := m["auth-str"]; !set {
			m["auth-str"] = auth
		}
	}
	up := query.Get("upmbps")
	if up == "" {
		up = query.Get("up")
	}
	if up == "" {
		up = query.Get("up-speed")
	}
	if up == "" {
		up = "100"
	}
	down := query.Get("downmbps")
	if down == "" {
		down = query.Get("down")
	}
	if down == "" {
		down = query.Get("down-speed")
	}
	if down == "" {
		down = "100"
	}
	m["up"] = speedValue(up)
	m["down"] = speedValue(down)
	if protocol := query.Get("protocol"); protocol != "" {
		m["protocol"] = protocol
	}
	if v := query.Get("obfs"); v != "" {
		obfsParam := query.Get("obfsParam")
		if obfsParam == "" {
			obfsParam = query.Get("obfs-password")
		}
		if obfsParam != "" {
			m["obfs"] = obfsParam
		} else {
			m["obfs"] = v
		}
	}
	if ports := query.Get("mport"); ports != "" {
		m["ports"] = strings.Join(parseHysteria2Ports(ports), ",")
	} else if ports := query.Get("ports"); ports != "" {
		m["ports"] = strings.Join(parseHysteria2Ports(ports), ",")
	}
	sni := query.Get("peer")
	if sni == "" {
		sni = query.Get("sni")
	}
	if sni == "" {
		sni = server
	}
	m["sni"] = sni
	applyHysteriaTLS(m, query, server, skipCertVerify, false)
	return m, nil
}

func speedValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return fmt.Sprintf("%d Mbps", n)
	}
	return raw
}
