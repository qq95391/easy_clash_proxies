package builder

import (
	"encoding/base64"
	"strings"
	"testing"

	"easy_clash_proxies/internal/config"
)

func TestClashCredentialIPv6ToMapping(t *testing.T) {
	for _, protocol := range []string{"vmess", "vless", "trojan", "anytls", "hysteria2", "tuic", "ss"} {
		content := `proxies:
  - name: "Name + 中文"
    type: ` + protocol + `
    server: "2001:db8::1"
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: "password@/:?#%+中文"
    cipher: aes-128-gcm
    alterId: 64
`
		nodes, err := config.ParseSubscriptionContent(content)
		if err != nil || len(nodes) != 1 {
			t.Fatalf("%s parse: %v", protocol, err)
		}
		mapping, err := buildNodeMapping(nodes[0], "node", false)
		if err != nil {
			t.Fatalf("%s build: %v", protocol, err)
		}
		if mapping["type"] != protocol {
			t.Fatalf("%s type = %v", protocol, mapping["type"])
		}
		if mapping["server"] != "2001:db8::1" {
			t.Fatalf("%s server = %v", protocol, mapping["server"])
		}
		switch protocol {
		case "vmess":
			if mapping["alterId"] != 64 || mapping["cipher"] != "aes-128-gcm" {
				t.Fatalf("lost VMess options: %+v", mapping)
			}
			if mapping["uuid"] != "11111111-1111-1111-1111-111111111111" {
				t.Fatalf("lost VMess uuid: %+v", mapping)
			}
		case "vless":
			if mapping["uuid"] != "11111111-1111-1111-1111-111111111111" {
				t.Fatalf("lost VLESS uuid: %+v", mapping)
			}
		case "trojan", "anytls", "hysteria2", "tuic", "ss":
			if mapping["password"] != "password@/:?#%+中文" {
				t.Fatalf("%s password changed: %v", protocol, mapping["password"])
			}
		}
		upstream, err := newMihomoUpstream(mapping)
		if err != nil {
			t.Fatalf("%s mihomo rejected mapping: %v", protocol, err)
		}
		_ = upstream.Close()
	}
}

func TestMalformedURIErrorsOmitCredentials(t *testing.T) {
	const secret = "fixture-secret-password"
	for _, uri := range []string{
		"trojan://" + secret + "@[fixture.invalid:443",
		"http://fixture-user:" + secret + "@fixture.invalid:notaport",
		"vmess://" + secret + "@[fixture.invalid:443",
		"ssr://" + secret + "!invalid-base64",
	} {
		_, err := buildNodeMapping(nodeConfigForTest("fixture", uri), "fixture", false)
		if err == nil {
			t.Fatalf("malformed URI unexpectedly accepted")
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "fixture-user") {
			t.Fatalf("credential leaked in error: %v", err)
		}
	}
	if _, err := buildVMessMappingFromURL("vmess://"+secret+"@[fixture.invalid:443", false); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("VMess parse error did not redact credentials: %v", err)
	}
}

func TestUpstreamPortBoundsAndHTTPSDefault(t *testing.T) {
	for _, scheme := range []string{"vless", "trojan", "anytls", "socks5", "http", "https", "tuic", "hysteria2"} {
		for _, port := range []string{"0", "65536", "99999"} {
			uri := scheme + "://uuid:password@fixture.invalid:" + port
			_, err := buildURIMapping(uri, false)
			if err == nil {
				t.Fatalf("%s accepted invalid port %s", scheme, port)
			}
		}
	}
	mapping, err := buildURIMapping("https://fixture.invalid", false)
	if err != nil {
		t.Fatalf("https mapping: %v", err)
	}
	if mapping["port"] != 443 || mapping["tls"] != true {
		t.Fatalf("HTTPS default = port %v tls %v", mapping["port"], mapping["tls"])
	}
	if _, err := Build(nil); err == nil {
		t.Fatal("nil config must return error")
	}
}

func TestVMessBase64VariantsAndPort(t *testing.T) {
	json := []byte(`{"add":"fixture.invalid","id":"11111111-1111-1111-1111-111111111111","port":443,"ps":"中文","net":"tcp"}`)
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		mapping, err := buildVMessMapping("vmess://"+encoding.EncodeToString(json)+"#display", false)
		if err != nil || mapping["port"] != 443 {
			t.Fatalf("base64 variant failed: %v", err)
		}
	}
	uri := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"fixture.invalid","id":"uuid","port":65536}`))
	if _, err := buildVMessMapping(uri, false); err == nil {
		t.Fatal("oversize VMess port accepted")
	}
}
