package builder

import (
	"net/url"
	"testing"
)

func TestBuildShadowsocksRMapping_RealURI(t *testing.T) {
	uri := "ssr://MTA3LjE1MS4xODIuMjUzOjgwODA6b3JpZ2luOnJjNC1tZDU6cGxhaW46TVRSbVJsQnlZbVY2UlROSVJGcDZjMDFQY2pZLz9ncm91cD1VMU5TVUhKdmRtbGtaWEkmcmVtYXJrcz04Si1IdXZDZmg3Z2dVMU5TTGVlLWp1V2J2UzFPUnVpbm8tbVVnZWlIcXVXSXR1V0pweTFEYUdGMFIxQlVMVlJwYTFSdmF5MVpiM1ZVZFdKbExURXdOeTR4TlRFdU1UZ3lMakkxTXpvNE1EZ3cmb2Jmc3BhcmFtPSZwcm90b3BhcmFtPQ"
	mapping, err := buildShadowsocksRMapping(uri)
	if err != nil {
		t.Fatalf("parse SSR URI: %v", err)
	}
	if mapping["server"] != "107.151.182.253" {
		t.Errorf("server = %v, want 107.151.182.253", mapping["server"])
	}
	if mapping["port"] != 8080 {
		t.Errorf("port = %v, want 8080", mapping["port"])
	}
	if mapping["protocol"] != "origin" {
		t.Errorf("protocol = %v, want origin", mapping["protocol"])
	}
	if mapping["cipher"] != "rc4-md5" {
		t.Errorf("cipher = %v, want rc4-md5", mapping["cipher"])
	}
	if mapping["obfs"] != "plain" {
		t.Errorf("obfs = %v, want plain", mapping["obfs"])
	}
	if mapping["password"] == "" {
		t.Error("password should not be empty")
	}
	mapping["name"] = "test-ssr"
	upstream, err := newMihomoUpstream(mapping)
	if err != nil {
		t.Fatalf("mihomo rejected SSR mapping: %v", err)
	}
	_ = upstream.Close()
}

func TestBuildShadowsocksRMapping_AuthAES128(t *testing.T) {
	uri := "ssr://MTE2LjE2Mi4xMjAuMjQ6NTYyOmF1dGhfYWVzMTI4X21kNTpjaGFjaGEyMC1pZXRmOnBsYWluOmJXSnNZVzVyTVhCdmNuUT0vP2dyb3VwPWFIUjBjSE02THk5Mk1uSmhlWE5sTG1OdmJRPT0mb2Jmc3BhcmFtPWRDNXRaUzkyY0c1b1lYUT0mcHJvdG9wYXJhbT1NamMwTkRVNmFtZHFaMnBuYW1kcVoycG4mcmVtYXJrcz04SitIcVBDZmg3TmZRMDVmNUxpdDVadTlMVDd3bjRldDhKK0hzRjlJUzEvcHBwbm11Szg5"
	mapping, err := buildShadowsocksRMapping(uri)
	if err != nil {
		t.Fatalf("parse SSR URI: %v", err)
	}
	if mapping["server"] != "116.162.120.24" {
		t.Errorf("server = %v, want 116.162.120.24", mapping["server"])
	}
	if mapping["port"] != 562 {
		t.Errorf("port = %v, want 562", mapping["port"])
	}
	if mapping["protocol"] != "auth_aes128_md5" {
		t.Errorf("protocol = %v, want auth_aes128_md5", mapping["protocol"])
	}
	if mapping["cipher"] != "chacha20-ietf" {
		t.Errorf("cipher = %v, want chacha20-ietf", mapping["cipher"])
	}
	if mapping["obfs-param"] == "" || mapping["obfs-param"] == nil {
		t.Error("obfs-param should not be empty")
	}
	if mapping["protocol-param"] == "" || mapping["protocol-param"] == nil {
		t.Error("protocol-param should not be empty")
	}
}

func TestBuildHysteriaMapping_RealURI(t *testing.T) {
	uri := "hysteria://5.83.129.153:20088?alpn=h3&auth=dongtaiwang.com&downmbps=1000&protocol=udp&insecure=1&peer=apple.com&upmbps=500#DE_test"
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("parse URL: %v", err)
	}
	mapping, err := buildHysteriaMapping(parsed, false)
	if err != nil {
		t.Fatalf("build hysteria mapping: %v", err)
	}
	if mapping["server"] != "5.83.129.153" {
		t.Errorf("server = %v, want 5.83.129.153", mapping["server"])
	}
	if mapping["port"] != 20088 {
		t.Errorf("port = %v, want 20088", mapping["port"])
	}
	if mapping["auth-str"] != "dongtaiwang.com" {
		t.Errorf("auth-str = %v, want dongtaiwang.com", mapping["auth-str"])
	}
	if mapping["up"] != "500 Mbps" {
		t.Errorf("up = %v, want 500 Mbps", mapping["up"])
	}
	if mapping["down"] != "1000 Mbps" {
		t.Errorf("down = %v, want 1000 Mbps", mapping["down"])
	}
	if mapping["sni"] != "apple.com" {
		t.Errorf("sni = %v, want apple.com", mapping["sni"])
	}
	if mapping["skip-cert-verify"] != true {
		t.Errorf("skip-cert-verify = %v, want true", mapping["skip-cert-verify"])
	}
	mapping["name"] = "test-hysteria"
	upstream, err := newMihomoUpstream(mapping)
	if err != nil {
		t.Fatalf("mihomo rejected hysteria mapping: %v", err)
	}
	_ = upstream.Close()
}

func TestBase64Decode_Variants(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"standard padded", "aGVsbG8=", "hello"},
		{"standard unpadded", "aGVsbG8", "hello"},
		{"url-safe", "aGVsbG8", "hello"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := base64Decode(tt.input)
			if err != nil {
				t.Fatalf("decode %q: %v", tt.input, err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
