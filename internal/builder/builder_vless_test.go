package builder

import (
	"strings"
	"testing"

	"easy_clash_proxies/internal/config"
)

// A bare-minimum valid UUID for VLESS URIs.
const testVLESSUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

func TestBuildNodeMapping_VLESSInvalidPacketEncodingRejected(t *testing.T) {
	uri := "vless://" + testVLESSUUID + "@example.com:443?packetEncoding=packet#Bad"
	_, err := buildNodeMapping(config.NodeConfig{Name: "bad-vless", URI: uri}, "bad-vless", false)
	if err == nil {
		t.Fatalf("expected error for unsupported packetEncoding, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported packetEncoding") {
		t.Fatalf("expected unsupported packetEncoding error, got %v", err)
	}
}

func TestBuildNodeMapping_VLESSValidPacketEncodingAccepted(t *testing.T) {
	for _, enc := range []string{"xudp", "packetaddr"} {
		uri := "vless://" + testVLESSUUID + "@example.com:443?packetEncoding=" + enc + "#Good"
		mapping, err := buildNodeMapping(config.NodeConfig{Name: "ok-vless", URI: uri}, "ok-vless", false)
		if err != nil {
			t.Fatalf("packetEncoding %q: unexpected error: %v", enc, err)
		}
		if mapping["type"] != "vless" {
			t.Fatalf("packetEncoding %q: expected type vless, got %v", enc, mapping["type"])
		}
		if mapping["packet-encoding"] != enc {
			t.Fatalf("packetEncoding %q: not propagated, got %v", enc, mapping["packet-encoding"])
		}
		upstream, err := newMihomoUpstream(mapping)
		if err != nil {
			t.Fatalf("packetEncoding %q: mihomo rejected mapping: %v", enc, err)
		}
		_ = upstream.Close()
	}
}

func TestBuildNodeMapping_VLESSNoPacketEncoding(t *testing.T) {
	uri := "vless://" + testVLESSUUID + "@example.com:443#Plain"
	mapping, err := buildNodeMapping(config.NodeConfig{Name: "plain-vless", URI: uri}, "plain-vless", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := mapping["packet-encoding"]; ok {
		t.Fatalf("expected no packet-encoding, got %v", mapping["packet-encoding"])
	}
	upstream, err := newMihomoUpstream(mapping)
	if err != nil {
		t.Fatalf("mihomo rejected mapping: %v", err)
	}
	_ = upstream.Close()
}

func TestBuildNodeMapping_VLESSRealityAndXHTTP(t *testing.T) {
	// 32-byte raw URL-safe base64 public key.
	pbk := "2vT9Vb4n1v3oZ1wMwh9bqG6sQeY4O2nY8kqS3Vr1c0A"
	uri := "vless://" + testVLESSUUID + "@example.com:443?security=reality&pbk=" + pbk + "&sid=abcd&type=xhttp&path=/x&host=cdn.example.com&mode=packet-up"
	mapping, err := buildURIMapping(uri, false)
	if err != nil {
		t.Fatalf("build mapping: %v", err)
	}
	if mapping["tls"] != true {
		t.Fatalf("expected tls=true for reality, got %v", mapping["tls"])
	}
	reality, ok := mapping["reality-opts"].(map[string]any)
	if !ok || reality["public-key"] == "" || reality["short-id"] != "abcd" {
		t.Fatalf("reality opts not mapped: %+v", mapping["reality-opts"])
	}
	if mapping["network"] != "xhttp" {
		t.Fatalf("network = %v, want xhttp", mapping["network"])
	}
	if mapping["client-fingerprint"] != "chrome" {
		t.Fatalf("default reality fingerprint = %v, want chrome", mapping["client-fingerprint"])
	}
}
