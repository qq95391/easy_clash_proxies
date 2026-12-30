package builder

import (
	"strings"
	"testing"
)

func TestBuildNodeMapping_ShadowsocksLegacyWholePayloadBase64(t *testing.T) {
	mapping, err := buildNodeMapping(nodeConfigForTest("test-ss", "ss://YWVzLTI1Ni1nY206dGVzdC1wYXNzd29yZEBleGFtcGxlLmNvbTo4Mzg4#Synthetic-Node@example.net:8388"), "test-ss", false)
	if err != nil {
		t.Fatalf("build node mapping failed: %v", err)
	}
	if mapping["type"] != "ss" {
		t.Fatalf("expected type ss, got %v", mapping["type"])
	}
	if mapping["cipher"] != "aes-256-gcm" {
		t.Fatalf("expected cipher aes-256-gcm, got %v", mapping["cipher"])
	}
	if mapping["password"] != "test-password" {
		t.Fatalf("expected decoded password, got %v", mapping["password"])
	}
	if mapping["server"] != "example.com" {
		t.Fatalf("expected server example.com, got %v", mapping["server"])
	}
	if mapping["port"] != 8388 {
		t.Fatalf("expected port 8388, got %v", mapping["port"])
	}
	upstream, err := newMihomoUpstream(mapping)
	if err != nil {
		t.Fatalf("mihomo rejected shadowsocks mapping: %v", err)
	}
	_ = upstream.Close()
}

func TestBuildNodeMapping_ShadowsocksPluginStillUnsupported(t *testing.T) {
	_, err := buildNodeMapping(nodeConfigForTest("test-ss", "ss://aes-256-gcm:password@example.com:8388?plugin=v2ray-plugin"), "test-ss", false)
	if err == nil {
		t.Fatalf("expected plugin error, got nil")
	}
	if !strings.Contains(err.Error(), "shadowsocks plugin not supported") {
		t.Fatalf("expected plugin unsupported error, got %v", err)
	}
}
