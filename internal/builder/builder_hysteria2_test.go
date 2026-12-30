package builder

import (
	"net/url"
	"testing"
)

func TestBuildNodeMapping_Hysteria2PortRangeInRawURI(t *testing.T) {
	mapping, err := buildNodeMapping(nodeConfigForTest("test-hy2", "hysteria2://secret@example.com:10000-20000?sni=hy2.example.com"), "test-hy2", false)
	if err != nil {
		t.Fatalf("build node mapping failed: %v", err)
	}
	if mapping["server"] != "example.com" {
		t.Fatalf("expected server example.com, got %v", mapping["server"])
	}
	if mapping["port"] != 443 {
		t.Fatalf("expected default server port 443, got %v", mapping["port"])
	}
	if mapping["ports"] != "10000-20000" {
		t.Fatalf("expected ports 10000-20000, got %v", mapping["ports"])
	}
	if mapping["sni"] != "hy2.example.com" {
		t.Fatalf("expected sni hy2.example.com, got %v", mapping["sni"])
	}
	upstream, err := newMihomoUpstream(mapping)
	if err != nil {
		t.Fatalf("mihomo rejected hysteria2 mapping: %v", err)
	}
	_ = upstream.Close()
}

func TestBuildHysteria2Mapping_PortsFromQuery(t *testing.T) {
	u, err := url.Parse("hysteria2://secret@example.com:443?ports=10000-20000,30000")
	if err != nil {
		t.Fatalf("parse uri failed: %v", err)
	}
	mapping, err := buildHysteria2Mapping(u, false)
	if err != nil {
		t.Fatalf("build hysteria2 mapping failed: %v", err)
	}
	if mapping["ports"] != "10000-20000,30000" {
		t.Fatalf("unexpected ports: %v", mapping["ports"])
	}
	mapping["name"] = "test-hy2"
	upstream, err := newMihomoUpstream(mapping)
	if err != nil {
		t.Fatalf("mihomo rejected hysteria2 mapping: %v", err)
	}
	_ = upstream.Close()
}
