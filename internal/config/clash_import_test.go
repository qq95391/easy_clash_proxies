package config

import (
	"strings"
	"testing"
)

func TestParseClashProxiesKeepsSupportedAndSkipsUnknown(t *testing.T) {
	doc := `proxies:
  - name: ss-1
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: pw
  - name: bogus-1
    type: totally-unknown-proto
    server: 5.6.7.8
    port: 1000
`
	nodes, err := ParseClashProxies([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 {
		t.Fatalf("unsupported type must be skipped, got %+v", nodes)
	}
	if nodes[0].Name != "ss-1" || !strings.HasPrefix(nodes[0].URI, "ss://") {
		t.Fatalf("unexpected node: %+v", nodes[0])
	}
}

func TestParseClashProxiesPreservesRawMihomoProtocols(t *testing.T) {
	doc := `proxies:
  - name: wg-1
    type: wireguard
    server: 5.6.7.8
    port: 1000
    ip: 10.0.0.2
    private-key: fixture-private-key
    public-key: fixture-public-key
  - name: snell-1
    type: snell
    server: 9.9.9.9
    port: 443
    psk: fixture-psk
    version: 4
`
	nodes, err := ParseClashProxies([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected raw-preserved nodes, got %+v", nodes)
	}
	for _, node := range nodes {
		if len(node.RawProxy) == 0 || !strings.HasPrefix(node.URI, "clash://") {
			t.Fatalf("raw proxy not preserved: %+v", node)
		}
	}
	if nodes[0].RawProxy["type"] != "wireguard" || nodes[1].RawProxy["type"] != "snell" {
		t.Fatalf("raw proxy mapping changed: %+v %+v", nodes[0].RawProxy, nodes[1].RawProxy)
	}
}

func TestParseClashProxiesRejectsDocumentWithoutProxies(t *testing.T) {
	if _, err := ParseClashProxies([]byte("rules:\n  - MATCH,DIRECT\n")); err == nil {
		t.Fatal("expected an error for a document without proxies")
	}
}
