package boxmgr

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/monitor"
)

func TestListConfigNodesIncludesExtensionButRejectsEditing(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("management:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Nodes: []config.NodeConfig{
		{Name: "manual", URI: "trojan://pw@m.example:443#manual", Source: config.NodeSourceInline, Owner: config.OwnerConfig},
		{Name: "mapped", URI: "http://1.2.3.4:8080#mapped", Source: config.NodeSourceMapping, Owner: config.OwnerExtension},
	}}
	cfg.SetFilePath(cfgPath)
	m := New(cfg, monitor.Config{})

	nodes, err := m.ListConfigNodes(context.Background())
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("node config page must list every runtime node, got %+v", nodes)
	}
	found := false
	for _, node := range nodes {
		if node.Name == "mapped" && node.Source == config.NodeSourceMapping {
			found = true
		}
	}
	if !found {
		t.Fatalf("extension node missing from config listing: %+v", nodes)
	}

	if _, err := m.UpdateNode(context.Background(), "mapped", config.NodeConfig{Name: "mapped", URI: "http://1.2.3.4:8080#mapped"}); err == nil || !strings.Contains(err.Error(), "扩展来源管理") {
		t.Fatalf("editing an extension node must be rejected, got %v", err)
	}
	if err := m.DeleteNode(context.Background(), "mapped"); err == nil || !strings.Contains(err.Error(), "扩展来源管理") {
		t.Fatalf("deleting an extension node must go through ignore, got %v", err)
	}
}
