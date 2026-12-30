package ext

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"easy_clash_proxies/internal/config"
)

func TestInitialNodesUsesUnifiedStoreWithoutNetwork(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("management:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.SetFilePath(cfgPath)
	if _, err := config.UpdateNodeStore(cfg.NodeStorePath(), func([]config.NodeConfig) ([]config.NodeConfig, error) {
		return []config.NodeConfig{
			{Name: "mapped", URI: "http://1.2.3.4:8080#mapped", Source: config.NodeSourceMapping, Owner: config.OwnerExtension},
			{Name: "free", URI: "socks5://5.6.7.8:1080#free", Source: config.NodeSourceFreePool, Owner: config.OwnerExtension},
			{Name: "manual", URI: "trojan://pw@m.example:443#manual", Source: config.NodeSourceInline, Owner: config.OwnerConfig},
			{Name: "ignored", URI: "http://9.9.9.9:80#ignored", Source: config.NodeSourceMapping, Owner: config.OwnerExtension, Ignored: true},
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	// No registry/verifier: any network attempt would panic, so passing proves
	// startup is purely a store read.
	o := &Orchestrator{cfg: cfg, ext: config.ExtensionConfig{Enabled: true}}
	nodes, err := o.InitialNodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("stored extension nodes = %d, want 2 (%+v)", len(nodes), nodes)
	}
	o.mu.RLock()
	admitted := len(o.admitted)
	o.mu.RUnlock()
	if admitted != 2 {
		t.Fatalf("admitted = %d, want the stored extension set", admitted)
	}

	// A missing store is a normal cold start, not an error.
	emptyDir := t.TempDir()
	emptyCfgPath := filepath.Join(emptyDir, "config.yaml")
	if err := os.WriteFile(emptyCfgPath, []byte("management:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyCfg := &config.Config{}
	emptyCfg.SetFilePath(emptyCfgPath)
	empty := &Orchestrator{cfg: emptyCfg, ext: config.ExtensionConfig{Enabled: true}}
	if nodes, err := empty.InitialNodes(context.Background()); err != nil || len(nodes) != 0 {
		t.Fatalf("cold start = %v/%d, want nil/0", err, len(nodes))
	}
}
