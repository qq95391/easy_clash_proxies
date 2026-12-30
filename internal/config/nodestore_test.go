package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadMigratesLegacyNodesIntoUnifiedStore(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	uriA := "trojan://pw@a.example:443#A"
	uriM := "http://1.2.3.4:8080#mapped"
	if err := os.WriteFile(cfgPath, []byte("nodes_file: nodes.txt\nmanagement:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nodes.txt"), []byte(uriA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extension_nodes.txt"), []byte(uriM+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Nodes) != 2 {
		t.Fatalf("migrated nodes = %d, want 2 (%+v)", len(cfg.Nodes), cfg.Nodes)
	}
	owners := map[string]NodeConfig{}
	for _, node := range cfg.Nodes {
		owners[node.Name] = node
		if node.Port == 0 {
			t.Errorf("migrated node %q has no port", node.Name)
		}
	}
	if owners["A"].Owner != OwnerConfig || owners["A"].Source != NodeSourceFile {
		t.Fatalf("manual node mislabelled: %+v", owners["A"])
	}
	if owners["mapped"].Owner != OwnerExtension || !owners["mapped"].Source.IsExtension() {
		t.Fatalf("extension node mislabelled: %+v", owners["mapped"])
	}
	data, err := os.ReadFile(filepath.Join(dir, "nodes.json"))
	if err != nil {
		t.Fatalf("nodes.json missing after migration: %v", err)
	}
	if !strings.Contains(string(data), uriA) || !strings.Contains(string(data), uriM) {
		t.Fatalf("unified store missing migrated nodes: %s", data)
	}
	cfgData, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(cfgData), "trojan://") {
		t.Fatalf("legacy inline nodes must be retired from config.yaml: %s", cfgData)
	}
}

func TestStoreIsAuthoritativeAfterMigration(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("nodes_file: nodes.txt\nmanagement:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	uriA := "trojan://pw@a.example:443#A"
	if err := os.WriteFile(filepath.Join(dir, "nodes.txt"), []byte(uriA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgPath); err != nil {
		t.Fatal(err)
	}
	// Retired nodes.txt edits must be ignored once nodes.json exists.
	if err := os.WriteFile(filepath.Join(dir, "nodes.txt"), []byte("trojan://pw@legacy.example:443#legacy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Nodes) != 1 || cfg.Nodes[0].Name != "A" {
		t.Fatalf("retired nodes.txt was re-read: %+v", cfg.Nodes)
	}
}

func TestSaveNodesKeepsIgnoredExtensionRecords(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("management:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Nodes: []NodeConfig{{Name: "manual", URI: "trojan://pw@m.example:443#manual", Source: NodeSourceInline}}}
	cfg.SetFilePath(cfgPath)
	storePath := cfg.NodeStorePath()
	if _, err := UpdateNodeStore(storePath, func([]NodeConfig) ([]NodeConfig, error) {
		return []NodeConfig{
			{Name: "manual", URI: "trojan://pw@m.example:443#manual", Source: NodeSourceInline, Owner: OwnerConfig},
			{Name: "mapped", URI: "http://1.2.3.4:8080#mapped", Source: NodeSourceMapping, Owner: OwnerExtension, Ignored: true},
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SaveNodes(); err != nil {
		t.Fatal(err)
	}
	records, err := ReadNodeStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	ignored := false
	for _, rec := range records {
		if rec.Name == "mapped" && rec.Ignored && rec.Source == NodeSourceMapping {
			ignored = true
		}
	}
	if !ignored {
		t.Fatalf("ignored extension record lost after save: %+v", records)
	}
}

func TestLoadExcludesIgnoredExtensionRecordsFromRuntime(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("management:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Nodes: []NodeConfig{{Name: "manual", URI: "trojan://pw@m.example:443#manual", Source: NodeSourceInline}}}
	cfg.SetFilePath(cfgPath)
	storePath := cfg.NodeStorePath()
	if _, err := UpdateNodeStore(storePath, func([]NodeConfig) ([]NodeConfig, error) {
		return []NodeConfig{
			{Name: "manual", URI: "trojan://pw@m.example:443#manual", Source: NodeSourceInline, Owner: OwnerConfig},
			{Name: "mapped", URI: "http://1.2.3.4:8080#mapped", Source: NodeSourceMapping, Owner: OwnerExtension, Ignored: true},
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Nodes) != 1 || loaded.Nodes[0].Name != "manual" {
		t.Fatalf("ignored extension node entered runtime: %+v", loaded.Nodes)
	}
	records, _ := ReadNodeStore(storePath)
	if len(records) != 2 {
		t.Fatalf("ignored record must stay in store for audit: %+v", records)
	}
}

func TestLoadResolvesRelativeGeoIPPathAgainstConfigDir(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	uri := "trojan://pw@a.example:443#A"
	content := "management:\n  enabled: false\ngeoip:\n  enabled: true\n  database_path: ./GeoLite2-Country.mmdb\nnodes:\n  - name: A\n    uri: " + uri + "\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "GeoLite2-Country.mmdb")
	if cfg.GeoIP.DatabasePath != want {
		t.Fatalf("geoip database_path = %q, want %q", cfg.GeoIP.DatabasePath, want)
	}
}
