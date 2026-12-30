package ext

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"easy_clash_proxies/internal/config"
)

func TestMergeAdmittedKeepsAbsentNodesAndStampsAddedAt(t *testing.T) {
	o := &Orchestrator{}
	now := time.Now().UTC()
	entered := now.Add(-48 * time.Hour).Format(time.RFC3339)
	prev := []config.NodeConfig{{
		Name: "absent", URI: "http://1.1.1.1:80#absent", Source: config.NodeSourceMapping, AddedAt: entered,
	}}
	admitted := []config.NodeConfig{{
		Name: "fresh", URI: "http://2.2.2.2:80#fresh", Source: config.NodeSourceMapping,
	}}
	collection := []config.NodeConfig{{
		Name: "fresh", URI: "http://2.2.2.2:80#fresh", Source: config.NodeSourceMapping,
	}}
	out := o.mergeAdmittedWithCapacity(prev, admitted, collection, config.ExtensionConfig{}, now)
	got := map[string]config.NodeConfig{}
	for _, node := range out {
		got[node.Name] = node
	}
	if len(out) != 2 {
		t.Fatalf("source absence must not remove nodes: %+v", out)
	}
	if node := got["absent"]; node.AddedAt != entered {
		t.Fatalf("existing node lost its entry time: %+v", node)
	}
	if node := got["fresh"]; node.AddedAt != now.Format(time.RFC3339) {
		t.Fatalf("new node must be stamped with entry time: %+v", node)
	}
}

func TestMergeAdmittedCapacityEvictsOldestAbsentFirst(t *testing.T) {
	o := &Orchestrator{}
	now := time.Now().UTC()
	prev := []config.NodeConfig{
		{Name: "old-absent", URI: "http://1.1.1.1:80#old-absent", Source: config.NodeSourceMapping,
			AddedAt: now.Add(-72 * time.Hour).Format(time.RFC3339)},
		{Name: "new-absent", URI: "http://2.2.2.2:80#new-absent", Source: config.NodeSourceMapping,
			AddedAt: now.Add(-1 * time.Hour).Format(time.RFC3339)},
	}
	admitted := []config.NodeConfig{
		{Name: "fresh", URI: "http://3.3.3.3:80#fresh", Source: config.NodeSourceMapping},
	}
	out := o.mergeAdmittedWithCapacity(prev, admitted, admitted, config.ExtensionConfig{MaxNodes: 2}, now)
	if len(out) != 2 {
		t.Fatalf("capacity cap not enforced: %+v", out)
	}
	for _, node := range out {
		if node.Name == "old-absent" {
			t.Fatalf("oldest absent node should be evicted first: %+v", out)
		}
	}
}

func TestMergeAdmittedCapacityCapsFreshNodesByEntryTime(t *testing.T) {
	o := &Orchestrator{}
	now := time.Now().UTC()
	prev := []config.NodeConfig{
		{Name: "old", URI: "http://1.1.1.1:80#old", Source: config.NodeSourceMapping,
			AddedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)},
	}
	admitted := []config.NodeConfig{
		{Name: "fresh", URI: "http://2.2.2.2:80#fresh", Source: config.NodeSourceMapping},
	}
	out := o.mergeAdmittedWithCapacity(prev, admitted, []config.NodeConfig{prev[0], admitted[0]}, config.ExtensionConfig{MaxNodes: 1}, now)
	if len(out) != 1 || out[0].Name != "fresh" {
		t.Fatalf("capacity eviction should keep newest entry first: %+v", out)
	}
}

func TestMergeAdmittedCapacityUnlimitedWhenNegative(t *testing.T) {
	o := &Orchestrator{}
	prev := []config.NodeConfig{
		{Name: "a", URI: "http://1.1.1.1:80#a", Source: config.NodeSourceMapping},
		{Name: "b", URI: "http://2.2.2.2:80#b", Source: config.NodeSourceMapping},
	}
	out := o.mergeAdmittedWithCapacity(prev, nil, nil, config.ExtensionConfig{MaxNodes: -1}, time.Now().UTC())
	if len(out) != 2 {
		t.Fatalf("negative max_nodes must mean unlimited: %+v", out)
	}
}

func TestIgnoreNodePersistsAndFiltersFutureCandidates(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("management:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.SetFilePath(cfgPath)
	path := cfg.NodeStorePath()
	mapped := config.NodeConfig{Name: "mapped", URI: "http://1.2.3.4:8080#mapped", Source: config.NodeSourceMapping, Owner: config.OwnerExtension}
	if _, err := config.UpdateNodeStore(path, func([]config.NodeConfig) ([]config.NodeConfig, error) {
		return []config.NodeConfig{
			{Name: "manual", URI: "trojan://pw@m.example:443#manual", Source: config.NodeSourceInline, Owner: config.OwnerConfig},
			mapped,
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	rt := &fakeIgnoreRuntime{}
	o := &Orchestrator{cfg: cfg, admitted: []config.NodeConfig{mapped}, runtime: rt}

	name, err := o.IgnoreNode("mapped")
	if err != nil || name != "mapped" {
		t.Fatalf("IgnoreNode = %q, %v", name, err)
	}
	o.mu.RLock()
	left := len(o.admitted)
	o.mu.RUnlock()
	if left != 0 {
		t.Fatalf("ignored node stayed admitted: %d", left)
	}
	records, _ := config.ReadNodeStore(path)
	foundIgnored := false
	for _, rec := range records {
		if rec.Name == "mapped" {
			foundIgnored = rec.Ignored
		}
	}
	if !foundIgnored {
		t.Fatalf("ignore flag not persisted: %+v", records)
	}
	if rt.reloads != 0 {
		t.Fatalf("IgnoreNode must not reload the core, got %d reload(s)", rt.reloads)
	}
	if rt.blacklisted != "mapped" {
		t.Fatalf("running node was not system-blacklisted: %q", rt.blacklisted)
	}
	if entry, blocked := o.blacklistStore().blocked(candidateKey(mapped), time.Now()); !blocked || entry.Reason != "ignored" {
		t.Fatalf("mapping blacklist entry missing: %+v %v", entry, blocked)
	}
	byName, byKey := o.ignoredExtensionKeys()
	candidates := filterIgnoredCandidates([]config.NodeConfig{
		mapped,
		{Name: "other", URI: "http://9.9.9.9:80#other", Source: config.NodeSourceMapping},
	}, byName, byKey)
	if len(candidates) != 1 || candidates[0].Name != "other" {
		t.Fatalf("ignored candidate not filtered: %+v", candidates)
	}
}

type fakeIgnoreRuntime struct {
	reloads     int
	blacklisted string
}

func (f *fakeIgnoreRuntime) CurrentConfig() *config.Config     { return nil }
func (f *fakeIgnoreRuntime) CurrentPortMap() map[string]uint16 { return map[string]uint16{} }
func (f *fakeIgnoreRuntime) ReloadWithPortMap(*config.Config, map[string]uint16) error {
	f.reloads++
	return nil
}
func (f *fakeIgnoreRuntime) BlacklistNodeByName(name string, _ time.Duration) error {
	f.blacklisted = name
	return nil
}
