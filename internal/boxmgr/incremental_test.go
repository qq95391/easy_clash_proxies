package boxmgr

import (
	"errors"
	"testing"
	"time"

	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/monitor"
	"easy_clash_proxies/internal/outbound/pool"
)

func TestIncrementalApplyPreservesUnchangedNodeFailureState(t *testing.T) {
	a, b := newSessionLocalUpstream(t, "node-a"), newSessionLocalUpstream(t, "node-b")
	m, _ := startSessionLocalManager(t, a, b, nil)

	// Manually blacklist node-a and verify the blacklist lives in pool shared state.
	const ban = 30 * time.Minute
	if err := m.monitorMgr.ManualBlacklist("node-a", ban); err != nil {
		t.Fatalf("manual blacklist: %v", err)
	}
	before := m.monitorMgr.Snapshot()
	if len(before) != 2 {
		t.Fatalf("expected 2 monitored nodes, got %d", len(before))
	}
	entryA := findSnapshot(before, "node-a")
	if entryA == nil || !entryA.Blacklisted {
		t.Fatalf("node-a not blacklisted before apply: %+v", entryA)
	}

	// Add a new node incrementally.
	newCfg := m.CurrentConfig()
	newCfg.Nodes = append(newCfg.Nodes, config.NodeConfig{Name: "node-c", URI: a.URI()})
	if err := m.Reload(newCfg); err != nil {
		t.Fatalf("incremental apply: %v", err)
	}

	after := m.monitorMgr.Snapshot()
	if len(after) != 3 {
		t.Fatalf("expected 3 monitored nodes after add, got %d", len(after))
	}
	entryAAfter := findSnapshot(after, "node-a")
	if entryAAfter == nil || !entryAAfter.Blacklisted {
		t.Fatalf("unchanged node-a lost its blacklist after incremental apply: %+v", entryAAfter)
	}
	// The upstream instance for node-a/b must be reused (no rebuild).
	newRT := m.currentBox
	if newRT.plan.Nodes["node-a"] == nil || !newRT.plan.Nodes["node-a"].Reused {
		t.Fatal("unchanged node-a upstream was rebuilt instead of reused")
	}
	if newRT.plan.Nodes["node-b"] == nil || !newRT.plan.Nodes["node-b"].Reused {
		t.Fatal("unchanged node-b upstream was rebuilt instead of reused")
	}
	if newRT.plan.Nodes["node-c"] == nil || newRT.plan.Nodes["node-c"].Reused {
		t.Fatal("newly added node-c was not instantiated")
	}
}

func TestIncrementalApplyRemovesNodeAndSharedState(t *testing.T) {
	a, b := newSessionLocalUpstream(t, "node-a"), newSessionLocalUpstream(t, "node-b")
	m, _ := startSessionLocalManager(t, a, b, nil)

	newCfg := m.CurrentConfig()
	kept := make([]config.NodeConfig, 0, 1)
	for _, n := range newCfg.Nodes {
		if n.Name == "node-a" {
			kept = append(kept, n)
		}
	}
	newCfg.Nodes = kept
	if err := m.Reload(newCfg); err != nil {
		t.Fatalf("incremental apply remove: %v", err)
	}
	if snaps := m.monitorMgr.Snapshot(); len(snaps) != 1 || snaps[0].Tag != "node-a" {
		t.Fatalf("removed node still monitored: %+v", snaps)
	}
	if m.currentBox.plan.Nodes["node-b"] != nil {
		t.Fatal("removed node-b still present in plan")
	}
}

func TestIncrementalApplyFailureKeepsRuntimeAndState(t *testing.T) {
	a, b := newSessionLocalUpstream(t, "node-a"), newSessionLocalUpstream(t, "node-b")
	m, cfg := startSessionLocalManager(t, a, b, nil)
	oldRT := m.currentBox
	if err := m.monitorMgr.ManualBlacklist("node-a", 30*time.Minute); err != nil {
		t.Fatal(err)
	}

	invalid := m.CurrentConfig()
	invalid.Nodes = []config.NodeConfig{{Name: "invalid", URI: "unsupported://fixture"}}
	if err := m.Reload(invalid); err == nil {
		t.Fatal("invalid incremental apply unexpectedly succeeded")
	}
	if m.currentBox != oldRT {
		t.Fatal("failed apply replaced the resident runtime")
	}
	if entry := findSnapshot(m.monitorMgr.Snapshot(), "node-a"); entry == nil || !entry.Blacklisted {
		t.Fatalf("failed apply lost node blacklist: %+v", entry)
	}
	// node-a is blacklisted, so routing still works via node-b.
	if got := sessionLocalHTTPNode(t, cfg, "wang.rollback"); got != "node-b" {
		t.Fatalf("failed apply disrupted routing: %q, want node-b", got)
	}
}

func findSnapshot(snaps []monitor.Snapshot, tag string) *monitor.Snapshot {
	for i := range snaps {
		if snaps[i].Tag == tag {
			return &snaps[i]
		}
	}
	return nil
}

var _ = errors.New
var _ = pool.DeleteSharedState
