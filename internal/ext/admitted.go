package ext

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/logs"
)

// mergeAdmittedWithCapacity keeps every admitted node (source absence is not a
// removal reason), stamps AddedAt when a node first enters, and only enforces
// the configured extension.max_nodes capacity limit.
func (o *Orchestrator) mergeAdmittedWithCapacity(prev, admitted, collection []config.NodeConfig, ext config.ExtensionConfig, now time.Time) []config.NodeConfig {
	nowText := now.UTC().Format(time.RFC3339)
	prevByKey := make(map[string]config.NodeConfig, len(prev))
	for _, node := range prev {
		if key := nodeIdentity(node); key != "" {
			prevByKey[key] = node
		}
	}
	fresh := make(map[string]bool, len(collection))
	for _, node := range collection {
		if key := nodeIdentity(node); key != "" {
			fresh[key] = true
		}
	}
	out := make([]config.NodeConfig, 0, len(prev)+len(admitted))
	have := make(map[string]bool, len(prev)+len(admitted))
	for _, node := range admitted {
		key := nodeIdentity(node)
		if key == "" || have[key] {
			continue
		}
		if old, ok := prevByKey[key]; ok && old.AddedAt != "" {
			node.AddedAt = old.AddedAt
		}
		if node.AddedAt == "" {
			node.AddedAt = nowText
		}
		out = append(out, node)
		have[key] = true
	}
	for _, node := range prev {
		key := nodeIdentity(node)
		if key == "" || have[key] {
			continue
		}
		if node.AddedAt == "" {
			node.AddedAt = nowText
		}
		out = append(out, node)
		have[key] = true
	}
	capacity := ext.EffectiveMaxNodes()
	if capacity <= 0 || len(out) <= capacity {
		return out
	}
	// Eviction order under capacity pressure: nodes absent from the latest
	// collection first, then oldest entry time first.
	sort.SliceStable(out, func(i, j int) bool {
		fi := fresh[nodeIdentity(out[i])]
		fj := fresh[nodeIdentity(out[j])]
		if fi != fj {
			return !fi
		}
		ai, aj := out[i].AddedAt, out[j].AddedAt
		if ai == "" {
			ai = "0000"
		}
		if aj == "" {
			aj = "0000"
		}
		if ai != aj {
			return ai < aj
		}
		return out[i].Name < out[j].Name
	})
	dropped := len(out) - capacity
	for idx := 0; idx < dropped; idx++ {
		log.Printf("[extension] capacity limit %d: evicted %s (entered %s)", capacity, out[idx].Name, out[idx].AddedAt)
	}
	return out[dropped:]
}

// ignoredExtensionKeys returns persisted operator-ignored extension records.
func (o *Orchestrator) ignoredExtensionKeys() (map[string]bool, map[string]bool) {
	byName := make(map[string]bool)
	byKey := make(map[string]bool)
	path := o.cfg.NodeStorePath()
	if path == "" {
		return byName, byKey
	}
	records, err := config.ReadNodeStore(path)
	if err != nil {
		return byName, byKey
	}
	for _, rec := range records {
		if !rec.Source.IsExtension() || !rec.Ignored {
			continue
		}
		if rec.Name != "" {
			byName[rec.Name] = true
		}
		if key := nodeIdentity(rec); key != "" {
			byKey[key] = true
		}
	}
	return byName, byKey
}

func filterIgnoredCandidates(nodes []config.NodeConfig, byName, byKey map[string]bool) []config.NodeConfig {
	if len(byName) == 0 && len(byKey) == 0 {
		return nodes
	}
	out := make([]config.NodeConfig, 0, len(nodes))
	for _, node := range nodes {
		if byName[node.Name] || byKey[nodeIdentity(node)] {
			continue
		}
		out = append(out, node)
	}
	return out
}

// IgnoreNode persists an operator ignore for an extension node and publishes
// the reduced admitted set without waiting for the next source refresh.
func (o *Orchestrator) IgnoreNode(name string) (string, error) {
	path := o.cfg.NodeStorePath()
	if path == "" {
		return "", fmt.Errorf("node store path is unavailable")
	}
	rec, ok, err := config.IgnoreNode(path, name)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("未找到由扩展来源管理的节点: %s", strings.TrimSpace(name))
	}
	key := nodeIdentity(rec)
	o.mu.Lock()
	kept := make([]config.NodeConfig, 0, len(o.admitted))
	for _, node := range o.admitted {
		if node.Name == rec.Name || nodeIdentity(node) == key {
			continue
		}
		kept = append(kept, node)
	}
	o.admitted = append([]config.NodeConfig(nil), kept...)
	runtime := o.runtime
	o.mu.Unlock()

	// Add the endpoint to the persistent mapping blacklist so future refresh
	// rounds skip it even if the ignored record is later pruned.
	blacklist := o.blacklistStore()
	blacklist.put(candidateKey(rec), "ignored", ignoredNodeBlacklistTTL, time.Now())
	o.persistBlacklist()

	// System-level blacklist: stop routing new connections to this node in the
	// running instance. Do NOT reload here: existing connections stay intact and
	// the node is removed on the next reload (when admitted set is rebuilt).
	if lister, ok := runtime.(interface {
		BlacklistNodeByName(name string, duration time.Duration) error
	}); ok && lister != nil {
		if err := lister.BlacklistNodeByName(rec.Name, ignoredNodeBlacklistTTL); err != nil {
			log.Printf("[extension] system blacklist for %s: %v", rec.Name, err)
		}
	}
	log.Printf("[extension] ignored node %s: system+mapping blacklisted, will be removed after next reload", rec.Name)
	logs.Default().Add(logs.Entry{
		Level: logs.LevelInfo, Category: "admission", Source: "operator",
		Message: "ignored " + rec.Name + " (system+ mapping blacklist; removed on next reload)",
		Fields:  map[string]any{"node": rec.Name, "endpoint": candidateKey(rec), "outcome": "ignored"},
	})
	return rec.Name, nil
}

// ignoredNodeBlacklistTTL keeps operator-ignored nodes out of admission for a
// practically permanent period (the node store also records ignored=true).
const ignoredNodeBlacklistTTL = 50 * 365 * 24 * time.Hour
