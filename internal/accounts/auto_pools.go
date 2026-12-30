package accounts

import (
	"sort"
	"strings"
	"time"

	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/quality"
)

// AutoRegionPoolsEnabled reports the persisted auto-region-pool toggle.
func (s *Store) AutoRegionPoolsEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.AutoRegionPools
}

// SetAutoRegionPools toggles automatic pools grouped by exit-IP country and
// rebuilds them immediately when enabling.
func (s *Store) SetAutoRegionPools(enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireWritable(); err != nil {
		return err
	}
	next := cloneFile(s.data)
	next.AutoRegionPools = enabled
	if enabled {
		syncAutoRegionPoolsLocked(&next)
	}
	if err := s.commit(next, "set_auto_region_pools", boolWord(enabled)); err != nil {
		return err
	}
	return nil
}

// SyncAutoRegionPools reconciles auto-region pools with the latest unified
// quality records. It is a no-op when the toggle is off or the store has no
// persistent path; manual pools are never touched.
func (s *Store) SyncAutoRegionPools() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.data.AutoRegionPools || s.path == "" {
		return nil
	}
	next := cloneFile(s.data)
	if !syncAutoRegionPoolsLocked(&next) {
		return nil
	}
	return s.commit(next, "sync_auto_pools", "region")
}

func boolWord(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

// syncAutoRegionPoolsLocked groups nodes by exit country code from the unified
// quality store. Only known country codes create pools (no unknown bucket).
// It returns true when the pool list changed.
func syncAutoRegionPoolsLocked(file *config.AccountsFile) bool {
	groups := make(map[string]map[string]bool)
	for _, rec := range quality.Default().All() {
		cc := strings.ToUpper(strings.TrimSpace(rec.Result.CountryCode))
		if cc == "" || cc == "UNKNOWN" || cc == "OTHER" {
			continue
		}
		tag := strings.TrimSpace(rec.Tag)
		if tag == "" {
			tag = config.SanitizeNodeTag(rec.Name)
		}
		if tag == "" {
			continue
		}
		if groups[cc] == nil {
			groups[cc] = make(map[string]bool)
		}
		groups[cc][tag] = true
	}
	// Manual pool names must not be overwritten by generated pools.
	manualNames := make(map[string]bool)
	for _, pool := range file.Pools {
		if pool.AutoRegion == "" {
			manualNames[pool.Name] = true
		}
	}
	existingAuto := make(map[string]config.AccountPoolRecord)
	for _, pool := range file.Pools {
		if pool.AutoRegion != "" {
			existingAuto[pool.Name] = pool
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	kept := make([]config.AccountPoolRecord, 0, len(file.Pools))
	for _, pool := range file.Pools {
		if pool.AutoRegion == "" {
			kept = append(kept, pool)
		}
	}
	countries := make([]string, 0, len(groups))
	for cc := range groups {
		countries = append(countries, cc)
	}
	sort.Strings(countries)
	for _, cc := range countries {
		name := "auto-" + strings.ToLower(cc)
		if manualNames[name] {
			continue
		}
		nodes := make([]string, 0, len(groups[cc]))
		for tag := range groups[cc] {
			nodes = append(nodes, tag)
		}
		sort.Strings(nodes)
		record := config.AccountPoolRecord{
			Name: name, Nodes: nodes, Fallback: "none", Enabled: true,
			Note: "自动按出口地域分组（" + cc + "）", AutoRegion: cc, UpdatedAt: now,
		}
		if prev, ok := existingAuto[name]; ok {
			record.CreatedAt = prev.CreatedAt
			if !samePoolContent(prev, record) {
				record.UpdatedAt = now
			} else {
				record.UpdatedAt = prev.UpdatedAt
			}
		} else {
			record.CreatedAt = now
		}
		kept = append(kept, record)
	}
	if samePoolList(file.Pools, kept) {
		return false
	}
	file.Pools = kept
	return true
}

func samePoolContent(a, b config.AccountPoolRecord) bool {
	if a.Name != b.Name || a.Fallback != b.Fallback || a.Enabled != b.Enabled || a.Note != b.Note || a.AutoRegion != b.AutoRegion {
		return false
	}
	if len(a.Nodes) != len(b.Nodes) {
		return false
	}
	for i := range a.Nodes {
		if a.Nodes[i] != b.Nodes[i] {
			return false
		}
	}
	return true
}

func samePoolList(a, b []config.AccountPoolRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !samePoolContent(a[i], b[i]) {
			return false
		}
	}
	return true
}
