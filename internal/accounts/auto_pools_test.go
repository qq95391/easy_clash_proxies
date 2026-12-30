package accounts

import (
	"path/filepath"
	"testing"

	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/quality"
	"easy_clash_proxies/internal/verify"
)

func TestAutoRegionPoolsGroupKnownCountriesAndKeepOnDisable(t *testing.T) {
	quality.Default().Reset()
	t.Cleanup(func() { quality.Default().Reset() })
	quality.Default().Upsert(quality.Record{Key: "k1", Name: "JP Node", Tag: "jp-node", Result: verify.Result{CountryCode: "JP"}})
	quality.Default().Upsert(quality.Record{Key: "k2", Name: "US Node", Tag: "us-node", Result: verify.Result{CountryCode: "us"}})
	quality.Default().Upsert(quality.Record{Key: "k3", Name: "Unknown", Tag: "unknown", Result: verify.Result{CountryCode: ""}})

	path := filepath.Join(t.TempDir(), "accounts.json")
	store := New(path, config.AccountsFile{})
	manual, err := store.CreatePool(PoolInput{Name: "manual", Nodes: []string{"m1"}, Fallback: "none"})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SetAutoRegionPools(true); err != nil {
		t.Fatal(err)
	}
	if !store.AutoRegionPoolsEnabled() {
		t.Fatal("toggle not persisted")
	}
	pools := map[string]config.AccountPoolRecord{}
	for _, pool := range store.Pools() {
		pools[pool.Name] = pool
	}
	if p := pools["auto-jp"]; p.AutoRegion != "JP" || len(p.Nodes) != 1 || p.Nodes[0] != "jp-node" {
		t.Fatalf("auto-jp pool wrong: %+v", p)
	}
	if p := pools["auto-us"]; p.AutoRegion != "US" || len(p.Nodes) != 1 || p.Nodes[0] != "us-node" {
		t.Fatalf("auto-us pool wrong: %+v", p)
	}
	if _, ok := pools["auto-unknown"]; ok {
		t.Fatal("unknown country must not create a pool")
	}
	if _, ok := pools[manual.Name]; !ok {
		t.Fatal("manual pool was removed")
	}
	if _, err := store.UpdatePool("auto-jp", PoolInput{Name: "auto-jp"}); err == nil {
		t.Fatal("auto pool must reject manual edits")
	}
	if err := store.DeletePool("auto-jp"); err == nil {
		t.Fatal("auto pool must reject manual deletion")
	}

	if err := store.SetAutoRegionPools(false); err != nil {
		t.Fatal(err)
	}
	if _, ok := mapPools(store.Pools())["auto-jp"]; !ok {
		t.Fatal("disabling must keep existing auto pools")
	}
}

func mapPools(pools []config.AccountPoolRecord) map[string]config.AccountPoolRecord {
	out := make(map[string]config.AccountPoolRecord, len(pools))
	for _, p := range pools {
		out[p.Name] = p
	}
	return out
}
