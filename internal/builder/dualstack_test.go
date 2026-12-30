package builder

import (
	"testing"

	"easy_clash_proxies/internal/config"
	poolout "easy_clash_proxies/internal/outbound/pool"
)

func dualStackConfig(nodes []config.NodeConfig, fallback string) *config.Config {
	return &config.Config{
		// A legacy value must be ignored: dual-stack is fixed.
		LogLevel:  "error",
		Listener:  config.ListenerConfig{Address: "127.0.0.1", Port: 2323},
		MultiPort: config.MultiPortConfig{Address: "127.0.0.1", BasePort: 24000},
		Pool:      config.PoolConfig{Mode: "sequential", Fallback: fallback},
		Nodes:     nodes,
	}
}

func TestNormalizeForcesDualStack(t *testing.T) {
	cfg := dualStackConfig([]config.NodeConfig{{Name: "one", URI: "http://127.0.0.1:8080"}}, "")
	if err := cfg.NormalizeWithPortMap(nil); err != nil {
		t.Fatal(err)
	}
	if cfg.Nodes[0].Port == 0 {
		t.Fatal("per-node port must be assigned in dual-stack")
	}
}

func TestBuildAlwaysEnablesPoolAndPerNodeInbounds(t *testing.T) {
	cfg := dualStackConfig([]config.NodeConfig{{Name: "one", URI: "http://127.0.0.1:8080"}}, "")
	if err := cfg.NormalizeWithPortMap(nil); err != nil {
		t.Fatal(err)
	}
	plan, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	var mainFound, perNodeFound bool
	for _, in := range plan.Inbounds {
		if in.Key == "main" {
			mainFound = true
		}
		if in.Key == "node:one" && in.ListenPort == cfg.Nodes[0].Port {
			perNodeFound = true
		}
	}
	if !perNodeFound {
		t.Fatalf("per-node inbound missing: %+v", plan.Inbounds)
	}
	if !mainFound {
		t.Fatalf("shared pool inbound missing: %+v", plan.Inbounds)
	}
	if len(plan.Pools) < 2 {
		t.Fatalf("expected main and per-node pools, got %+v", plan.Pools)
	}
}

func TestEmptyPoolWithDirectFallbackBootsDirect(t *testing.T) {
	cfg := dualStackConfig(nil, "direct")
	if err := cfg.NormalizeWithPortMap(nil); err != nil {
		t.Fatalf("empty pool must be legal with fallback=direct: %v", err)
	}
	plan, err := Build(cfg)
	if err != nil {
		t.Fatalf("build must fall back to direct: %v", err)
	}
	defer plan.Close()
	if !plan.DirectFallback {
		t.Fatal("plan must report direct fallback")
	}
	foundDirect := false
	for _, p := range plan.Pools {
		if p.Tag == poolout.Tag && p.Options.Fallback == "direct" && len(p.Options.Members) == 0 {
			foundDirect = true
		}
	}
	if !foundDirect {
		t.Fatalf("direct fallback pool missing: %+v", plan.Pools)
	}
	if len(plan.Inbounds) == 0 || plan.Inbounds[0].TargetPool != poolout.Tag {
		t.Fatalf("main inbound must target direct pool: %+v", plan.Inbounds)
	}
}

func TestEmptyPoolWithoutDirectFallbackStillFails(t *testing.T) {
	cfg := dualStackConfig(nil, "none")
	if err := cfg.NormalizeWithPortMap(nil); err == nil {
		t.Fatal("empty pool without fallback=direct must be rejected")
	}
}
