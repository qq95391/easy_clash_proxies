package builder

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"easy_clash_proxies/internal/config"
	poolout "easy_clash_proxies/internal/outbound/pool"
)

func nodeConfigForTest(name, uri string) config.NodeConfig {
	return config.NodeConfig{Name: name, URI: uri}
}

func TestPrintedProxyLinksMaskPasswords(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	printProxyLinks(&config.Config{
		Listener:  config.ListenerConfig{Address: "::", Port: 2323, Username: "wang", Password: "sensitive-pool-password"},
		MultiPort: config.MultiPortConfig{Address: "::1", Username: "node", Password: "sensitive-multi-password"},
		Nodes:     []config.NodeConfig{{Name: "one", Port: 24000, Username: "direct", Password: "sensitive-node-password"}},
		Sticky:    config.StickyConfig{Enabled: true, Port: 2324},
	}, nil)
	for _, secret := range []string{"sensitive-pool-password", "sensitive-multi-password", "sensitive-node-password"} {
		if strings.Contains(output.String(), secret) {
			t.Fatal("password appeared in startup logs")
		}
	}
	if !strings.Contains(output.String(), "wang.SESSION") || !strings.Contains(output.String(), "[::1]:24000") {
		t.Fatal("session/IPv6 entry points missing")
	}
}

func TestBuildSessionRoutingMainEntry(t *testing.T) {
	for _, tc := range []struct {
		name        string
		username    string
		disabled    bool
		legacy      bool
		wantSession bool
	}{
		{name: "authenticated default", username: "wang", wantSession: true},
		{name: "legacy coexists", username: "wang", legacy: true, wantSession: true},
		{name: "anonymous unchanged"},
		{name: "explicitly disabled", username: "wang", disabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Listener: config.ListenerConfig{Address: "127.0.0.1", Port: 2323, Username: tc.username, Password: "secret"}, Nodes: []config.NodeConfig{{Name: "one", URI: "http://127.0.0.1:8080"}}}
			if tc.disabled {
				enabled := false
				cfg.Sticky.SessionEnabled = &enabled
			}
			if tc.legacy {
				cfg.Sticky.Enabled = true
				cfg.Sticky.Port = 2324
			}
			plan, err := Build(cfg)
			if err != nil {
				t.Fatal(err)
			}
			mainInbound := plan.Inbounds[0]
			if mainInbound.Key != "main" || mainInbound.Tag != "http-in" {
				t.Fatalf("main inbound = %+v", mainInbound)
			}
			if mainInbound.SessionEnabled != tc.wantSession {
				t.Fatalf("main session enabled = %v, want %v", mainInbound.SessionEnabled, tc.wantSession)
			}
			var mainPool *PoolPlan
			for i := range plan.Pools {
				if plan.Pools[i].Tag == poolout.Tag {
					mainPool = &plan.Pools[i]
				}
			}
			if mainPool == nil {
				t.Fatal("main pool missing")
			}
			if mainPool.Options.SessionRouting != tc.wantSession {
				t.Fatal("main pool session routing mismatch")
			}
			if len(mainPool.Options.Metadata["one"].Identity) != 64 {
				t.Fatal("stable node identity must be a SHA256 digest, not URI credentials")
			}
			if tc.legacy {
				stickyFound := false
				for _, in := range plan.Inbounds {
					if in.Key == "sticky" && in.Tag == "sticky-in" {
						stickyFound = true
					}
				}
				if !stickyFound {
					t.Fatal("legacy entry compatibility lost")
				}
			}
		})
	}
}

func TestBuildClashRawProxyNodeSnell(t *testing.T) {
	content := `proxies:
  - name: "snell-node"
    type: snell
    server: snell.example.com
    port: 443
    psk: test-psk
    version: 4
`
	nodes, err := config.ParseClashProxies([]byte(content))
	if err != nil || len(nodes) != 1 {
		t.Fatalf("parse clash proxies: %v (%d nodes)", err, len(nodes))
	}
	if len(nodes[0].RawProxy) == 0 {
		t.Fatal("raw clash proxy mapping was not preserved")
	}
	cfg := &config.Config{Listener: config.ListenerConfig{Address: "127.0.0.1", Port: 2323}, Nodes: nodes}
	plan, err := Build(cfg)
	if err != nil {
		t.Fatalf("build plan: %v", err)
	}
	defer plan.Close()
	node := plan.Nodes["snell-node"]
	if node == nil {
		t.Fatalf("snell node missing from plan: %+v", plan.Nodes)
	}
	if node.Mapping["type"] != "snell" || node.Mapping["server"] != "snell.example.com" {
		t.Fatalf("unexpected snell mapping: %+v", node.Mapping)
	}
}
