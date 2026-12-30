package boxmgr

import (
	"bufio"
	"testing"

	"easy_clash_proxies/internal/config"
)

func TestIncrementalHotApplyKeepsEstablishedConnectionAndListener(t *testing.T) {
	a, b := newSessionLocalUpstream(t, "node-a"), newSessionLocalUpstream(t, "node-b")
	m, cfg := startSessionLocalManager(t, a, b, nil)
	if m.front == nil {
		t.Fatal("front relay was not enabled for a real core")
	}
	conn := sessionLocalDial(t, cfg)
	defer conn.Close()
	reader := bufio.NewReader(conn)
	resp, err := sessionLocalHTTPResponse(conn, reader, "wang.hot", "1234", false)
	if err != nil {
		t.Fatalf("request before hot apply: %v", err)
	}
	before := sessionLocalBody(t, resp)

	// Add a new node incrementally; existing nodes and connections must stay.
	newCfg := m.CurrentConfig()
	newCfg.Nodes = append(newCfg.Nodes, config.NodeConfig{Name: "node-c", URI: a.URI()})
	if err := m.Reload(newCfg); err != nil {
		t.Fatalf("incremental hot apply failed: %v", err)
	}
	if got := sessionLocalHTTPNode(t, cfg, "wang.hot"); got != before {
		t.Fatalf("new connection after hot apply used %q, want %q", got, before)
	}
	resp, err = sessionLocalHTTPResponse(conn, reader, "wang.hot", "1234", false)
	if err != nil {
		t.Fatalf("established connection broke during hot apply: %v", err)
	}
	if got := sessionLocalBody(t, resp); got != before {
		t.Fatalf("established connection switched node unexpectedly: got %q want %q", got, before)
	}
}
