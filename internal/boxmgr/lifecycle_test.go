package boxmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/monitor"
)

func lifecycleTestManager() *Manager {
	return New(&config.Config{MultiPort: config.MultiPortConfig{Address: "127.0.0.1"}, Nodes: []config.NodeConfig{{Name: "fixture", URI: "http://127.0.0.1:1", Port: 30000}}}, monitor.Config{ProbeTarget: ""})
}
func TestStartRejectsCancelledContextWithoutAllocatingComponents(t *testing.T) {
	m := lifecycleTestManager()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Start(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start = %v", err)
	}
	if m.currentBox != nil || m.monitorMgr != nil || m.baseCtx != nil {
		t.Fatal("cancelled startup allocated runtime components")
	}
}
func TestStartReassignsConflictingFrontPort(t *testing.T) {
	// Occupy one loopback port that the front relay wants so startup must
	// reassign the conflicting node port and retry.
	const conflict = 30120
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", conflict))
	if err != nil {
		t.Skipf("cannot reserve fixture port: %v", err)
	}
	defer ln.Close()
	m := New(&config.Config{
		Listener:  config.ListenerConfig{Address: "127.0.0.1", Port: 30140},
		MultiPort: config.MultiPortConfig{Address: "127.0.0.1", BasePort: conflict},
		Nodes:     []config.NodeConfig{{Name: "fixture", URI: "http://127.0.0.1:1", Port: conflict}},
	}, monitor.Config{ProbeTarget: ""})
	if err := m.Start(context.Background()); err != nil {
		t.Fatalf("Start with conflicting front port = %v", err)
	}
	defer m.Close()
	if m.cfg.Nodes[0].Port == conflict {
		t.Fatal("conflicting port was not reassigned")
	}
}
func TestCloseCancelsInFlightReloadAndNeverRestartsBox(t *testing.T) {
	m := lifecycleTestManager()
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- m.Close() }()
	m.mu.RLock()
	runtimeCtx := m.baseCtx
	m.mu.RUnlock()
	select {
	case <-runtimeCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel runtime context")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close blocked")
	}
	if m.currentBox != nil || m.monitorMgr != nil {
		t.Fatal("shutdown retained runtime components")
	}
	if err := m.Start(context.Background()); err == nil {
		t.Fatal("closed manager restarted")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestApplyConfigBeforeStartReturnsError(t *testing.T) {
	m := New(nil, monitor.Config{})
	if err := m.ApplyConfig(); err == nil {
		t.Fatal("ApplyConfig on unstarted manager should fail")
	}
}
func TestReassignConflictingPortDoesNotOverflow(t *testing.T) {
	for _, port := range []uint16{65535, 65534} {
		cfg := &config.Config{MultiPort: config.MultiPortConfig{Address: "127.0.0.1"}, Nodes: []config.NodeConfig{{Name: "fixture", Port: port}, {Name: "reserved", Port: 65535}}}
		if reassignConflictingPort(cfg, port) {
			t.Fatalf("port %d unexpectedly reassigned", port)
		}
		if cfg.Nodes[0].Port != port {
			t.Fatalf("port %d changed to %d", port, cfg.Nodes[0].Port)
		}
	}
}
func TestCurrentConfigIsIndependentSnapshot(t *testing.T) {
	enabled := true
	m := lifecycleTestManager()
	m.cfg.Subscriptions = []string{"fixture"}
	m.cfg.Management.Enabled = &enabled
	m.cfg.Pool.RetryEnabled = &enabled
	m.cfg.Sticky.SessionEnabled = &enabled
	snapshot := m.CurrentConfig()
	snapshot.Nodes[0].Name = "changed"
	snapshot.Subscriptions[0] = "changed"
	*snapshot.Management.Enabled = false
	*snapshot.Pool.RetryEnabled = false
	*snapshot.Sticky.SessionEnabled = false
	if m.cfg.Nodes[0].Name == "changed" || m.cfg.Subscriptions[0] == "changed" || !*m.cfg.Management.Enabled || !*m.cfg.Pool.RetryEnabled || !*m.cfg.Sticky.SessionEnabled {
		t.Fatal("snapshot modified live configuration")
	}
}
func TestReloadFailureRestoresGeoIPRouterAndMonitorNodes(t *testing.T) {
	a, b := newSessionLocalUpstream(t, "node-a"), newSessionLocalUpstream(t, "node-b")
	m, cfg := startSessionLocalManager(t, a, b, nil)
	cfg.GeoIP = config.GeoIPConfig{Enabled: true, Listen: "127.0.0.1", Port: sessionLocalPort(t)}
	m.startGeoIPRouter(m.baseCtx, cfg)
	invalid := m.CurrentConfig()
	invalid.Nodes = []config.NodeConfig{{Name: "invalid", URI: "unsupported://fixture"}}
	if err := m.Reload(invalid); err == nil {
		t.Fatal("invalid reload succeeded")
	}
	if m.geoRouter == nil {
		t.Fatal("rollback lost GeoIP router")
	}
	if got := sessionLocalHTTPNode(t, cfg, "wang.rollback"); got != "node-a" {
		t.Fatalf("rollback did not restore pool: %q", got)
	}
	if snapshots := m.monitorMgr.Snapshot(); len(snapshots) != 2 {
		t.Fatalf("rollback left stale monitor nodes: %d", len(snapshots))
	}
}

func TestExtractPortFromIPv6BindError(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "[::1]", "[::]"} {
		if got := extractPortFromBindError(fmt.Errorf("listen tcp6 %s:2323: bind: address already in use", address)); got != 2323 {
			t.Fatalf("address %s: got port %d", address, got)
		}
	}
}

func TestCurrentConfigReloadTransactionSerializesSettingsAndUsesLatestSnapshot(t *testing.T) {
	m := lifecycleTestManager()
	defer m.Close()
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	unlock := m.LockSettings()
	m.cfg.ExternalIP = "latest-before-refresh"
	unlock()
	entered, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- m.ReloadWithCurrentConfig(func(candidate *config.Config) error {
			if candidate.ExternalIP != "latest-before-refresh" {
				return errors.New("refresh used stale config")
			}
			candidate.LogLevel = "debug"
			close(entered)
			<-release
			return nil
		}, func(candidate *config.Config) error {
			if candidate.ExternalIP != "latest-before-refresh" {
				return errors.New("persist saw stale config")
			}
			return nil
		})
	}()
	<-entered
	settingsEntered := make(chan struct{})
	settingsDone := make(chan struct{})
	go func() {
		unlock := m.LockSettings()
		close(settingsEntered)
		m.cfg.ExternalIP = "settings-after-refresh"
		unlock()
		close(settingsDone)
	}()
	select {
	case <-settingsEntered:
		t.Fatal("settings interleaved with a runtime config transaction")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	<-settingsDone
	cfg := m.CurrentConfig()
	if cfg.LogLevel != "debug" || cfg.ExternalIP != "settings-after-refresh" {
		t.Fatalf("transaction lost a configuration update: %+v", cfg)
	}
}
func TestCurrentConfigReloadTransactionRollsBackRuntimeOnPersistFailure(t *testing.T) {
	m := lifecycleTestManager()
	defer m.Close()
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := m.CurrentConfig()
	sentinel := errors.New("fixture disk failure")
	err := m.ReloadWithCurrentConfig(func(candidate *config.Config) error { candidate.LogLevel = "debug"; return nil }, func(*config.Config) error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatalf("transaction error = %v", err)
	}
	if cfg := m.CurrentConfig(); cfg.LogLevel != before.LogLevel || m.currentBox == nil {
		t.Fatal("failed persistence retained updated runtime config")
	}
}

func TestCloseCancelsInitialHealthWait(t *testing.T) {
	m := lifecycleTestManager()
	m.cfg.SubscriptionRefresh.MinAvailableNodes = 5
	m.cfg.SubscriptionRefresh.HealthCheckTimeout = time.Minute
	started := make(chan error, 1)
	go func() { started <- m.Start(context.Background()) }()
	deadline := time.After(time.Second)
	for {
		m.mu.RLock()
		waiting := m.currentBox != nil
		m.mu.RUnlock()
		if waiting {
			break
		}
		select {
		case <-deadline:
			t.Fatal("Start did not reach initial health wait")
		case <-time.After(time.Millisecond):
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- m.Close() }()
	select {
	case err := <-started:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Start = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("health wait ignored shutdown cancellation")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close waited for health-check timeout")
	}
}

func TestReassignConflictingPortSkipsStoppedAuxiliaryListeners(t *testing.T) {
	base := sessionLocalPort(t)
	if base >= 65533 {
		t.Skip("ephemeral port is too close to maximum for this fixture")
	}
	cfg := &config.Config{Listener: config.ListenerConfig{Port: base + 3}, MultiPort: config.MultiPortConfig{Address: "127.0.0.1"}, Sticky: config.StickyConfig{Enabled: true, Port: base + 1}, GeoIP: config.GeoIPConfig{Enabled: true, Port: base + 2}, Nodes: []config.NodeConfig{{Name: "fixture", Port: base}}}
	if !reassignConflictingPort(cfg, base) {
		t.Fatal("available replacement port was not found")
	}
	if cfg.Nodes[0].Port <= base+3 {
		t.Fatalf("replacement stole an auxiliary/main listener port: %d", cfg.Nodes[0].Port)
	}
}

func TestCurrentSubscriptionConfigIsNarrowIndependentSnapshot(t *testing.T) {
	m := lifecycleTestManager()
	m.cfg.Nodes = make([]config.NodeConfig, 8192)
	m.cfg.NodesFile = "fixture-nodes.txt"
	m.cfg.SetFilePath("fixture-config.yaml")
	m.cfg.Subscriptions = []string{"http://fixture.invalid/sub"}
	m.cfg.SubscriptionRefresh.Interval = time.Hour
	m.cfg.Listener.Password = "not-worker-owned"
	snapshot := m.CurrentSubscriptionConfig()
	if snapshot.Nodes != nil || snapshot.Listener.Password != "" {
		t.Fatal("worker snapshot included node or credential fields")
	}
	if snapshot.NodesFile != m.cfg.NodesFile || snapshot.FilePath() != m.cfg.FilePath() || snapshot.SubscriptionRefresh != m.cfg.SubscriptionRefresh || len(snapshot.Subscriptions) != 1 {
		t.Fatalf("worker snapshot missed required fields: %+v", snapshot)
	}
	snapshot.Subscriptions[0] = "changed"
	snapshot.NodesFile = "changed"
	snapshot.SubscriptionRefresh.Interval = time.Minute
	if m.cfg.Subscriptions[0] == "changed" || m.cfg.NodesFile == "changed" || m.cfg.SubscriptionRefresh.Interval != time.Hour {
		t.Fatal("worker snapshot modified active configuration")
	}
	if New(nil, monitor.Config{}).CurrentSubscriptionConfig() != nil {
		t.Fatal("nil config returned a worker snapshot")
	}
}
func TestCurrentSubscriptionConfigCanBeReadDuringLifecycleTransaction(t *testing.T) {
	m := lifecycleTestManager()
	m.cfg.Subscriptions = []string{"http://fixture.invalid/sub"}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	done := make(chan *config.Config, 1)
	go func() { done <- m.CurrentSubscriptionConfig() }()
	select {
	case snapshot := <-done:
		if snapshot == nil || len(snapshot.Subscriptions) != 1 {
			t.Fatal("worker snapshot was empty")
		}
	case <-time.After(time.Second):
		t.Fatal("worker snapshot waited on lifecycle lock")
	}
}

func BenchmarkCurrentSubscriptionConfig(b *testing.B) {
	for _, count := range []int{32, 8192} {
		b.Run(fmt.Sprintf("nodes=%d", count), func(b *testing.B) {
			m := lifecycleTestManager()
			m.cfg.Nodes = make([]config.NodeConfig, count)
			m.cfg.Subscriptions = []string{"http://fixture.invalid/sub"}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				snapshot := m.CurrentSubscriptionConfig()
				if snapshot.Nodes != nil {
					b.Fatal("narrow snapshot copied nodes")
				}
			}
		})
	}
}
