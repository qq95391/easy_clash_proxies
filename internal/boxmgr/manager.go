package boxmgr

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"easy_clash_proxies/internal/builder"
	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/geoip"
	"easy_clash_proxies/internal/monitor"
	"easy_clash_proxies/internal/outbound/pool"
	"easy_clash_proxies/internal/routing"
)

// Ensure Manager implements monitor.NodeManager.
var _ monitor.NodeManager = (*Manager)(nil)

const (
	defaultHealthCheckTimeout = 30 * time.Second
	healthCheckPollInterval   = 500 * time.Millisecond
	periodicHealthInterval    = 5 * time.Minute
	// periodicHealthTimeout bounds each individual probe. Unreachable nodes wait
	// out this full deadline, so at scale (thousands of nodes) it dominates the
	// total sweep time; 8s comfortably covers a healthy node's dial+TLS+HTTP
	// while letting dead nodes be abandoned sooner.
	periodicHealthTimeout = 8 * time.Second
)

// Logger defines logging interface for the manager.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// Option configures the Manager.
type Option func(*Manager)

// WithLogger sets a custom logger.
func WithLogger(l Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// Manager owns the lifecycle of the resident proxy runtime.
type Manager struct {
	// Lifecycle operations never hold mu while waiting on network shutdown.
	lifecycleMu sync.Mutex
	mu          sync.RWMutex

	currentBox    *runtimeGeneration
	monitorMgr    *monitor.Manager
	monitorServer *monitor.Server
	geoRouter     *geoip.Router
	front         *frontRelay
	cfg           *config.Config
	monitorCfg    monitor.Config
	// The store belongs to the manager, not a generation, so subscription
	// refreshes and config applies do not discard session bindings.
	routingStore *routing.Store

	minAvailableNodes int
	logger            Logger

	baseCtx            context.Context
	baseCancel         context.CancelFunc
	closed             bool
	healthCheckStarted bool
}

// New creates a BoxManager with the given config.
func New(cfg *config.Config, monitorCfg monitor.Config, opts ...Option) *Manager {
	m := &Manager{
		cfg:          cfg,
		monitorCfg:   monitorCfg,
		routingStore: routing.NewStore(config.DefaultMaxSessions, config.DefaultSessionTTL),
	}
	m.applyConfigSettings(cfg)
	for _, opt := range opts {
		opt(m)
	}
	if m.logger == nil {
		m.logger = defaultLogger{}
	}
	return m
}

// Start creates and starts the initial proxy runtime generation.
func (m *Manager) Start(ctx context.Context) (err error) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("box manager closed")
	}
	if m.cfg == nil {
		m.mu.Unlock()
		return errors.New("box manager requires config")
	}
	if m.currentBox != nil {
		m.mu.Unlock()
		return errors.New("proxy runtime already running")
	}
	m.applyConfigSettings(m.cfg)
	ctx, m.baseCancel = context.WithCancel(ctx)
	m.baseCtx = ctx
	cfg := m.cfg
	m.mu.Unlock()
	// A failed startup may already own a management listener and health-check
	// worker. Release them as well as the partially initialized box.
	defer func() {
		if err != nil {
			m.closeComponents()
		}
	}()
	if err = m.ensureMonitor(ctx); err != nil {
		return err
	}

	frontSpecs := builder.FrontInbounds(cfg)
	frontPorts, err := allocateFrontPorts(frontSpecs)
	if err != nil {
		return err
	}
	front := newFrontRelay()
	var instance *runtimeGeneration
	var lastStartErr error
	started := false
	const maxRetries = 10
	for retry := 0; retry < maxRetries; retry++ {
		if err = ctx.Err(); err != nil {
			return err
		}
		// Public listeners are owned by the front relay; pre-check their binds
		// so a port conflict triggers reassignment just like internal binds.
		if err = front.CheckBind(frontSpecs); err != nil {
			lastStartErr = err
			if conflictPort := extractPortFromBindError(err); conflictPort > 0 {
				m.logger.Warnf("front port %d is in use, reassigning and retrying...", conflictPort)
				m.mu.Lock()
				reassigned := reassignConflictingPort(cfg, conflictPort)
				m.mu.Unlock()
				if reassigned {
					pool.ResetSharedStateStore()
					m.monitorMgr.ClearNodes()
					frontSpecs = builder.FrontInbounds(cfg)
					frontPorts, err = allocateFrontPorts(frontSpecs)
					if err != nil {
						return err
					}
					continue
				}
			}
			return fmt.Errorf("start front relay: %w", err)
		}
		instance, err = m.createRuntime(ctx, cfg, builder.BuildOptions{Front: true, Ports: frontPorts})
		if err != nil {
			return err
		}
		if err = instance.Start(); err != nil {
			_ = instance.Close()
			lastStartErr = err
			if conflictPort := extractPortFromBindError(err); conflictPort > 0 {
				m.logger.Warnf("port %d is in use, reassigning and retrying...", conflictPort)
				m.mu.Lock()
				reassigned := reassignConflictingPort(cfg, conflictPort)
				m.mu.Unlock()
				if reassigned {
					pool.ResetSharedStateStore()
					m.monitorMgr.ClearNodes()
					frontSpecs = builder.FrontInbounds(cfg)
					frontPorts, err = allocateFrontPorts(frontSpecs)
					if err != nil {
						return err
					}
					continue
				}
			}
			return fmt.Errorf("start proxy runtime: %w", err)
		}
		started = true
		break
	}
	if !started {
		return fmt.Errorf("start proxy runtime: exhausted %d attempts: %w", maxRetries, lastStartErr)
	}
	if err = ctx.Err(); err != nil {
		_ = instance.Close()
		return err
	}
	manager := m.monitorMgr
	targets, terr := frontTargetsFor(frontSpecs, frontPorts)
	if terr != nil {
		_ = instance.Close()
		return terr
	}
	if aerr := front.Apply(frontSpecs, targets); aerr != nil {
		_ = instance.Close()
		return fmt.Errorf("start front relay: %w", aerr)
	}
	m.mu.Lock()
	m.front = front
	m.currentBox = instance
	startHealthCheck := manager != nil && !m.healthCheckStarted
	if startHealthCheck {
		m.healthCheckStarted = true
	}
	m.mu.Unlock()
	if startHealthCheck {
		manager.StartPeriodicHealthCheck(cfg.Pool.HealthIntervalOrDefault(), periodicHealthTimeout)
	}
	if cfg.SubscriptionRefresh.MinAvailableNodes > 0 {
		timeout := cfg.SubscriptionRefresh.HealthCheckTimeout
		if timeout <= 0 {
			timeout = defaultHealthCheckTimeout
		}
		if healthErr := m.waitForHealthCheck(ctx, timeout); healthErr != nil {
			if err = ctx.Err(); err != nil {
				return err
			}
			m.logger.Warnf("initial health check warning: %v", healthErr)
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	m.logger.Infof("proxy runtime started with %d nodes", len(cfg.Nodes))
	if cfg.GeoIP.Enabled {
		m.startGeoIPRouter(ctx, cfg)
	}
	return ctx.Err()
}

// Reload applies a new configuration incrementally in place.
func (m *Manager) Reload(newCfg *config.Config) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.applyConfigLocked(newCfg)
}

// ApplyConfig applies the current configuration incrementally (used after
// settings saves that mutate the live config in place).
func (m *Manager) ApplyConfig() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.RLock()
	cfg := m.copyConfigLocked()
	m.mu.RUnlock()
	return m.applyConfigLocked(cfg)
}

// applyConfigLocked requires lifecycleMu. It pre-validates the new config and
// applies it incrementally to the resident runtime; on failure the running
// runtime and its node state are left untouched.
func (m *Manager) applyConfigLocked(newCfg *config.Config) error {
	if newCfg == nil {
		return errors.New("new config is nil")
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return errors.New("box manager closed")
	}
	runtime := m.currentBox
	front := m.front
	ctx := m.baseCtx
	m.mu.RUnlock()
	if runtime == nil || front == nil {
		return errors.New("manager not started")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	probeTags, err := runtime.Apply(ctx, newCfg, m, front)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.applyConfigSettings(newCfg)
	m.cfg = newCfg
	m.mu.Unlock()
	if m.monitorServer != nil {
		m.monitorServer.SetConfig(m.cfg)
	}
	if m.monitorMgr != nil && len(probeTags) > 0 {
		go m.monitorMgr.ProbeTags(ctx, probeTags, periodicHealthTimeout)
	}
	if newCfg.GeoIP.Enabled {
		m.startGeoIPRouter(ctx, newCfg)
	} else {
		m.mu.Lock()
		oldRouter := m.geoRouter
		m.geoRouter = nil
		m.mu.Unlock()
		if oldRouter != nil {
			_ = oldRouter.Stop()
		}
	}
	return nil
}

// Close terminates the active instance and auxiliary components.
func (m *Manager) Close() error {
	// Cancel before waiting for the lifecycle lock: a reload/startup waiting
	// for ports or health checks must not delay shutdown or revive the service.
	m.mu.Lock()
	m.closed = true
	cancel := m.baseCancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.closeComponents()
}

// closeComponents runs with lifecycleMu held, but not mu during shutdown.
func (m *Manager) closeComponents() error {
	m.mu.Lock()
	instance, server, manager, router := m.currentBox, m.monitorServer, m.monitorMgr, m.geoRouter
	front := m.front
	m.front = nil
	m.currentBox, m.monitorServer, m.monitorMgr, m.geoRouter = nil, nil, nil, nil
	m.healthCheckStarted = false
	m.baseCtx = nil
	cancel := m.baseCancel
	m.baseCancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	// Do not hold the manager lock while HTTP shutdown waits for handlers:
	// active settings/node requests may themselves be waiting for that lock.
	var err error
	if front != nil {
		front.Close()
	}
	if manager != nil {
		manager.Stop()
	}
	if instance != nil {
		if cerr := instance.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	if server != nil {
		server.Shutdown(context.Background())
	}
	if router != nil {
		router.Stop()
	}
	if m.routingStore != nil {
		m.routingStore.Clear()
	}
	return err
}

// LockSettings synchronizes management writes with node CRUD and configuration
// snapshots. The management server always takes this lock before its own
// config lock, matching the manager -> monitor lock order used on reload.
func (m *Manager) LockSettings() func() {
	m.lifecycleMu.Lock()
	m.mu.Lock()
	return func() {
		m.mu.Unlock()
		m.lifecycleMu.Unlock()
	}
}

// MonitorManager returns the shared monitor manager.
func (m *Manager) MonitorManager() *monitor.Manager {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.monitorMgr
}

// MonitorServer returns the monitor HTTP server.
func (m *Manager) MonitorServer() *monitor.Server {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.monitorServer
}

// startGeoIPRouter starts the GeoIP region-routing HTTP proxy server.
func (m *Manager) startGeoIPRouter(ctx context.Context, cfg *config.Config) {
	// Stop existing router if any
	m.mu.Lock()
	oldRouter := m.geoRouter
	m.geoRouter = nil
	m.mu.Unlock()
	if oldRouter != nil {
		_ = oldRouter.Stop()
	}

	geoipPort := cfg.GeoIP.Port
	if geoipPort == 0 {
		geoipPort = 1221 // Default GeoIP router port
	}
	// Avoid conflict with the pool listener port
	if geoipPort == cfg.Listener.Port {
		geoipPort = 1221
		if geoipPort == cfg.Listener.Port {
			geoipPort = cfg.Listener.Port + 1
		}
		log.Printf("⚠️  GeoIP port conflicts with listener port %d, using %d instead", cfg.Listener.Port, geoipPort)
	}
	geoipListen := cfg.GeoIP.Listen
	if geoipListen == "" {
		geoipListen = cfg.Listener.Address
	}

	routerCfg := geoip.RouterConfig{
		Listen:   geoipListen,
		Port:     geoipPort,
		Username: cfg.Listener.Username,
		Password: cfg.Listener.Password,
	}

	router := geoip.NewRouter(routerCfg, nil)

	// Register region pool dialers
	for _, region := range geoip.AllRegions() {
		poolTag := fmt.Sprintf("pool-%s", region)
		if dialer, ok := pool.GetDialer(poolTag); ok {
			router.SetPool(region, dialer)
			log.Printf("   GeoIP: registered pool %s for region /%s", poolTag, region)
		}
	}

	// Register global pool dialer (for requests without region path)
	if dialer, ok := pool.GetDialer(pool.Tag); ok {
		router.SetGlobalPool(dialer)
	}

	if err := router.Start(ctx); err != nil {
		m.logger.Warnf("failed to start GeoIP router: %v", err)
		return
	}

	m.mu.Lock()
	m.geoRouter = router
	m.mu.Unlock()
}

// waitForHealthCheck polls until enough nodes are available or timeout.
func (m *Manager) waitForHealthCheck(ctx context.Context, timeout time.Duration) error {
	m.mu.RLock()
	manager, minimum := m.monitorMgr, m.minAvailableNodes
	m.mu.RUnlock()
	if manager == nil || minimum <= 0 {
		return nil
	}
	if timeout <= 0 {
		timeout = defaultHealthCheckTimeout
	}

	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(healthCheckPollInterval)
	defer ticker.Stop()

	for {
		available, total := m.availableNodeCount()
		if available >= minimum {
			m.logger.Infof("health check passed: %d/%d nodes available", available, total)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout: %d/%d nodes available (need >= %d)", available, total, minimum)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// availableNodeCount returns (available, total) node counts.
func (m *Manager) availableNodeCount() (int, int) {
	m.mu.RLock()
	manager := m.monitorMgr
	m.mu.RUnlock()
	if manager == nil {
		return 0, 0
	}
	snapshots := manager.Snapshot()
	total := len(snapshots)
	available := 0
	for _, snap := range snapshots {
		if snap.InitialCheckDone && snap.Available {
			available++
		}
	}
	return available, total
}

// ensureMonitor initializes monitor manager and server if needed.
func (m *Manager) ensureMonitor(ctx context.Context) error {
	m.mu.Lock()
	if m.monitorMgr != nil {
		m.mu.Unlock()
		return nil
	}

	monitorMgr, err := monitor.NewManager(m.monitorCfg)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("init monitor manager: %w", err)
	}
	monitorMgr.SetLogger(monitorLoggerAdapter{logger: m.logger})
	m.monitorMgr = monitorMgr

	var serverToStart *monitor.Server
	if m.monitorCfg.Enabled {
		if m.monitorServer == nil {
			serverToStart = monitor.NewServer(m.monitorCfg, monitorMgr, log.Default())
			m.monitorServer = serverToStart
		}
		// Set config early so WebUI has data before Start() completes
		if m.monitorServer != nil && m.cfg != nil {
			m.monitorServer.SetConfig(m.cfg)
		}
		// Set NodeManager for config CRUD endpoints
		if m.monitorServer != nil {
			m.monitorServer.SetNodeManager(m)
			m.monitorServer.SetRoutingStore(m.routingStore)
		}
		// Note: StartPeriodicHealthCheck is called after nodes are registered in Start()
	}
	m.mu.Unlock()

	if serverToStart != nil {
		serverToStart.Start(ctx)
	}
	return nil
}

// applyConfigSettings extracts runtime settings from config.
func (m *Manager) applyConfigSettings(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if m.routingStore != nil {
		m.routingStore.Configure(cfg.Sticky.MaxSessionsOrDefault(), cfg.Sticky.SessionTTLOrDefault())
	}
	m.minAvailableNodes = cfg.SubscriptionRefresh.MinAvailableNodes
}

// defaultLogger is the fallback logger using standard log.
type defaultLogger struct{}

func (defaultLogger) Infof(format string, args ...any) {
	log.Printf("[boxmgr] "+format, args...)
}

func (defaultLogger) Warnf(format string, args ...any) {
	log.Printf("[boxmgr] WARN: "+format, args...)
}

func (defaultLogger) Errorf(format string, args ...any) {
	log.Printf("[boxmgr] ERROR: "+format, args...)
}

// monitorLoggerAdapter adapts Logger to monitor.Logger interface.
type monitorLoggerAdapter struct {
	logger Logger
}

func (a monitorLoggerAdapter) Info(args ...any) {
	if a.logger != nil {
		a.logger.Infof("%s", fmt.Sprint(args...))
	}
}

func (a monitorLoggerAdapter) Warn(args ...any) {
	if a.logger != nil {
		a.logger.Warnf("%s", fmt.Sprint(args...))
	}
}

// --- NodeManager interface implementation ---

var errConfigUnavailable = errors.New("config is not initialized")

// ListConfigNodes returns every runtime node, including extension-admitted
// nodes, so the node management page can inspect the whole unified node set.
// Extension rows are read-only there (delete = persistent ignore).
func (m *Manager) ListConfigNodes(ctx context.Context) ([]config.NodeConfig, error) {
	_ = ctx
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.cfg == nil {
		return nil, errConfigUnavailable
	}
	return cloneNodes(m.cfg.Nodes), nil
}

// configNodeIndexLocked locates a node that node management is allowed to edit.
// Extension-admitted nodes are rejected with a clear error instead.
func (m *Manager) configNodeIndexLocked(name string) (int, error) {
	for idx, node := range m.cfg.Nodes {
		if node.Name != name {
			continue
		}
		if node.Source.IsExtension() {
			return -1, fmt.Errorf("%w: 节点 %s 由扩展来源管理，请使用忽略操作", monitor.ErrInvalidNode, name)
		}
		return idx, nil
	}
	return -1, monitor.ErrNodeNotFound
}

// CreateNode adds a new node to the config and saves it.
func (m *Manager) CreateNode(ctx context.Context, node config.NodeConfig) (config.NodeConfig, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return config.NodeConfig{}, err
		}
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cfg == nil {
		return config.NodeConfig{}, errConfigUnavailable
	}

	normalized, err := m.prepareNodeLocked(node, "")
	if err != nil {
		return config.NodeConfig{}, err
	}

	// A node added through the WebUI is an explicit user configuration, so it is
	// always persisted as an inline node in config.yaml — regardless of whether
	// subscriptions are configured. Classifying it as a subscription/file source
	// would route it to nodes.txt, which the next subscription refresh overwrites
	// (createNewConfig preserves only inline nodes), silently losing the node.
	normalized.Source = config.NodeSourceInline

	m.cfg.Nodes = append(m.cfg.Nodes, normalized)
	if err := m.cfg.Save(); err != nil {
		m.cfg.Nodes = m.cfg.Nodes[:len(m.cfg.Nodes)-1]
		return config.NodeConfig{}, fmt.Errorf("save config: %w", err)
	}
	return normalized, nil
}

// UpdateNode updates an existing node by name and saves the config.
func (m *Manager) UpdateNode(ctx context.Context, name string, node config.NodeConfig) (config.NodeConfig, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return config.NodeConfig{}, err
		}
	}

	name = strings.TrimSpace(name)
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cfg == nil {
		return config.NodeConfig{}, errConfigUnavailable
	}

	idx, idxErr := m.configNodeIndexLocked(name)
	if idxErr != nil {
		return config.NodeConfig{}, idxErr
	}

	normalized, err := m.prepareNodeLocked(node, name)
	if err != nil {
		return config.NodeConfig{}, err
	}

	// Preserve the original source
	normalized.Source = m.cfg.Nodes[idx].Source

	prev := m.cfg.Nodes[idx]
	m.cfg.Nodes[idx] = normalized
	if err := m.cfg.Save(); err != nil {
		m.cfg.Nodes[idx] = prev
		return config.NodeConfig{}, fmt.Errorf("save config: %w", err)
	}
	return normalized, nil
}

// DeleteNode removes a node by name and saves the config.
func (m *Manager) DeleteNode(ctx context.Context, name string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	name = strings.TrimSpace(name)
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cfg == nil {
		return errConfigUnavailable
	}

	idx, idxErr := m.configNodeIndexLocked(name)
	if idxErr != nil {
		return idxErr
	}

	backup := cloneNodes(m.cfg.Nodes)
	m.cfg.Nodes = append(m.cfg.Nodes[:idx], m.cfg.Nodes[idx+1:]...)
	if err := m.cfg.Save(); err != nil {
		m.cfg.Nodes = backup
		return fmt.Errorf("save config: %w", err)
	}
	return nil
}

// ReloadWithPortMap applies a new configuration incrementally, preserving port assignments.
func (m *Manager) ReloadWithPortMap(newCfg *config.Config, portMap map[string]uint16) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.reloadWithPortMapLocked(newCfg, portMap)
}

func (m *Manager) reloadWithPortMapLocked(newCfg *config.Config, portMap map[string]uint16) error {
	if newCfg == nil {
		return errors.New("new config is nil")
	}
	if err := newCfg.NormalizeWithPortMap(portMap); err != nil {
		return fmt.Errorf("normalize config with port map: %w", err)
	}
	if err := m.applyConfigLocked(newCfg); err != nil {
		return err
	}
	if err := newCfg.SaveNodes(); err != nil {
		m.logger.Warnf("failed to persist node store: %v", err)
	}
	return nil
}

// ReloadWithCurrentConfig applies a transformation to the latest configuration
// as one lifecycle transaction. Management writes and node CRUD cannot be lost
// between the snapshot and the reload. Callbacks must not call manager methods.
// persist owns its disk transaction; failure restores the previous runtime.
func (m *Manager) ReloadWithCurrentConfig(update func(*config.Config) error, persist func(*config.Config) error) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.RLock()
	oldCfg := m.copyConfigLocked()
	closed, running := m.closed, m.currentBox != nil
	m.mu.RUnlock()
	if closed {
		return errors.New("box manager closed")
	}
	if oldCfg == nil {
		return errConfigUnavailable
	}
	if !running {
		return errors.New("manager not started")
	}
	// A second independent snapshot keeps the rollback configuration pristine.
	m.mu.RLock()
	candidate := m.copyConfigLocked()
	m.mu.RUnlock()
	if update != nil {
		if err := update(candidate); err != nil {
			return err
		}
	}
	if err := candidate.NormalizeWithPortMap(oldCfg.BuildPortMap()); err != nil {
		return fmt.Errorf("normalize updated config: %w", err)
	}
	if err := m.applyConfigLocked(candidate); err != nil {
		return err
	}
	if persist != nil {
		if err := persist(candidate); err != nil {
			if rollbackErr := m.applyConfigLocked(oldCfg); rollbackErr != nil {
				return fmt.Errorf("persist updated config: %w; runtime rollback failed: %v", err, rollbackErr)
			}
			return fmt.Errorf("persist updated config: %w; runtime rolled back", err)
		}
	}
	if err := candidate.SaveNodes(); err != nil {
		m.logger.Warnf("failed to persist node store: %v", err)
	}
	return nil
}

// CurrentConfig returns an independent snapshot of the latest configuration.
// Background refreshes must base their updates on this snapshot, not the
// startup pointer which becomes stale after a management reload.
func (m *Manager) CurrentConfig() *config.Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.copyConfigLocked()
}

// CurrentSubscriptionConfig returns only worker-owned settings and file paths.
// Status polling and timer reconciliation must not clone thousands of nodes.
// Like CurrentConfig, this uses only mu, never the lifecycle lock.
func (m *Manager) CurrentSubscriptionConfig() *config.Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cfg == nil {
		return nil
	}
	snapshot := &config.Config{
		NodesFile:           m.cfg.NodesFile,
		Subscriptions:       append([]string(nil), m.cfg.Subscriptions...),
		SubscriptionRefresh: m.cfg.SubscriptionRefresh,
	}
	snapshot.SetFilePath(m.cfg.FilePath())
	return snapshot
}

// CurrentPortMap returns the current port mapping from the active configuration.
func (m *Manager) CurrentPortMap() map[string]uint16 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cfg == nil {
		return nil
	}
	return m.cfg.BuildPortMap()
}

// --- Helper functions ---

// portBindErrorRegex matches POSIX "address already in use" and Windows
// "Only one usage of each socket address ... normally permitted" bind errors.
var portBindErrorRegex = regexp.MustCompile(`listen tcp[46]? (?:\[[^\]]*\]|[^:]+):(\d+): bind: (?:address already in use|Only one usage of each socket address)`)

// extractPortFromBindError extracts the port number from a bind error message.
func extractPortFromBindError(err error) uint16 {
	if err == nil {
		return 0
	}
	matches := portBindErrorRegex.FindStringSubmatch(err.Error())
	if len(matches) < 2 {
		return 0
	}
	var port int
	fmt.Sscanf(matches[1], "%d", &port)
	if port > 0 && port <= 65535 {
		return uint16(port)
	}
	return 0
}

// reassignConflictingPort finds the node using the conflicting port and assigns a new port.
func reassignConflictingPort(cfg *config.Config, conflictPort uint16) bool {
	// Build set of used ports
	usedPorts := make(map[uint16]bool)
	if config.ModeDualStack == "hybrid" {
		usedPorts[cfg.Listener.Port] = true
	}
	if cfg.Sticky.Enabled {
		port := cfg.Sticky.Port
		if port == 0 && cfg.Listener.Port < 65535 {
			port = cfg.Listener.Port + 1
		}
		usedPorts[port] = true
	}
	if cfg.GeoIP.Enabled {
		port := cfg.GeoIP.Port
		if port == 0 {
			port = 1221
		}
		if port == cfg.Listener.Port {
			port = 1221
			if port == cfg.Listener.Port {
				port = cfg.Listener.Port + 1
			}
		}
		usedPorts[port] = true
	}
	for _, node := range cfg.Nodes {
		usedPorts[node.Port] = true
	}

	// Find and reassign the conflicting node
	for idx := range cfg.Nodes {
		if cfg.Nodes[idx].Port == conflictPort {
			// Find next available port
			newPort := int(conflictPort) + 1
			address := cfg.MultiPort.Address
			if address == "" {
				address = "0.0.0.0"
			}
			for newPort <= 65535 && (usedPorts[uint16(newPort)] || !config.IsPortAvailable(address, uint16(newPort))) {
				newPort++
			}
			if newPort > 65535 {
				log.Printf("❌ No available port found for node %q", cfg.Nodes[idx].Name)
				return false
			}
			log.Printf("⚠️  Port %d in use, reassigning node %q to port %d", conflictPort, cfg.Nodes[idx].Name, newPort)
			cfg.Nodes[idx].Port = uint16(newPort)
			return true
		}
	}
	return false
}

func cloneNodes(nodes []config.NodeConfig) []config.NodeConfig {
	if len(nodes) == 0 {
		return []config.NodeConfig{} // Return empty slice, not nil, for proper JSON serialization
	}
	out := make([]config.NodeConfig, len(nodes))
	copy(out, nodes)
	return out
}

func (m *Manager) copyConfigLocked() *config.Config {
	if m.cfg == nil {
		return nil
	}
	cloned := *m.cfg
	cloned.Nodes = cloneNodes(m.cfg.Nodes)
	if m.cfg.Management.Enabled != nil {
		value := *m.cfg.Management.Enabled
		cloned.Management.Enabled = &value
	}
	if m.cfg.Pool.RetryEnabled != nil {
		value := *m.cfg.Pool.RetryEnabled
		cloned.Pool.RetryEnabled = &value
	}
	if m.cfg.Pool.BlacklistFailedPin != nil {
		value := *m.cfg.Pool.BlacklistFailedPin
		cloned.Pool.BlacklistFailedPin = &value
	}
	if m.cfg.Sticky.SessionEnabled != nil {
		value := *m.cfg.Sticky.SessionEnabled
		cloned.Sticky.SessionEnabled = &value
	}
	// Clone Subscriptions slice to avoid shared backing array issues
	if len(m.cfg.Subscriptions) > 0 {
		cloned.Subscriptions = make([]string, len(m.cfg.Subscriptions))
		copy(cloned.Subscriptions, m.cfg.Subscriptions)
	}
	cloned.SetFilePath(m.cfg.FilePath())
	return &cloned
}

func (m *Manager) nodeIndexLocked(name string) int {
	for idx, node := range m.cfg.Nodes {
		if node.Name == name {
			return idx
		}
	}
	return -1
}

func (m *Manager) portInUseLocked(port uint16, currentName string) bool {
	if port == 0 {
		return false
	}
	for _, node := range m.cfg.Nodes {
		if node.Name == currentName {
			continue
		}
		if node.Port == port {
			return true
		}
	}
	return false
}

func (m *Manager) nextAvailablePortLocked() uint16 {
	base := m.cfg.MultiPort.BasePort
	if base == 0 {
		base = 24000
	}
	used := make(map[uint16]struct{}, len(m.cfg.Nodes))
	for _, node := range m.cfg.Nodes {
		if node.Port > 0 {
			used[node.Port] = struct{}{}
		}
	}
	port := base
	for i := 0; i < 1<<16; i++ {
		if _, ok := used[port]; !ok && port != 0 {
			return port
		}
		port++
		if port == 0 {
			port = 1
		}
	}
	return base
}

func (m *Manager) prepareNodeLocked(node config.NodeConfig, currentName string) (config.NodeConfig, error) {
	node.Name = strings.TrimSpace(node.Name)
	node.URI = strings.TrimSpace(node.URI)

	if node.URI == "" {
		return config.NodeConfig{}, fmt.Errorf("%w: URI 不能为空", monitor.ErrInvalidNode)
	}

	// Extract name from URI if not provided
	if node.Name == "" {
		if currentName != "" {
			node.Name = currentName
		} else {
			node.Name = config.ExtractNodeName(node.URI)
		}
		// Fallback to auto-generated name
		if node.Name == "" {
			node.Name = fmt.Sprintf("node-%d", len(m.cfg.Nodes)+1)
		}
	}

	// Check for name conflict (excluding current node when updating)
	if idx := m.nodeIndexLocked(node.Name); idx != -1 {
		if currentName == "" || m.cfg.Nodes[idx].Name != currentName {
			return config.NodeConfig{}, fmt.Errorf("%w: 节点 %s 已存在", monitor.ErrNodeConflict, node.Name)
		}
	}

	// Handle multi-port mode specifics
	if config.ModeDualStack == "multi-port" {
		if node.Port == 0 {
			node.Port = m.nextAvailablePortLocked()
		} else if m.portInUseLocked(node.Port, currentName) {
			return config.NodeConfig{}, fmt.Errorf("%w: 端口 %d 已被占用", monitor.ErrNodeConflict, node.Port)
		}
		if node.Username == "" {
			node.Username = m.cfg.MultiPort.Username
			node.Password = m.cfg.MultiPort.Password
		}
	}

	return node, nil
}

// waitForContext bounds retry backoff by the runtime lifetime.
func waitForContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
