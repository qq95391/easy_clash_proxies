package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"easy_clash_proxies/internal/accounts"
	"easy_clash_proxies/internal/boxmgr"
	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/ext"
	"easy_clash_proxies/internal/geoip"
	"easy_clash_proxies/internal/logs"
	"easy_clash_proxies/internal/monitor"
	"easy_clash_proxies/internal/quality"
	"easy_clash_proxies/internal/subscription"
)

// Run builds the runtime components from config and blocks until shutdown.
func Run(ctx context.Context, cfg *config.Config) error {
	if cfg == nil {
		return errors.New("application requires config")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Structured log detail follows the configured log level. DEBUG enables
	// per-node verification detail; INFO keeps only bounded aggregates.
	logs.Default().SetMinLevel(logs.ParseLevel(cfg.LogLevel))
	// Strict-verification results survive restarts; a missing sidecar is normal.
	if path := cfg.NodeQualityPath(); path != "" {
		if err := quality.Default().Load(path); err != nil {
			fmt.Printf("[quality] load failed: %v\n", err)
		}
	}
	// Load extension nodes from the verified on-disk cache so the first build can
	// start immediately; collection and verification continue in the background
	// (extMgr.Start) and hot-reload the runtime when they finish. This keeps the
	// management UI and proxy listeners independent of upstream latency.
	extMgr := ext.New(cfg)
	if extMgr.Enabled() {
		// Nodes come from the unified node store (nodes.json); InitialNodes only
		// restores the orchestrator's admitted set for this process.
		if extNodes, err := extMgr.InitialNodes(ctx); err != nil {
			fmt.Printf("[extension] initial load: %v\n", err)
		} else if len(extNodes) > 0 {
			have := make(map[string]bool, len(cfg.Nodes))
			for _, node := range cfg.Nodes {
				have[node.NodeKey()] = true
			}
			for _, node := range extNodes {
				key := node.NodeKey()
				if key == "" || have[key] {
					continue
				}
				cfg.Nodes = append(cfg.Nodes, node)
				have[key] = true
			}
		}
		// A cold start with no node at all cannot build the runtime. Bound the
		// wait: anything verified within the budget is enough to boot, and the
		// background round keeps working on the rest.
		if len(cfg.Nodes) == 0 {
			bootstrapCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			bootstrapNodes, bootstrapErr := extMgr.Bootstrap(bootstrapCtx)
			cancel()
			if bootstrapErr != nil {
				fmt.Printf("[extension] cold-start bootstrap: %v\n", bootstrapErr)
			}
			if len(bootstrapNodes) > 0 {
				cfg.Nodes = append(cfg.Nodes, bootstrapNodes...)
				if err := cfg.NormalizeWithPortMap(cfg.BuildPortMap()); err != nil {
					fmt.Printf("[extension] bootstrap normalize: %v\n", err)
				}
				if err := cfg.SaveNodes(); err != nil {
					fmt.Printf("[extension] bootstrap store write: %v\n", err)
				}
			}
		}
	}
	// Load independent accounts before the first runtime build so their pool
	// rules are part of the initial routing snapshot.
	if store, err := accounts.Load(cfg.AccountsPath()); err != nil {
		fmt.Printf("[accounts] load failed: %v\n", err)
	} else {
		accounts.SetDefault(store)
		if err := accounts.Default().SyncAutoRegionPools(); err != nil {
			fmt.Printf("[accounts] auto region pools sync: %v\n", err)
		}
	}

	// Build monitor config
	proxyUsername := cfg.Listener.Username
	proxyPassword := cfg.Listener.Password
	if config.ModeDualStack == "multi-port" || config.ModeDualStack == "hybrid" {
		proxyUsername = cfg.MultiPort.Username
		proxyPassword = cfg.MultiPort.Password
	}

	monitorCfg := monitor.Config{
		Enabled:          cfg.ManagementEnabled(),
		Listen:           cfg.Management.Listen,
		ProbeTarget:      cfg.Management.ProbeTarget,
		Password:         cfg.Management.Password,
		ProxyUsername:    proxyUsername,
		ProxyPassword:    proxyPassword,
		ExternalIP:       cfg.ExternalIP,
		ProbeConcurrency: cfg.ProbeConcurrencyOrDefault(),
		ProbeActiveLimit: cfg.ProbeActiveLimitOrDefault(),
	}
	if extMgr.Enabled() {
		// Inject before Start(): the box manager may block waiting for its
		// first health check when no upstream node is reachable yet.
		monitorCfg.ExtensionHandler = extMgr
		monitorCfg.ExtensionMeta = extMgr
	}

	// Create and start BoxManager
	boxMgr := boxmgr.New(cfg, monitorCfg)
	if err := boxMgr.Start(ctx); err != nil {
		_ = boxMgr.Close()
		return fmt.Errorf("start box manager: %w", err)
	}
	defer boxMgr.Close()

	if cfg.GeoIP.Enabled && cfg.GeoIP.AutoUpdateEnabled && cfg.GeoIP.DatabasePath != "" {
		interval := cfg.GeoIP.AutoUpdateInterval
		if interval <= 0 {
			interval = 24 * time.Hour
		}
		go runGeoIPAutoUpdate(ctx, cfg.GeoIP.DatabasePath, interval)
	}

	// Wire up config to monitor server for settings API
	if server := boxMgr.MonitorServer(); server != nil {
		server.SetConfig(cfg)
	}

	// Always create SubscriptionManager so WebUI can hot-reload subscription config
	subMgr := subscription.New(cfg, boxMgr)
	defer subMgr.Stop()

	// Keep the manual-refresh worker available even when the periodic timer is
	// disabled or URLs are configured later through the management interface.
	subMgr.Start()
	// Nodes now come from the unified store, so the startup fetch that used to
	// run in config.Load moved here as a background refresh.
	if cfg.SubscriptionRefresh.Enabled && len(cfg.Subscriptions) > 0 {
		go func() {
			if err := subMgr.RefreshNow(); err != nil {
				fmt.Printf("[subscription] initial refresh: %v\n", err)
			}
		}()
	}

	// Wire up subscription manager to monitor server for API endpoints
	if server := boxMgr.MonitorServer(); server != nil {
		server.SetSubscriptionRefresher(subMgr)
	}

	// Extension sources publish freshly verified nodes through the same
	// runtime reload path, and reuse the existing management server.
	if extMgr.Enabled() {
		extMgr.SetRuntime(boxMgr)
		if server := boxMgr.MonitorServer(); server != nil {
			server.SetExtensionHandler(extMgr)
			server.SetExtensionRejects(func() any { return extMgr.RecentRejects() })
		}
		go watchFileDescriptors(ctx)
		extMgr.Start(ctx)
		defer extMgr.Stop()
	}

	// Wait for shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case <-ctx.Done():
		fmt.Println("Context cancelled, initiating graceful shutdown...")
	case sig := <-sigCh:
		fmt.Printf("Received %s, initiating graceful shutdown...\n", sig)
	}

	// Create shutdown context with timeout
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()

	// Graceful shutdown sequence
	if extMgr.Enabled() {
		fmt.Println("Stopping extension orchestrator...")
		extMgr.Stop()
	}

	fmt.Println("Stopping subscription manager...")
	if subMgr != nil {
		subMgr.Stop()
	}

	fmt.Println("Stopping box manager...")
	if err := boxMgr.Close(); err != nil {
		fmt.Printf("Error closing box manager: %v\n", err)
	}

	// Wait for connections to drain
	fmt.Println("Waiting for connections to drain...")
	select {
	case <-time.After(2 * time.Second):
		fmt.Println("Graceful shutdown completed")
	case <-shutdownCtx.Done():
		fmt.Println("Shutdown timeout exceeded, forcing exit")
	}

	return nil
}

// runGeoIPAutoUpdate periodically refreshes the GeoIP database file. The file
// is replaced atomically; node regions pick up the new data on the next core
// reload (auto-update never forces a reload to avoid dropping connections).
func runGeoIPAutoUpdate(ctx context.Context, dbPath string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := geoip.UpdateDatabase(ctx, dbPath); err != nil {
				fmt.Printf("[geoip] database auto-update failed: %v\n", err)
				continue
			}
			fmt.Printf("[geoip] database updated: %s (takes effect on next core reload)\n", dbPath)
		}
	}
}
