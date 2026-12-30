package boxmgr

import (
	"context"
	"fmt"
	"sync"

	"easy_clash_proxies/internal/builder"
	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/inbound/session"
	"easy_clash_proxies/internal/monitor"
	"easy_clash_proxies/internal/outbound/pool"
)

// runtimeGeneration is the single resident runtime behind the front relay: a
// set of mihomo-backed node upstreams, pool schedulers and session listeners.
// Configuration changes are applied incrementally in place via Apply, preserving
// untouched upstreams, member failure/blacklist state and monitor health.
type runtimeGeneration struct {
	ctx        context.Context
	plan       *builder.Plan
	pools      map[string]*pool.Pool
	inbounds   map[string]*session.Inbound // keyed by front key
	frontPorts map[string]uint16           // keyed by front key

	mu      sync.Mutex
	started bool
	closed  bool
}

func (g *runtimeGeneration) Start() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return fmt.Errorf("runtime generation closed")
	}
	if g.started {
		return nil
	}
	started := make([]*session.Inbound, 0, len(g.inbounds))
	for _, in := range g.inbounds {
		if err := in.Start(); err != nil {
			for _, s := range started {
				_ = s.Close()
			}
			return err
		}
		started = append(started, in)
	}
	g.started = true
	return nil
}

func (g *runtimeGeneration) Close() error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	inbounds := g.inbounds
	pools := g.pools
	plan := g.plan
	g.inbounds = nil
	g.pools = nil
	g.plan = nil
	g.mu.Unlock()

	for _, in := range inbounds {
		_ = in.Close()
	}
	for _, p := range pools {
		_ = p.Close()
	}
	if plan != nil {
		plan.Close()
	}
	return nil
}

// createRuntime builds the initial resident runtime generation from config.
func (m *Manager) createRuntime(ctx context.Context, cfg *config.Config, buildOptions builder.BuildOptions) (*runtimeGeneration, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is nil")
	}
	if m.monitorMgr == nil {
		return nil, fmt.Errorf("monitor manager not initialized")
	}
	plan, err := builder.BuildWithOptions(cfg, buildOptions)
	if err != nil {
		return nil, err
	}
	nodes := make(map[string]pool.Upstream, len(plan.Nodes))
	for tag, node := range plan.Nodes {
		if node != nil && node.Upstream != nil {
			nodes[tag] = node.Upstream
		}
	}
	logger := poolLoggerAdapter{logger: m.logger}
	deps := pool.Dependencies{
		Nodes:        nodes,
		Logger:       logger,
		Monitor:      m.monitorMgr,
		SessionStore: m.routingStore,
	}
	pools := make(map[string]*pool.Pool, len(plan.Pools))
	cleanup := func() {
		for _, p := range pools {
			_ = p.Close()
		}
		plan.Close()
	}
	for _, poolPlan := range plan.Pools {
		opts := poolPlan.Options
		opts.Tag = poolPlan.Tag
		p, err := pool.New(opts, deps)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("initialize pool %q: %w", poolPlan.Tag, err)
		}
		pools[poolPlan.Tag] = p
	}
	inbounds := make(map[string]*session.Inbound, len(plan.Inbounds))
	for _, ip := range plan.Inbounds {
		target := pools[ip.TargetPool]
		if target == nil {
			cleanup()
			return nil, fmt.Errorf("inbound %q target pool %q is missing", ip.Tag, ip.TargetPool)
		}
		in, err := session.NewInbound(ctx, sessionOptions(ip, target))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("initialize inbound %q: %w", ip.Tag, err)
		}
		inbounds[ip.Key] = in
	}
	return &runtimeGeneration{
		ctx:        ctx,
		plan:       plan,
		pools:      pools,
		inbounds:   inbounds,
		frontPorts: copyPorts(buildOptions.Ports),
	}, nil
}

// Apply incrementally reconciles the resident runtime with a new config.
// Untouched nodes keep their upstream instance, shared failure state and
// monitor entry; only added/changed public listeners or upstreams are touched.
// It returns tags whose upstream was newly created or replaced (for probing).
func (g *runtimeGeneration) Apply(ctx context.Context, cfg *config.Config, m *Manager, front *frontRelay) ([]string, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is nil")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, fmt.Errorf("runtime generation closed")
	}

	// 1. Reconcile loopback ports: keep ports for existing front keys so their
	// inbounds stay bound; allocate fresh ports for new keys only.
	desiredSpecs := builder.FrontInbounds(cfg)
	desiredKeys := make(map[string]bool, len(desiredSpecs))
	for _, spec := range desiredSpecs {
		desiredKeys[spec.Key] = true
	}
	ports := make(map[string]uint16, len(desiredSpecs))
	used := make(map[uint16]bool, len(desiredSpecs))
	for key, port := range g.frontPorts {
		if desiredKeys[key] && port > 0 {
			ports[key] = port
			used[port] = true
		}
	}
	for _, spec := range desiredSpecs {
		if _, ok := ports[spec.Key]; ok {
			continue
		}
		port, err := allocateOneLoopbackPort(used)
		if err != nil {
			return nil, fmt.Errorf("allocate internal port for %s: %w", spec.Key, err)
		}
		ports[spec.Key] = port
		used[port] = true
	}

	// 2. Build the new plan, reusing upstreams whose mapping is unchanged.
	oldPlan := g.plan
	reuse := make(map[string]*builder.NodePlan, len(oldPlan.Nodes))
	for tag, node := range oldPlan.Nodes {
		if node != nil {
			reuse[tag] = node
		}
	}
	newPlan, err := builder.BuildWithOptions(cfg, builder.BuildOptions{
		Front: true,
		Ports: ports,
		Reuse: reuse,
	})
	if err != nil {
		return nil, err
	}

	// 3. Pre-check public listener binds before touching any runtime state.
	if err := front.CheckBind(desiredSpecs); err != nil {
		newPlan.Close()
		return nil, err
	}

	// 4. Classify node changes.
	removedTags := make([]string, 0)
	for tag, oldNode := range oldPlan.Nodes {
		if newPlan.Nodes[tag] == nil {
			removedTags = append(removedTags, tag)
		} else if oldNode != nil && oldNode.Upstream != nil && oldNode.Upstream != newPlan.Nodes[tag].Upstream {
			removedTags = append(removedTags, tag)
		}
	}
	probeTags := make([]string, 0)
	for tag, node := range newPlan.Nodes {
		if !node.Reused {
			probeTags = append(probeTags, tag)
		}
	}

	// 5. Sync monitor node set: drop removed tags, keep existing entries intact.
	infos := make([]monitor.NodeInfo, 0, len(newPlan.Metadata))
	for tag, meta := range newPlan.Metadata {
		infos = append(infos, toNodeInfo(tag, meta))
	}
	if m.monitorMgr != nil {
		m.monitorMgr.SyncNodes(infos)
	}

	// 6. Apply pools in place; create new pools and close removed ones.
	nodes := make(map[string]pool.Upstream, len(newPlan.Nodes))
	for tag, node := range newPlan.Nodes {
		if node != nil && node.Upstream != nil {
			nodes[tag] = node.Upstream
		}
	}
	logger := poolLoggerAdapter{logger: m.logger}
	deps := pool.Dependencies{
		Nodes:        nodes,
		Logger:       logger,
		Monitor:      m.monitorMgr,
		SessionStore: m.routingStore,
	}
	newPools := make(map[string]*pool.Pool, len(newPlan.Pools))
	for _, pp := range newPlan.Pools {
		opts := pp.Options
		opts.Tag = pp.Tag
		if existing := g.pools[pp.Tag]; existing != nil {
			existing.Apply(opts, deps)
			newPools[pp.Tag] = existing
			continue
		}
		p, err := pool.New(opts, deps)
		if err != nil {
			return nil, fmt.Errorf("initialize pool %q: %w", pp.Tag, err)
		}
		newPools[pp.Tag] = p
	}
	for tag, p := range g.pools {
		if newPools[tag] == nil {
			_ = p.Close()
		}
	}

	// 7. Update inbounds in place; start new ones and close removed ones.
	newInbounds := make(map[string]*session.Inbound, len(newPlan.Inbounds))
	for _, ip := range newPlan.Inbounds {
		target := newPools[ip.TargetPool]
		if target == nil {
			return nil, fmt.Errorf("inbound %q target pool %q is missing", ip.Tag, ip.TargetPool)
		}
		if existing := g.inbounds[ip.Key]; existing != nil {
			existing.Update(sessionOptions(ip, target))
			newInbounds[ip.Key] = existing
			continue
		}
		in, err := session.NewInbound(ctx, sessionOptions(ip, target))
		if err != nil {
			return nil, fmt.Errorf("initialize inbound %q: %w", ip.Tag, err)
		}
		if err := in.Start(); err != nil {
			_ = in.Close()
			return nil, err
		}
		newInbounds[ip.Key] = in
	}
	for key, in := range g.inbounds {
		if newInbounds[key] == nil {
			_ = in.Close()
		}
	}

	// 8. Switch front relay targets atomically.
	targets, err := frontTargetsFor(desiredSpecs, ports)
	if err != nil {
		return nil, err
	}
	if err := front.Apply(desiredSpecs, targets); err != nil {
		return nil, fmt.Errorf("switch front listeners: %w", err)
	}

	// 9. Replace plan and release old upstreams / shared state for removed tags.
	g.plan = newPlan
	g.pools = newPools
	g.inbounds = newInbounds
	g.frontPorts = ports
	closeReplacedUpstreams(oldPlan, newPlan)
	for _, tag := range removedTags {
		if newPlan.Nodes[tag] == nil {
			pool.DeleteSharedState(tag)
		}
	}
	return probeTags, nil
}

func toNodeInfo(tag string, meta pool.MemberMeta) monitor.NodeInfo {
	return monitor.NodeInfo{
		Tag:           tag,
		Name:          meta.Name,
		URI:           meta.URI,
		Mode:          meta.Mode,
		ListenAddress: meta.ListenAddress,
		Port:          meta.Port,
		Region:        meta.Region,
		Country:       meta.Country,
	}
}

func sessionOptions(ip builder.InboundPlan, target *pool.Pool) session.Options {
	users := make([]session.Credential, 0, len(ip.Users))
	for _, u := range ip.Users {
		users = append(users, session.Credential{Username: u.Username, Password: u.Password})
	}
	return session.Options{
		Tag:                ip.Tag,
		ListenAddress:      ip.ListenAddress,
		ListenPort:         ip.ListenPort,
		Users:              users,
		SessionEnabled:     ip.SessionEnabled,
		FrontProxyProtocol: ip.ProxyProtocol,
		IdleTimeout:        ip.IdleTimeout,
		Target:             target,
	}
}

func copyPorts(in map[string]uint16) map[string]uint16 {
	out := make(map[string]uint16, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func closeReplacedUpstreams(oldPlan, newPlan *builder.Plan) {
	if oldPlan == nil {
		return
	}
	for tag, oldNode := range oldPlan.Nodes {
		if oldNode == nil || oldNode.Upstream == nil {
			continue
		}
		if next := newPlan.Nodes[tag]; next != nil && next.Upstream == oldNode.Upstream {
			continue
		}
		if closer, ok := oldNode.Upstream.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}
}

type poolLoggerAdapter struct {
	logger Logger
}

func (a poolLoggerAdapter) Debug(args ...any) {}
func (a poolLoggerAdapter) Info(args ...any) {
	if a.logger != nil {
		a.logger.Infof("[pool] %s", fmt.Sprint(args...))
	}
}
func (a poolLoggerAdapter) Warn(args ...any) {
	if a.logger != nil {
		a.logger.Warnf("[pool] %s", fmt.Sprint(args...))
	}
}
