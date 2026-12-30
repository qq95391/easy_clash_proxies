package pool

import (
	"context"
	"net"
	"sync"

	"easy_clash_proxies/internal/destination"
)

// NetDialer provides standard Go net.Conn dialing through a pool outbound.
type NetDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

var dialerRegistry sync.Map // map[string]NetDialer

// poolDialerAdapter wraps a Pool to satisfy NetDialer.
type poolDialerAdapter struct {
	pool *Pool
}

func (a *poolDialerAdapter) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dest, err := destination.ParseString(address)
	if err != nil {
		return nil, err
	}
	return a.pool.DialContext(ctx, network, dest)
}

// registerDialer adds a pool to the global dialer registry.
func registerDialer(tag string, p *Pool) {
	dialerRegistry.Store(tag, &poolDialerAdapter{pool: p})
}

// GetDialer returns a NetDialer for the given pool tag.
func GetDialer(tag string) (NetDialer, bool) {
	v, ok := dialerRegistry.Load(tag)
	if !ok {
		return nil, false
	}
	return v.(NetDialer), true
}

// ResetDialerRegistry clears the dialer registry (called during config reload).
func ResetDialerRegistry() {
	dialerRegistry.Range(func(key, _ any) bool {
		dialerRegistry.Delete(key)
		return true
	})
}

// unregisterDialer removes only the closing pool's adapter. A replacement pool
// may already have registered the same tag during a failed startup/rollback.
func unregisterDialer(tag string, p *Pool) {
	value, ok := dialerRegistry.Load(tag)
	if !ok {
		return
	}
	adapter, ok := value.(*poolDialerAdapter)
	if ok && adapter.pool == p {
		dialerRegistry.CompareAndDelete(tag, value)
	}
}
