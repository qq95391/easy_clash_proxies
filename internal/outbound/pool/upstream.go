package pool

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"

	"easy_clash_proxies/internal/destination"
	"easy_clash_proxies/internal/monitor"
	"easy_clash_proxies/internal/routing"
)

const (
	networkTCP = "tcp"
	networkUDP = "udp"
)

// Upstream is the protocol dialer behind one pool member. It is implemented by
// the mihomo-backed node adapter in the builder package.
type Upstream interface {
	Network() []string
	DialContext(ctx context.Context, network string, dest destination.Addr) (net.Conn, error)
	ListenPacket(ctx context.Context, dest destination.Addr) (net.PacketConn, error)
}

// Logger is the minimal logging surface used by the pool scheduler.
type Logger interface {
	Debug(args ...any)
	Info(args ...any)
	Warn(args ...any)
}

type defaultPoolLogger struct{}

func (defaultPoolLogger) Debug(args ...any) {}
func (defaultPoolLogger) Info(args ...any)  { log.Printf("[pool] %s", fmt.Sprint(args...)) }
func (defaultPoolLogger) Warn(args ...any)  { log.Printf("[pool] WARN: %s", fmt.Sprint(args...)) }

// Dependencies are the runtime collaborators a pool needs. Tests can inject
// fake upstreams / loggers without touching the core scheduler.
type Dependencies struct {
	Nodes        map[string]Upstream
	Logger       Logger
	Monitor      *monitor.Manager
	SessionStore *routing.Store
}

func poolError(args ...any) error {
	return errors.New(fmt.Sprint(args...))
}
