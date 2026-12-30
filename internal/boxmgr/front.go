package boxmgr

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"easy_clash_proxies/internal/builder"
)

// frontTarget is the loopback backend endpoint for one public listener.
type frontTarget struct {
	Addr string
}

type frontEntry struct {
	spec   builder.FrontInbound
	ln     net.Listener
	target atomic.Value // frontTarget
}

// frontRelay owns the stable public listeners. It forwards each accepted TCP
// connection to the resident runtime's loopback inbound and prepends a PROXY
// protocol v1 header so the session ingress still sees the real client address.
// Incremental hot apply reconciles the listener set via Apply without disturbing
// existing accepted connections.
type frontRelay struct {
	mu      sync.Mutex
	entries map[string]*frontEntry
	closed  bool
}

func newFrontRelay() *frontRelay {
	return &frontRelay{entries: make(map[string]*frontEntry)}
}

// Apply reconciles the public listener set and switches targets atomically.
// Existing accepted connections keep running until they finish; listeners whose
// address/port are unchanged are not rebound.
func (f *frontRelay) Apply(specs []builder.FrontInbound, targets map[string]frontTarget) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("front relay is closed")
	}
	desired := make(map[string]builder.FrontInbound, len(specs))
	for _, spec := range specs {
		if spec.Network != "" && spec.Network != "tcp" {
			continue
		}
		desired[spec.Key] = spec
	}
	next := make(map[string]*frontEntry, len(desired))
	opened := make([]*frontEntry, 0)
	for key, spec := range desired {
		target, ok := targets[key]
		if !ok || target.Addr == "" {
			for _, entry := range opened {
				_ = entry.ln.Close()
			}
			return fmt.Errorf("front target missing for %s", key)
		}
		if existing, ok := f.entries[key]; ok && existing.spec.Address == spec.Address && existing.spec.Port == spec.Port {
			next[key] = existing
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(spec.Address, strconv.Itoa(int(spec.Port))))
		if err != nil {
			for _, entry := range opened {
				_ = entry.ln.Close()
			}
			return fmt.Errorf("listen front %s on %s:%d: %w", key, spec.Address, spec.Port, err)
		}
		entry := &frontEntry{spec: spec, ln: ln}
		entry.target.Store(target)
		opened = append(opened, entry)
		next[key] = entry
	}
	// Close listeners that disappeared or changed address/port.
	for key, existing := range f.entries {
		if kept, ok := next[key]; ok && kept == existing {
			continue
		}
		_ = existing.ln.Close()
	}
	// Swap target for reused listeners and install newly bound ones.
	for key, entry := range next {
		entry.target.Store(targets[key])
	}
	f.entries = next
	for _, entry := range opened {
		go f.serve(entry)
	}
	return nil
}

// CheckBind pre-validates that any new or changed public listener can bind
// before an incremental apply mutates runtime state.
func (f *frontRelay) CheckBind(specs []builder.FrontInbound) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("front relay is closed")
	}
	for _, spec := range specs {
		if spec.Network != "" && spec.Network != "tcp" {
			continue
		}
		if existing, ok := f.entries[spec.Key]; ok && existing.spec.Address == spec.Address && existing.spec.Port == spec.Port {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(spec.Address, strconv.Itoa(int(spec.Port))))
		if err != nil {
			return fmt.Errorf("listen front %s on %s:%d: %w", spec.Key, spec.Address, spec.Port, err)
		}
		_ = ln.Close()
	}
	return nil
}

func (f *frontRelay) serve(entry *frontEntry) {
	for {
		conn, err := entry.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		go f.handle(conn, entry)
	}
}

func (f *frontRelay) handle(client net.Conn, entry *frontEntry) {
	defer client.Close()
	raw := entry.target.Load()
	if raw == nil {
		return
	}
	target := raw.(frontTarget)
	upstream, err := net.DialTimeout("tcp", target.Addr, 10*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	if _, err := upstream.Write(proxyProtocolHeader(client.RemoteAddr(), client.LocalAddr())); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	wg.Wait()
}

func proxyProtocolHeader(src, dst net.Addr) []byte {
	srcTCP, srcOK := src.(*net.TCPAddr)
	dstTCP, dstOK := dst.(*net.TCPAddr)
	if !srcOK || !dstOK {
		return []byte("PROXY UNKNOWN\r\n")
	}
	src4, dst4 := srcTCP.IP.To4(), dstTCP.IP.To4()
	switch {
	case src4 != nil && dst4 != nil:
		return []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", src4.String(), dst4.String(), srcTCP.Port, dstTCP.Port))
	case src4 == nil && dst4 == nil:
		return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", srcTCP.IP.String(), dstTCP.IP.String(), srcTCP.Port, dstTCP.Port))
	default:
		return []byte("PROXY UNKNOWN\r\n")
	}
}

// Close stops accepting new connections. Already accepted connections continue
// until they finish.
func (f *frontRelay) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	f.closed = true
	for _, entry := range f.entries {
		_ = entry.ln.Close()
	}
	f.entries = nil
}

func allocateOneLoopbackPort(used map[uint16]bool) (uint16, error) {
	for attempt := 0; attempt < 64; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		_ = ln.Close()
		if port == 0 || used[port] {
			continue
		}
		return port, nil
	}
	return 0, fmt.Errorf("exhausted")
}

func allocateFrontPorts(specs []builder.FrontInbound) (map[string]uint16, error) {
	ports := make(map[string]uint16, len(specs))
	used := make(map[uint16]bool, len(specs))
	for _, spec := range specs {
		port, err := allocateOneLoopbackPort(used)
		if err != nil {
			return nil, fmt.Errorf("allocate internal port for %s: %w", spec.Key, err)
		}
		used[port] = true
		ports[spec.Key] = port
	}
	return ports, nil
}

func frontTargetsFor(specs []builder.FrontInbound, ports map[string]uint16) (map[string]frontTarget, error) {
	targets := make(map[string]frontTarget, len(specs))
	for _, spec := range specs {
		port := ports[spec.Key]
		if port == 0 {
			return nil, fmt.Errorf("internal port missing for %s", spec.Key)
		}
		targets[spec.Key] = frontTarget{Addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))}
	}
	return targets, nil
}
