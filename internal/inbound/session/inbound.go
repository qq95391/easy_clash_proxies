// Package session implements a mixed HTTP/SOCKS4/SOCKS5 ingress with
// authenticated, dynamically named sessions. It dials upstreams through a
// Dialer (the pool scheduler) instead of a kernel router.
package session

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"easy_clash_proxies/internal/accounts"
	"easy_clash_proxies/internal/destination"
	"easy_clash_proxies/internal/metrics"
	"easy_clash_proxies/internal/routing"
)

const Type = "session-mixed"
const handshakeTimeout = 30 * time.Second

var errAuthentication = errors.New("proxy authentication failed")

// Credential is one static username/password entry for an ingress listener.
type Credential struct {
	Username string
	Password string
}

// Dialer dials upstream destinations through the pool scheduler.
type Dialer interface {
	DialContext(ctx context.Context, network string, destination destination.Addr) (net.Conn, error)
	ListenPacket(ctx context.Context, destination destination.Addr) (net.PacketConn, error)
}

// Options configures one ingress listener.
type Options struct {
	Tag                string
	ListenAddress      string
	ListenPort         uint16
	Users              []Credential
	SessionEnabled     bool
	FrontProxyProtocol bool
	IdleTimeout        time.Duration
	Target             Dialer
}

// Inbound is one HTTP/SOCKS mixed listener. Dynamic fields (users,
// sessionEnabled, idleTimeout, target) are guarded by optsMu so incremental
// hot apply can update them in place without restarting the listener.
type Inbound struct {
	ctx           context.Context
	tag           string
	frontProxy    bool
	listenAddress string
	listenPort    uint16

	optsMu         sync.RWMutex
	users          []Credential
	sessionEnabled bool
	idleTimeout    time.Duration
	target         Dialer

	mu          sync.Mutex
	rawListener net.Listener
	listening   bool
}

// NewInbound constructs an ingress listener. Start binds and serves it.
func NewInbound(ctx context.Context, options Options) (*Inbound, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tag := options.Tag
	if tag == "" {
		tag = Type
	}
	users := make([]Credential, 0, len(options.Users))
	for _, u := range options.Users {
		if u.Username == "" {
			continue
		}
		users = append(users, u)
	}
	return &Inbound{
		ctx:            ctx,
		tag:            tag,
		users:          users,
		sessionEnabled: options.SessionEnabled,
		frontProxy:     options.FrontProxyProtocol,
		listenAddress:  options.ListenAddress,
		listenPort:     options.ListenPort,
		idleTimeout:    options.IdleTimeout,
		target:         options.Target,
	}, nil
}

// Tag returns the inbound tag.
func (h *Inbound) Tag() string { return h.tag }

// Update swaps the dynamic options in place without rebinding the listener.
// Existing connections keep running; new connections observe the new users,
// session policy, idle timeout and pool target immediately.
func (h *Inbound) Update(options Options) {
	users := make([]Credential, 0, len(options.Users))
	for _, u := range options.Users {
		if u.Username == "" {
			continue
		}
		users = append(users, u)
	}
	ConfigureIdleTimeout(options.IdleTimeout)
	h.optsMu.Lock()
	h.users = users
	h.sessionEnabled = options.SessionEnabled
	h.idleTimeout = options.IdleTimeout
	if options.Target != nil {
		h.target = options.Target
	}
	h.optsMu.Unlock()
}

func (h *Inbound) currentUsers() []Credential {
	h.optsMu.RLock()
	defer h.optsMu.RUnlock()
	return h.users
}

func (h *Inbound) currentSessionEnabled() bool {
	h.optsMu.RLock()
	defer h.optsMu.RUnlock()
	return h.sessionEnabled
}

func (h *Inbound) currentTarget() Dialer {
	h.optsMu.RLock()
	defer h.optsMu.RUnlock()
	return h.target
}

// Addr returns the bound listener address, or nil before Start.
func (h *Inbound) Addr() net.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rawListener == nil {
		return nil
	}
	return h.rawListener.Addr()
}

// Start binds the listener and starts accepting connections.
func (h *Inbound) Start() error {
	h.optsMu.RLock()
	idle := h.idleTimeout
	h.optsMu.RUnlock()
	ConfigureIdleTimeout(idle)
	address := strings.TrimSpace(h.listenAddress)
	if address == "" {
		address = "0.0.0.0"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(address, strconv.Itoa(int(h.listenPort))))
	if err != nil {
		return err
	}
	h.mu.Lock()
	if h.listening {
		h.mu.Unlock()
		_ = ln.Close()
		return errors.New("session inbound already started")
	}
	h.rawListener = ln
	h.listening = true
	h.mu.Unlock()
	go h.acceptLoop(ln)
	return nil
}

// Close stops accepting new connections. Accepted connections keep running
// until they finish or their owning generation closes them.
func (h *Inbound) Close() error {
	h.mu.Lock()
	ln := h.rawListener
	h.rawListener = nil
	h.listening = false
	h.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (h *Inbound) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient accept errors should not spin hot.
			time.Sleep(20 * time.Millisecond)
			continue
		}
		go h.serveConn(conn)
	}
}

func (h *Inbound) serveConn(raw net.Conn) {
	conn := wrapIdleConn(raw)
	owned := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				owned = false
			}
		}()
		owned = h.handleConn(conn)
	}()
	if !owned {
		_ = conn.Close()
	}
}

// handleConn returns true when the connection ownership was handed to a
// handler (tunnel or UDP association) that will close it itself.
func (h *Inbound) handleConn(conn net.Conn) bool {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	reader := bufio.NewReader(conn)
	var source destination.Addr

	if h.frontProxy {
		frontReader := bufio.NewReaderSize(conn, 256)
		line, err := frontReader.ReadString('\n')
		if err != nil {
			return false
		}
		remote, local, err := parseProxyProtocolLine(strings.TrimRight(line, "\r\n"), conn.RemoteAddr(), conn.LocalAddr())
		if err != nil {
			return false
		}
		source = destination.FromNetAddr(remote)
		wrapped := &frontProxyConn{Conn: conn, reader: frontReader, remote: remote, local: local}
		conn = wrapped
		reader = bufio.NewReader(wrapped)
	} else {
		source = destination.FromNetAddr(conn.RemoteAddr())
	}
	_ = conn.SetReadDeadline(time.Time{})

	ctx := routing.WithAccessInfo(h.ctx, routing.AccessInfo{
		ClientIP: source.IP,
		Client:   source.String(),
		Inbound:  Type,
	})
	if !source.Valid() && conn.RemoteAddr() != nil {
		ctx = routing.WithAccessInfo(ctx, routing.AccessInfo{
			Client:  conn.RemoteAddr().String(),
			Inbound: Type,
		})
	}

	first, err := reader.Peek(1)
	if err != nil {
		return false
	}
	switch first[0] {
	case socks4Version:
		owned, _ := h.handleSOCKS4(ctx, conn, reader)
		return owned
	case socks5Version:
		owned, _ := h.handleSOCKS5(ctx, conn, reader)
		return owned
	default:
		owned, _ := h.handleHTTP(ctx, conn, reader)
		return owned
	}
}

func (h *Inbound) authenticate(ctx context.Context, username, password string) (context.Context, bool) {
	// Independent accounts take precedence and are hot-swappable: the store
	// publishes a new snapshot on every CRUD without rebuilding this inbound.
	if baseUser, session, ok := accounts.Default().AuthenticateUser(username, password, h.currentSessionEnabled()); ok {
		if session != "" {
			ctx = routing.WithSession(ctx, username)
		} else {
			ctx = routing.WithSession(ctx, "")
		}
		ctx = routing.WithBaseUser(ctx, baseUser)
		ctx = withAccessUser(ctx, username)
		return ctx, true
	}
	// Legacy single listener credentials remain valid during migration.
	users := h.currentUsers()
	exactMatch := false
	for _, user := range users {
		if username == user.Username {
			exactMatch = true
			if _, ok := routing.VerifyProxyCredentials(user.Username, user.Password, username, password, false); ok {
				ctx = routing.WithBaseUser(routing.WithSession(ctx, ""), user.Username)
				ctx = withAccessUser(ctx, username)
				return ctx, true
			}
		}
	}
	if exactMatch {
		return ctx, false
	}
	for _, user := range users {
		name, ok := routing.VerifyProxyCredentials(user.Username, user.Password, username, password, h.currentSessionEnabled())
		if ok {
			ctx = routing.WithBaseUser(ctx, user.Username)
			if name != "" {
				ctx = routing.WithSession(ctx, username)
			}
			ctx = withAccessUser(ctx, username)
			return ctx, true
		}
	}
	return ctx, false
}

func withAccessUser(ctx context.Context, user string) context.Context {
	info := routing.AccessInfoFromContext(ctx)
	info.User = user
	return routing.WithAccessInfo(ctx, info)
}

func (h *Inbound) dialTCP(ctx context.Context, dest destination.Addr) (net.Conn, error) {
	target := h.currentTarget()
	if target == nil {
		return nil, errors.New("no upstream target configured")
	}
	conn, err := target.DialContext(ctx, "tcp", dest)
	if err != nil {
		return nil, err
	}
	return &meteredConn{Conn: conn}, nil
}

func (h *Inbound) listenPacket(ctx context.Context, dest destination.Addr) (net.PacketConn, error) {
	target := h.currentTarget()
	if target == nil {
		return nil, errors.New("no upstream target configured")
	}
	conn, err := target.ListenPacket(ctx, dest)
	if err != nil {
		return nil, err
	}
	return &meteredPacketConn{PacketConn: conn}, nil
}

// meteredConn counts bytes exchanged with the upstream node: writes are
// uploads and reads are downloads.
type meteredConn struct {
	net.Conn
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		metrics.AddDownloadBytes(int64(n))
	}
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		metrics.AddUploadBytes(int64(n))
	}
	return n, err
}

type meteredPacketConn struct {
	net.PacketConn
}

func (c *meteredPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if n > 0 {
		metrics.AddDownloadBytes(int64(n))
	}
	return n, addr, err
}

func (c *meteredPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if n > 0 {
		metrics.AddUploadBytes(int64(n))
	}
	return n, err
}

// relay copies bytes bidirectionally between the client and upstream and
// closes both endpoints when done. Buffered bytes already read during the
// handshake are flushed to upstream first.
func (h *Inbound) relay(client net.Conn, clientReader *bufio.Reader, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()
	if clientReader != nil && clientReader.Buffered() > 0 {
		if _, err := io.CopyN(upstream, clientReader, int64(clientReader.Buffered())); err != nil {
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var src io.Reader = client
		if clientReader != nil {
			src = clientReader
		}
		_, _ = io.Copy(upstream, src)
		if tcp, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tcp.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tcp, ok := client.(interface{ CloseWrite() error }); ok {
			_ = tcp.CloseWrite()
		}
	}()
	wg.Wait()
}

// bufferedConn preserves bytes already read past a protocol handshake.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

type frontProxyConn struct {
	net.Conn
	reader *bufio.Reader
	remote net.Addr
	local  net.Addr
}

func (c *frontProxyConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *frontProxyConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}
func (c *frontProxyConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return c.Conn.LocalAddr()
}

func parseProxyProtocolLine(line string, defaultRemote, defaultLocal net.Addr) (net.Addr, net.Addr, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "PROXY" {
		return nil, nil, errors.New("missing PROXY protocol header")
	}
	switch fields[1] {
	case "UNKNOWN":
		return defaultRemote, defaultLocal, nil
	case "TCP4", "TCP6":
		if len(fields) < 6 {
			return nil, nil, errors.New("malformed PROXY protocol header")
		}
		srcIP := net.ParseIP(fields[2])
		dstIP := net.ParseIP(fields[3])
		srcPort, err1 := strconv.Atoi(fields[4])
		dstPort, err2 := strconv.Atoi(fields[5])
		if srcIP == nil || dstIP == nil || err1 != nil || err2 != nil {
			return nil, nil, errors.New("invalid PROXY protocol addresses")
		}
		return &net.TCPAddr{IP: srcIP, Port: srcPort}, &net.TCPAddr{IP: dstIP, Port: dstPort}, nil
	default:
		return nil, nil, errors.New("unsupported PROXY protocol header")
	}
}
