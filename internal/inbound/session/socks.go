package session

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"easy_clash_proxies/internal/destination"
	"easy_clash_proxies/internal/routing"
)

const (
	socks5Version              = 0x05
	socks5AuthNone             = 0x00
	socks5AuthUserPass         = 0x02
	socks5AuthNoAcceptable     = 0xff
	socks5CmdConnect           = 0x01
	socks5CmdUDPAssociate      = 0x03
	socks5RepSuccess           = 0x00
	socks5RepGeneralFailure    = 0x01
	socks5RepNetworkUnreach    = 0x03
	socks5RepHostUnreach       = 0x04
	socks5RepConnectionRefused = 0x05
	socks5RepCmdNotSupported   = 0x07
	socks5AtypIPv4             = 0x01
	socks5AtypDomain           = 0x03
	socks5AtypIPv6             = 0x04
)

var zeroDest = destination.Parse("0.0.0.0", 0)

func (h *Inbound) handleSOCKS5(ctx context.Context, conn net.Conn, reader *bufio.Reader) (bool, error) {
	version, err := reader.ReadByte()
	if err != nil || version != socks5Version {
		return false, errors.New("invalid SOCKS5 greeting")
	}
	nMethods, err := reader.ReadByte()
	if err != nil {
		return false, errors.New("invalid SOCKS5 greeting")
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(reader, methods); err != nil {
		return false, errors.New("invalid SOCKS5 greeting")
	}
	method := byte(socks5AuthNone)
	if len(h.currentUsers()) != 0 {
		method = socks5AuthUserPass
	}
	if !slices.Contains(methods, method) {
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAcceptable})
		return false, errors.New("no supported SOCKS5 authentication method")
	}
	if _, err := conn.Write([]byte{socks5Version, method}); err != nil {
		return false, err
	}
	if method == socks5AuthUserPass {
		credentials, err := readSOCKS5UserPass(reader)
		if err != nil {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return false, errAuthentication
		}
		var ok bool
		ctx, ok = h.authenticate(ctx, credentials.username, credentials.password)
		status := byte(0x00)
		if !ok {
			status = 0x01
		}
		if _, err := conn.Write([]byte{0x01, status}); err != nil {
			return false, err
		}
		if !ok {
			return false, errAuthentication
		}
	}
	reqHead := make([]byte, 3)
	if _, err := io.ReadFull(reader, reqHead); err != nil {
		return false, errors.New("invalid SOCKS5 request")
	}
	if reqHead[0] != socks5Version {
		_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure, zeroDest)
		return false, errors.New("invalid SOCKS5 request")
	}
	dest, err := readSOCKS5AddrPort(reader)
	if err != nil {
		_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure, zeroDest)
		return false, errors.New("invalid SOCKS5 request")
	}
	_ = conn.SetReadDeadline(time.Time{})
	switch reqHead[1] {
	case socks5CmdConnect:
		if !dest.Valid() {
			_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure, zeroDest)
			return false, errors.New("invalid SOCKS5 destination")
		}
		upstream, dialErr := h.dialTCP(ctx, dest)
		if dialErr != nil {
			_ = writeSOCKS5Reply(conn, socks5ReplyCodeForError(dialErr), zeroDest)
			return false, errors.New("SOCKS5 CONNECT failed")
		}
		bind := destination.FromNetAddr(conn.LocalAddr())
		if err := writeSOCKS5Reply(conn, socks5RepSuccess, bind); err != nil {
			_ = upstream.Close()
			return false, err
		}
		h.relay(conn, reader, upstream)
		return true, nil
	case socks5CmdUDPAssociate:
		return h.handleUDPAssociate(ctx, conn, reader, dest)
	default:
		_ = writeSOCKS5Reply(conn, socks5RepCmdNotSupported, zeroDest)
		return false, errors.New("unsupported SOCKS5 command")
	}
}

type socks5Credentials struct {
	username string
	password string
}

func readSOCKS5UserPass(reader *bufio.Reader) (socks5Credentials, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(reader, head); err != nil {
		return socks5Credentials{}, err
	}
	if head[0] != 0x01 {
		return socks5Credentials{}, errors.New("invalid SOCKS5 authentication version")
	}
	username := make([]byte, head[1])
	if _, err := io.ReadFull(reader, username); err != nil {
		return socks5Credentials{}, err
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(reader, plen); err != nil {
		return socks5Credentials{}, err
	}
	password := make([]byte, plen[0])
	if _, err := io.ReadFull(reader, password); err != nil {
		return socks5Credentials{}, err
	}
	return socks5Credentials{username: string(username), password: string(password)}, nil
}

func readSOCKS5AddrPort(r io.Reader) (destination.Addr, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return destination.Addr{}, err
	}
	var host string
	var ip netip.Addr
	switch atyp[0] {
	case socks5AtypIPv4:
		var raw [4]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return destination.Addr{}, err
		}
		ip = netip.AddrFrom4(raw).Unmap()
	case socks5AtypIPv6:
		var raw [16]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return destination.Addr{}, err
		}
		ip = netip.AddrFrom16(raw).Unmap()
	case socks5AtypDomain:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return destination.Addr{}, err
		}
		if length[0] == 0 {
			return destination.Addr{}, errors.New("empty domain")
		}
		hostBytes := make([]byte, length[0])
		if _, err := io.ReadFull(r, hostBytes); err != nil {
			return destination.Addr{}, err
		}
		host = string(hostBytes)
	default:
		return destination.Addr{}, errors.New("unsupported address type")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return destination.Addr{}, err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	if ip.IsValid() {
		return destination.Addr{IP: ip, Port: port}, nil
	}
	return destination.Addr{Host: host, Port: port}, nil
}

func encodeSOCKS5AddrPort(addr destination.Addr) []byte {
	buf := make([]byte, 0, 22)
	port := addr.Port
	switch {
	case addr.IP.IsValid() && addr.IP.Is4():
		buf = append(buf, socks5AtypIPv4)
		raw := addr.IP.As4()
		buf = append(buf, raw[:]...)
	case addr.IP.IsValid():
		buf = append(buf, socks5AtypIPv6)
		raw := addr.IP.As16()
		buf = append(buf, raw[:]...)
	default:
		host := addr.Host
		if len(host) > 255 {
			host = host[:255]
		}
		buf = append(buf, socks5AtypDomain, byte(len(host)))
		buf = append(buf, host...)
	}
	buf = append(buf, byte(port>>8), byte(port))
	return buf
}

func writeSOCKS5Reply(w io.Writer, reply byte, bind destination.Addr) error {
	buf := []byte{socks5Version, reply, 0x00}
	buf = append(buf, encodeSOCKS5AddrPort(bind)...)
	_, err := w.Write(buf)
	return err
}

func socks5ReplyCodeForError(err error) byte {
	if err == nil {
		return socks5RepSuccess
	}
	msg := err.Error()
	switch {
	case containsAny(msg, "connection refused"):
		return socks5RepConnectionRefused
	case containsAny(msg, "network is unreachable"):
		return socks5RepNetworkUnreach
	case containsAny(msg, "host is unreachable", "no route to host"):
		return socks5RepHostUnreach
	default:
		return socks5RepGeneralFailure
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && len(s) >= len(sub) {
			for i := 0; i+len(sub) <= len(s); i++ {
				if equalFoldASCII(s[i:i+len(sub)], sub) {
					return true
				}
			}
		}
	}
	return false
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// handleUDPAssociate implements SOCKS5 UDP ASSOCIATE using the pool's packet
// dialer. The association lives as long as the TCP control connection.
func (h *Inbound) handleUDPAssociate(ctx context.Context, conn net.Conn, reader *bufio.Reader, _ destination.Addr) (bool, error) {
	localIP := destination.FromNetAddr(conn.LocalAddr()).IP
	network, listenAddr := "udp4", "0.0.0.0:0"
	if localIP.IsValid() {
		if localIP.Is6() {
			network, listenAddr = "udp6", net.JoinHostPort(localIP.String(), "0")
		} else {
			network, listenAddr = "udp4", net.JoinHostPort(localIP.String(), "0")
		}
	}
	var lc net.ListenConfig
	udpConn, err := lc.ListenPacket(ctx, network, listenAddr)
	if err != nil {
		_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure, zeroDest)
		return false, errors.New("SOCKS5 UDP listener failed")
	}
	bind := destination.FromNetAddr(udpConn.LocalAddr())
	if err := writeSOCKS5Reply(conn, socks5RepSuccess, bind); err != nil {
		_ = udpConn.Close()
		return false, err
	}
	clientIP := routing.AccessInfoFromContext(ctx).ClientIP
	if !clientIP.IsValid() {
		clientIP = destination.FromNetAddr(conn.RemoteAddr()).IP
	}
	assoc := &udpAssociation{
		clientConn: conn,
		reader:     reader,
		udp:        udpConn,
		h:          h,
		ctx:        ctx,
		clientIP:   clientIP,
		upstreams:  make(map[string]*udpUpstream),
	}
	go assoc.run()
	return true, nil
}

type udpUpstream struct {
	dest destination.Addr
	conn net.PacketConn
}

type udpAssociation struct {
	clientConn net.Conn
	reader     *bufio.Reader
	udp        net.PacketConn
	h          *Inbound
	ctx        context.Context
	clientIP   netip.Addr

	mu         sync.Mutex
	clientAddr net.Addr
	upstreams  map[string]*udpUpstream
	closed     bool
	closeOnce  sync.Once
}

func (a *udpAssociation) run() {
	go func() {
		_, _ = io.Copy(io.Discard, a.reader)
		a.close()
	}()
	buf := make([]byte, 65535)
	for {
		n, addr, err := a.udp.ReadFrom(buf)
		if err != nil {
			a.mu.Lock()
			closed := a.closed
			a.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		if addr == nil {
			continue
		}
		if a.clientIP.IsValid() && destination.FromNetAddr(addr).IP != a.clientIP {
			continue
		}
		if !a.acceptPeer(addr) {
			continue
		}
		dest, payload, ok := parseSOCKS5UDPRequest(buf[:n])
		if !ok {
			continue
		}
		up := a.getUpstream(dest)
		if up == nil {
			continue
		}
		if _, err := up.conn.WriteTo(payload, dest.UDPAddr()); err != nil {
			a.dropUpstream(up)
		}
	}
}

func (a *udpAssociation) acceptPeer(addr net.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.clientAddr == nil {
		a.clientAddr = addr
		return true
	}
	return a.clientAddr.String() == addr.String()
}

func (a *udpAssociation) getUpstream(dest destination.Addr) *udpUpstream {
	key := dest.String()
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	if up := a.upstreams[key]; up != nil {
		a.mu.Unlock()
		return up
	}
	a.mu.Unlock()

	pc, err := a.h.listenPacket(a.ctx, dest)
	if err != nil {
		return nil
	}
	up := &udpUpstream{dest: dest, conn: pc}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		_ = pc.Close()
		return nil
	}
	if existing := a.upstreams[key]; existing != nil {
		a.mu.Unlock()
		_ = pc.Close()
		return existing
	}
	a.upstreams[key] = up
	a.mu.Unlock()
	go a.pumpUpstream(up)
	return up
}

func (a *udpAssociation) dropUpstream(up *udpUpstream) {
	key := up.dest.String()
	a.mu.Lock()
	if a.upstreams[key] == up {
		delete(a.upstreams, key)
	}
	a.mu.Unlock()
	_ = up.conn.Close()
}

func (a *udpAssociation) pumpUpstream(up *udpUpstream) {
	buf := make([]byte, 65535)
	for {
		n, _, err := up.conn.ReadFrom(buf)
		if err != nil {
			a.dropUpstream(up)
			return
		}
		if n <= 0 {
			continue
		}
		reply := make([]byte, 0, 3+22+n)
		reply = append(reply, 0, 0, 0)
		reply = append(reply, encodeSOCKS5AddrPort(up.dest)...)
		reply = append(reply, buf[:n]...)
		a.mu.Lock()
		peer := a.clientAddr
		closed := a.closed
		a.mu.Unlock()
		if closed || peer == nil {
			return
		}
		if _, err := a.udp.WriteTo(reply, peer); err != nil {
			a.dropUpstream(up)
			return
		}
	}
}

func (a *udpAssociation) close() {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		upstreams := a.upstreams
		a.upstreams = nil
		a.mu.Unlock()
		_ = a.udp.Close()
		_ = a.clientConn.Close()
		for _, up := range upstreams {
			_ = up.conn.Close()
		}
	})
}

func parseSOCKS5UDPRequest(data []byte) (destination.Addr, []byte, bool) {
	if len(data) < 4 {
		return destination.Addr{}, nil, false
	}
	if data[0] != 0 || data[1] != 0 {
		return destination.Addr{}, nil, false
	}
	if data[2] != 0 {
		// FRAG is not supported.
		return destination.Addr{}, nil, false
	}
	var host string
	var ip netip.Addr
	offset := 4
	switch data[3] {
	case socks5AtypIPv4:
		if len(data) < offset+4+2 {
			return destination.Addr{}, nil, false
		}
		var raw [4]byte
		copy(raw[:], data[offset:offset+4])
		ip = netip.AddrFrom4(raw).Unmap()
		offset += 4
	case socks5AtypIPv6:
		if len(data) < offset+16+2 {
			return destination.Addr{}, nil, false
		}
		var raw [16]byte
		copy(raw[:], data[offset:offset+16])
		ip = netip.AddrFrom16(raw).Unmap()
		offset += 16
	case socks5AtypDomain:
		if len(data) < offset+1 {
			return destination.Addr{}, nil, false
		}
		length := int(data[offset])
		offset++
		if length == 0 || len(data) < offset+length+2 {
			return destination.Addr{}, nil, false
		}
		host = string(data[offset : offset+length])
		offset += length
	default:
		return destination.Addr{}, nil, false
	}
	port := binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2
	if port == 0 {
		return destination.Addr{}, nil, false
	}
	if ip.IsValid() {
		return destination.Addr{IP: ip, Port: port}, data[offset:], true
	}
	return destination.Addr{Host: host, Port: port}, data[offset:], true
}
