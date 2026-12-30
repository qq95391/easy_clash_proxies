package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"easy_clash_proxies/internal/destination"
	"easy_clash_proxies/internal/routing"
)

type routeResult struct {
	user, session, baseUser, inbound string
	dest                             destination.Addr
}

func resultFromCtx(ctx context.Context, dest destination.Addr) routeResult {
	info := routing.AccessInfoFromContext(ctx)
	return routeResult{
		user:     info.User,
		session:  routing.SessionFromContext(ctx),
		baseUser: routing.BaseUserFromContext(ctx),
		inbound:  info.Inbound,
		dest:     dest,
	}
}

type testDialer struct {
	dial   func(ctx context.Context, network string, dest destination.Addr, upstream net.Conn)
	packet func(ctx context.Context, dest destination.Addr) (net.PacketConn, error)
}

func (d *testDialer) DialContext(ctx context.Context, network string, dest destination.Addr) (net.Conn, error) {
	if d.dial == nil {
		return nil, errors.New("upstream dial failed")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		d.dial(ctx, network, dest, server)
	}()
	return client, nil
}

func (d *testDialer) ListenPacket(ctx context.Context, dest destination.Addr) (net.PacketConn, error) {
	if d.packet == nil {
		return nil, errors.New("udp not supported")
	}
	return d.packet(ctx, dest)
}

func newTestInbound(t *testing.T, users []Credential, target Dialer) *Inbound {
	t.Helper()
	in, err := NewInbound(context.Background(), Options{
		Tag:            "test-in",
		ListenAddress:  "127.0.0.1",
		ListenPort:     0,
		Users:          users,
		SessionEnabled: true,
		Target:         target,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })
	return in
}

func dialTestInbound(t *testing.T, in *Inbound) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", in.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial ingress: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func testUsers() []Credential {
	return []Credential{{Username: "wang.name", Password: "secret"}}
}

func basicHeader(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

func echoDialHandler(results chan<- routeResult) func(context.Context, string, destination.Addr, net.Conn) {
	return func(ctx context.Context, _ string, dest destination.Addr, upstream net.Conn) {
		if results != nil {
			results <- resultFromCtx(ctx, dest)
		}
		_, _ = io.Copy(upstream, upstream)
	}
}

func httpResponder(results chan<- routeResult, fn func(req *http.Request, ctx context.Context, body []byte) (int, string, http.Header)) func(context.Context, string, destination.Addr, net.Conn) {
	return func(ctx context.Context, _ string, dest destination.Addr, upstream net.Conn) {
		reader := bufio.NewReader(upstream)
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		body, _ := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if results != nil {
			results <- resultFromCtx(ctx, dest)
		}
		status, respBody, headers := fn(req, ctx, body)
		if headers == nil {
			headers = make(http.Header)
		}
		resp := &http.Response{
			Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			StatusCode: status, Header: headers,
			Body:          io.NopCloser(strings.NewReader(respBody)),
			ContentLength: int64(len(respBody)), Request: req,
		}
		_ = resp.Write(upstream)
	}
}

func TestHTTPPerRequestSessionIsolation(t *testing.T) {
	results := make(chan routeResult, 3)
	target := &testDialer{dial: httpResponder(results, func(req *http.Request, ctx context.Context, body []byte) (int, string, http.Header) {
		if req.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy authorization leaked upstream")
		}
		return 200, routing.SessionFromContext(ctx), nil
	})}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	reader := bufio.NewReader(client)
	for _, username := range []string{"wang.name.first", "wang.name", "wang.name.second"} {
		fmt.Fprintf(client, "GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\n\r\n", basicHeader(username, "secret"))
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("response status %d, body error %v", resp.StatusCode, err)
		}
		wantSession := username
		if username == "wang.name" {
			wantSession = ""
		}
		if string(body) != wantSession {
			t.Fatalf("response used session %q, want %q", body, wantSession)
		}
		got := <-results
		if got.user != username || got.session != wantSession {
			t.Fatalf("incorrect routed identity: %+v", got)
		}
	}
}

// A named session authenticates as "account.session". Pool rules are keyed by
// the account, so the inbound must record the account name next to the session.
func TestHTTPSessionRecordsBaseAccount(t *testing.T) {
	results := make(chan routeResult, 1)
	target := &testDialer{dial: httpResponder(results, func(req *http.Request, ctx context.Context, body []byte) (int, string, http.Header) {
		return 204, "", nil
	})}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	fmt.Fprintf(client, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\n\r\n", basicHeader("wang.name.task_01", "secret"))
	if _, err := http.ReadResponse(bufio.NewReader(client), nil); err != nil {
		t.Fatal(err)
	}
	got := <-results
	if got.user != "wang.name.task_01" || got.baseUser != "wang.name" {
		t.Fatalf("routed identity = %+v, want user wang.name.task_01 base wang.name", got)
	}
}

func TestHTTPAuthenticationRejectedWithoutLeakingCredentials(t *testing.T) {
	for i, header := range []string{
		"", basicHeader("wang.name.xyz", "incorrect"), basicHeader("wang.name.", "secret"),
		basicHeader("wang.name.bad.dot", "secret"), basicHeader("other.xyz", "secret"), "Basic invalid-base64",
	} {
		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {
			dialed := make(chan struct{}, 1)
			target := &testDialer{dial: func(context.Context, string, destination.Addr, net.Conn) {
				select {
				case dialed <- struct{}{}:
				default:
				}
			}}
			in := newTestInbound(t, testUsers(), target)
			client := dialTestInbound(t, in)
			fmt.Fprintf(client, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\n\r\n", header)
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 407 || resp.Header.Get("Proxy-Authenticate") == "" {
				t.Fatalf("expected authentication challenge, got %d", resp.StatusCode)
			}
			if strings.Contains(string(body), "secret") || strings.Contains(string(body), "wang") {
				t.Fatalf("authentication failure leaked credentials: %q", body)
			}
			select {
			case <-dialed:
				t.Fatal("unauthenticated request was routed upstream")
			default:
			}
		})
	}
}

func TestCONNECTPreservesPipelinedPayload(t *testing.T) {
	results := make(chan routeResult, 1)
	target := &testDialer{dial: echoDialHandler(results)}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	payload := "buffered-TLS-payload"
	fmt.Fprintf(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: %s\r\n\r\n%s", basicHeader("wang.name.sessionA", "secret"), payload)
	reader := bufio.NewReader(client)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: response %v, error %v", resp, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != payload {
		t.Fatalf("lost pipelined CONNECT payload: %q, %v", got, err)
	}
	identity := <-results
	if identity.user != "wang.name.sessionA" || identity.session != identity.user {
		t.Fatalf("wrong CONNECT identity: %+v", identity)
	}
	if identity.dest.Host != "example.com" || identity.dest.Port != 443 {
		t.Fatalf("wrong CONNECT destination: %+v", identity.dest)
	}
}

func socks5Negotiate(t *testing.T, conn net.Conn, reader *bufio.Reader, username, password string, anonymous bool) {
	t.Helper()
	method := byte(socks5AuthUserPass)
	if anonymous {
		method = socks5AuthNone
	}
	if _, err := conn.Write([]byte{socks5Version, 1, method}); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(reader, response); err != nil || response[0] != socks5Version || response[1] != method {
		t.Fatalf("SOCKS5 method negotiation: %v, %v", response, err)
	}
	if anonymous {
		return
	}
	authReq := []byte{0x01, byte(len(username))}
	authReq = append(authReq, username...)
	authReq = append(authReq, byte(len(password)))
	authReq = append(authReq, password...)
	if _, err := conn.Write(authReq); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(reader, response); err != nil || response[0] != 0x01 || response[1] != 0x00 {
		t.Fatalf("SOCKS5 authentication: %v, %v", response, err)
	}
}

func socks5WriteRequest(t *testing.T, conn net.Conn, cmd byte, dest destination.Addr) {
	t.Helper()
	req := []byte{socks5Version, cmd, 0x00}
	req = append(req, encodeSOCKS5AddrPort(dest)...)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
}

func socks5ReadReply(t *testing.T, reader *bufio.Reader) (byte, destination.Addr) {
	t.Helper()
	head := make([]byte, 3)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("read SOCKS5 reply header: %v", err)
	}
	bind, err := readSOCKS5AddrPort(reader)
	if err != nil {
		t.Fatalf("read SOCKS5 reply bind: %v", err)
	}
	return head[1], bind
}

func TestSOCKS5ConnectPreservesSessionAndBufferedPayload(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		t.Run(fmt.Sprint("anonymous=", anonymous), func(t *testing.T) {
			results := make(chan routeResult, 1)
			target := &testDialer{dial: echoDialHandler(results)}
			var users []Credential
			if !anonymous {
				users = testUsers()
			}
			in := newTestInbound(t, users, target)
			client := dialTestInbound(t, in)
			reader := bufio.NewReader(client)
			socks5Negotiate(t, client, reader, "wang.name.sessionB", "secret", anonymous)
			dest := destination.Parse("example.com", 80)
			socks5WriteRequest(t, client, socks5CmdConnect, dest)
			payload := "pipelined-socks-payload"
			if _, err := io.WriteString(client, payload); err != nil {
				t.Fatal(err)
			}
			rep, bind := socks5ReadReply(t, reader)
			if rep != socks5RepSuccess {
				t.Fatalf("SOCKS5 CONNECT reply = %#x", rep)
			}
			if !bind.Valid() {
				t.Fatalf("invalid bind address: %+v", bind)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(reader, got); err != nil || string(got) != payload {
				t.Fatalf("lost SOCKS5 payload: %q, %v", got, err)
			}
			identity := <-results
			want := "wang.name.sessionB"
			if anonymous {
				want = ""
			}
			if identity.user != want || identity.session != want {
				t.Fatalf("wrong routed SOCKS5 identity: %+v", identity)
			}
			if identity.dest != dest {
				t.Fatalf("wrong SOCKS5 destination: %+v", identity.dest)
			}
		})
	}
}

func TestSOCKS5AuthenticationFailure(t *testing.T) {
	for _, username := range []string{"wang.name.sessionC", "wang.name.", "other.sessionC"} {
		t.Run(username, func(t *testing.T) {
			target := &testDialer{}
			in := newTestInbound(t, testUsers(), target)
			client := dialTestInbound(t, in)
			reader := bufio.NewReader(client)
			if _, err := client.Write([]byte{socks5Version, 1, socks5AuthUserPass}); err != nil {
				t.Fatal(err)
			}
			resp := make([]byte, 2)
			if _, err := io.ReadFull(reader, resp); err != nil || resp[1] != socks5AuthUserPass {
				t.Fatalf("method negotiation failed: %v", resp)
			}
			password := "secret"
			if username == "wang.name.sessionC" {
				password = "incorrect"
			}
			authReq := []byte{0x01, byte(len(username))}
			authReq = append(authReq, username...)
			authReq = append(authReq, byte(len(password)))
			authReq = append(authReq, password...)
			if _, err := client.Write(authReq); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(reader, resp); err != nil || resp[0] != 0x01 || resp[1] != 0x01 {
				t.Fatalf("expected SOCKS5 authentication failure: %v, %v", resp, err)
			}
		})
	}
}

func TestSOCKS5NoAcceptedMethods(t *testing.T) {
	target := &testDialer{}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	if _, err := client.Write([]byte{socks5Version, 1, socks5AuthNone}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(bufio.NewReader(client), resp); err != nil || resp[1] != socks5AuthNoAcceptable {
		t.Fatalf("expected no acceptable authentication method: %v, %v", resp, err)
	}
}

type echoPacketConn struct {
	dest      destination.Addr
	mu        sync.Mutex
	closed    bool
	data      chan []byte
	done      chan struct{}
	closeOnce sync.Once
	closeCh   chan struct{}
}

func newEchoPacketConn(dest destination.Addr, closeCh chan struct{}) *echoPacketConn {
	return &echoPacketConn{dest: dest, data: make(chan []byte, 16), done: make(chan struct{}), closeCh: closeCh}
}

func (c *echoPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case data := <-c.data:
		n := copy(p, data)
		return n, c.dest.UDPAddr(), nil
	}
}

func (c *echoPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	buf := append([]byte(nil), p...)
	select {
	case c.data <- buf:
	case <-c.done:
		return 0, net.ErrClosed
	}
	return len(p), nil
}

func (c *echoPacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		if c.closeCh != nil {
			close(c.closeCh)
		}
	})
	return nil
}

func (c *echoPacketConn) LocalAddr() net.Addr              { return c.dest.UDPAddr() }
func (c *echoPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *echoPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *echoPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestSOCKS5UDPAssociateSessionAndControlLifetime(t *testing.T) {
	results := make(chan routeResult, 1)
	packetClosed := make(chan struct{})
	target := &testDialer{packet: func(ctx context.Context, dest destination.Addr) (net.PacketConn, error) {
		results <- resultFromCtx(ctx, dest)
		return newEchoPacketConn(dest, packetClosed), nil
	}}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	reader := bufio.NewReader(client)
	socks5Negotiate(t, client, reader, "wang.name.udpSession", "secret", false)
	socks5WriteRequest(t, client, socks5CmdUDPAssociate, destination.Parse("0.0.0.0", 0))
	rep, bind := socks5ReadReply(t, reader)
	if rep != socks5RepSuccess || !bind.Valid() {
		t.Fatalf("UDP associate response: rep=%#x bind=%+v", rep, bind)
	}
	udp, err := net.Dial("udp", bind.String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
	var packet bytes.Buffer
	packet.Write([]byte{0, 0, 0})
	dest := destination.Parse("example.com", 53)
	packet.Write(encodeSOCKS5AddrPort(dest))
	packet.WriteString("udp-payload")
	if _, err := udp.Write(packet.Bytes()); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 512)
	n, err := udp.Read(got)
	if err != nil || !bytes.Equal(got[:n], packet.Bytes()) {
		t.Fatalf("UDP payload mismatch: %q, %v", got[:n], err)
	}
	identity := <-results
	if identity.user != "wang.name.udpSession" || identity.session != identity.user {
		t.Fatalf("wrong routed UDP identity: %+v", identity)
	}
	if identity.dest != dest {
		t.Fatalf("wrong UDP destination: %+v", identity.dest)
	}
	_ = client.Close()
	select {
	case <-packetClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP association remained alive after TCP control closed")
	}
}

func TestHTTPOversizedHeadersRejected(t *testing.T) {
	dialed := make(chan struct{}, 1)
	target := &testDialer{dial: func(context.Context, string, destination.Addr, net.Conn) {
		dialed <- struct{}{}
	}}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	request := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Large: " + strings.Repeat("a", maxHTTPHeaderBytes) + "\r\n\r\n"
	go io.WriteString(client, request)
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("expected 431 for oversized headers, got %d", resp.StatusCode)
	}
	select {
	case <-dialed:
		t.Fatal("oversized request was routed upstream")
	default:
	}
}

func TestHTTPPOSTBodyExceedingHeaderLimit(t *testing.T) {
	payload := strings.Repeat("body-data", maxHTTPHeaderBytes/4)
	results := make(chan routeResult, 1)
	gotBody := make(chan string, 1)
	target := &testDialer{dial: httpResponder(results, func(req *http.Request, ctx context.Context, body []byte) (int, string, http.Header) {
		gotBody <- string(body)
		return 200, "ok", nil
	})}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	fmt.Fprintf(client, "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\nContent-Length: %d\r\n\r\n%s", basicHeader("wang.name.upload", "secret"), len(payload), payload)
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("large POST was rejected: response %v, error %v", resp, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := <-gotBody; got != payload {
		t.Fatalf("POST body corrupted: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestCONNECTUpstreamFailureReturns502(t *testing.T) {
	in := newTestInbound(t, testUsers(), &testDialer{})
	client := dialTestInbound(t, in)
	fmt.Fprintf(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: %s\r\n\r\n", basicHeader("wang.name.sessionA", "secret"))
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("expected 502 before successful CONNECT handshake, got %d", resp.StatusCode)
	}
}

func TestHTTPUpgradePreservesBufferedPayload(t *testing.T) {
	results := make(chan routeResult, 1)
	target := &testDialer{dial: func(ctx context.Context, _ string, dest destination.Addr, upstream net.Conn) {
		reader := bufio.NewReader(upstream)
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		_ = req.Body.Close()
		results <- resultFromCtx(ctx, dest)
		if req.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy authorization leaked upstream")
		}
		_, _ = io.WriteString(upstream, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_, _ = io.Copy(upstream, reader)
	}}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	payload := "buffered-upgrade-data"
	fmt.Fprintf(client, "GET http://example.com/socket HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nProxy-Authorization: %s\r\n\r\n%s", basicHeader("wang.name.ws", "secret"), payload)
	reader := bufio.NewReader(client)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade failed: response %v, error %v", resp, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != payload {
		t.Fatalf("lost buffered upgrade payload: %q, %v", got, err)
	}
	identity := <-results
	if identity.user != "wang.name.ws" || identity.session != identity.user {
		t.Fatalf("incorrect upgrade identity: %+v", identity)
	}
}

func TestAnonymousHTTPRemainsAvailable(t *testing.T) {
	results := make(chan routeResult, 1)
	target := &testDialer{dial: httpResponder(results, func(req *http.Request, ctx context.Context, body []byte) (int, string, http.Header) {
		if routing.AccessInfoFromContext(ctx).User != "" || routing.SessionFromContext(ctx) != "" || req.Header.Get("Proxy-Authorization") != "" {
			t.Error("anonymous ingress adopted unverified identity or leaked credentials")
		}
		return 200, "ok", nil
	})}
	in := newTestInbound(t, nil, target)
	client := dialTestInbound(t, in)
	fmt.Fprintf(client, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\nConnection: close\r\n\r\n", basicHeader("ignored.session", "arbitrary"))
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("anonymous HTTP failed: response %v, error %v", resp, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	identity := <-results
	if identity.user != "" || identity.session != "" {
		t.Fatalf("anonymous identity recorded: %+v", identity)
	}
}

func TestHTTPChunkedPOSTPreservesTrailers(t *testing.T) {
	results := make(chan routeResult, 1)
	gotPayload := make(chan string, 1)
	target := &testDialer{dial: httpResponder(results, func(req *http.Request, ctx context.Context, body []byte) (int, string, http.Header) {
		gotPayload <- string(body) + "/" + req.Trailer.Get("X-Checksum")
		return 200, "ok", nil
	})}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	fmt.Fprintf(client, "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n7\r\npayload\r\n0\r\nX-Checksum: checksum-value\r\n\r\n", basicHeader("wang.name.chunked", "secret"))
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("chunked POST failed: response %v, error %v", resp, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := <-gotPayload; got != "payload/checksum-value" {
		t.Fatalf("chunked body or trailers not preserved: %q", got)
	}
}

func TestHTTPExpectContinueClientWaitsForInterimResponse(t *testing.T) {
	payload := "body-after-100-continue"
	results := make(chan routeResult, 1)
	gotBody := make(chan string, 1)
	target := &testDialer{dial: httpResponder(results, func(req *http.Request, ctx context.Context, body []byte) (int, string, http.Header) {
		if req.Header.Get("Expect") != "" || req.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy forwarded Expect or proxy credentials upstream")
		}
		gotBody <- string(body)
		return 200, "ok", nil
	})}
	in := newTestInbound(t, testUsers(), target)
	client := dialTestInbound(t, in)
	fmt.Fprintf(client, "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n", basicHeader("wang.name.waited", "secret"), len(payload))
	reader := bufio.NewReader(client)
	interim, err := http.ReadResponse(reader, nil)
	if err != nil || interim.StatusCode != http.StatusContinue {
		t.Fatalf("expected 100 before sending body: response %v, error %v", interim, err)
	}
	interim.Body.Close()
	if _, err := io.WriteString(client, payload); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("expected final 200: response %v, error %v", response, err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if got := <-gotBody; got != payload {
		t.Fatalf("expected complete post-continue body, got %q", got)
	}
}

func TestHTTPExpectationRejectedBeforeInterimResponse(t *testing.T) {
	for _, tt := range []struct {
		name, target, password, expectation string
		status                              int
	}{
		{name: "wrong_auth", target: "http://example.com/upload", password: "incorrect", expectation: "100-continue", status: 407},
		{name: "invalid_destination", target: "/upload", password: "secret", expectation: "100-continue", status: 400},
		{name: "unknown_expectation", target: "http://example.com/upload", password: "secret", expectation: "unsupported-expectation", status: 417},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dialed := make(chan struct{}, 1)
			target := &testDialer{dial: func(context.Context, string, destination.Addr, net.Conn) {
				select {
				case dialed <- struct{}{}:
				default:
				}
			}}
			in := newTestInbound(t, testUsers(), target)
			client := dialTestInbound(t, in)
			fmt.Fprintf(client, "POST %s HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\nContent-Length: 7\r\nExpect: %s\r\n\r\n", tt.target, basicHeader("wang.name.waited", tt.password), tt.expectation)
			response, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil || response.StatusCode != tt.status {
				t.Fatalf("expected %d without an interim response: response %v, error %v", tt.status, response, err)
			}
			response.Body.Close()
			select {
			case <-dialed:
				t.Fatal("rejected expectation request was routed upstream")
			default:
			}
		})
	}
}

// Ensure TLS client use compiles in tests that construct local listeners.
var _ = tls.VersionTLS12
