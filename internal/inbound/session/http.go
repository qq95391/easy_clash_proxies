package session

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"easy_clash_proxies/internal/destination"
	"easy_clash_proxies/internal/metrics"
)

const maxHTTPHeaderBytes = 64 * 1024

var errHTTPHeadersTooLarge = errors.New("proxy HTTP headers too large")

// peekHTTPHeaders bounds only the header block. Body and pipelined tunnel
// bytes remain in the same reader and are never counted against this limit.
func peekHTTPHeaders(reader *bufio.Reader) error {
	scanned, lineStart := 0, 0
	for scanned < maxHTTPHeaderBytes {
		if _, err := reader.Peek(scanned + 1); err != nil {
			return err
		}
		available := reader.Buffered()
		if available > maxHTTPHeaderBytes {
			available = maxHTTPHeaderBytes
		}
		data, _ := reader.Peek(available)
		for i := scanned; i < len(data); i++ {
			if data[i] != '\n' {
				continue
			}
			if i == lineStart || i == lineStart+1 && data[lineStart] == '\r' {
				return nil
			}
			lineStart = i + 1
		}
		scanned = len(data)
	}
	return errHTTPHeadersTooLarge
}

func (h *Inbound) handleHTTP(ctx context.Context, conn net.Conn, reader *bufio.Reader) (bool, error) {
	// The fixed-size peek buffer prevents unbounded header allocation. One
	// wrapper is shared by every request, rather than chaining readers per request.
	reader = bufio.NewReaderSize(reader, maxHTTPHeaderBytes+1)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
		if err := peekHTTPHeaders(reader); err != nil {
			if errors.Is(err, errHTTPHeadersTooLarge) {
				_ = writeHTTPError(conn, http.StatusRequestHeaderFieldsTooLarge)
				return false, errHTTPHeadersTooLarge
			}
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, errors.New("invalid proxy HTTP headers")
		}
		req, err := http.ReadRequest(reader)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, errors.New("invalid proxy HTTP request")
		}
		_ = conn.SetReadDeadline(time.Time{})
		requestCtx := ctx // Authentication and session identity are per request.
		if len(h.currentUsers()) != 0 {
			username, password, ok := proxyCredentials(req.Header)
			if ok {
				requestCtx, ok = h.authenticate(ctx, username, password)
			}
			if !ok {
				_ = writeHTTPError(conn, http.StatusProxyAuthRequired)
				return false, errAuthentication
			}
		}
		req.Header.Del("Proxy-Authorization")
		if req.Method == http.MethodConnect {
			dest, err := parseHTTPDestination(req.URL.Host, 443)
			if err != nil || !dest.Valid() {
				_ = writeHTTPError(conn, http.StatusBadRequest)
				return false, errors.New("invalid CONNECT destination")
			}
			upstream, dialErr := h.dialTCP(requestCtx, dest)
			if dialErr != nil {
				_ = writeHTTPError(conn, http.StatusBadGateway)
				return false, errors.New("proxy CONNECT failed")
			}
			if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				_ = upstream.Close()
				return false, err
			}
			h.relay(conn, reader, upstream)
			return true, nil
		}
		if req.URL.Host == "" || req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			_ = writeHTTPError(conn, http.StatusBadRequest)
			return false, errors.New("invalid proxy HTTP destination")
		}
		if err := handleHTTPExpectation(conn, req); err != nil {
			return false, err
		}
		if err := h.forwardHTTP(requestCtx, conn, reader, req); err != nil {
			return false, err
		}
		if req.Close || isUpgrade(req.Header) {
			return false, nil
		}
	}
}

func parseHTTPDestination(hostport string, defaultPort uint16) (destination.Addr, error) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return destination.Addr{}, errors.New("missing destination")
	}
	host, portStr, err := net.SplitHostPort(hostport)
	port := uint16(defaultPort)
	if err != nil {
		// No explicit port (or unbracketed host): treat the whole value as host.
		host = hostport
	} else {
		p, parseErr := strconv.Atoi(portStr)
		if parseErr != nil || p < 0 || p > 65535 {
			return destination.Addr{}, errors.New("invalid destination port")
		}
		if p == 0 {
			p = int(defaultPort)
		}
		port = uint16(p)
	}
	if host == "" {
		return destination.Addr{}, errors.New("missing destination host")
	}
	return destination.Parse(host, port), nil
}

// http.ReadRequest does not provide http.Server's automatic 100-continue
// handling. A client waiting for that interim response would otherwise stall
// forever while the upstream transport tries to read its request body.
func handleHTTPExpectation(conn net.Conn, req *http.Request) error {
	expect := strings.TrimSpace(strings.Join(req.Header.Values("Expect"), ","))
	if expect == "" {
		req.Header.Del("Expect")
		return nil
	}
	if !strings.EqualFold(expect, "100-continue") || !req.ProtoAtLeast(1, 1) {
		_ = writeHTTPError(conn, http.StatusExpectationFailed)
		return errors.New("unsupported proxy HTTP expectation")
	}
	// Authentication and destination validation have already succeeded. The
	// proxy accepts the body locally, so the upstream must not emit a second
	// expectation handshake for the same request.
	req.Header.Del("Expect")
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
		return errors.New("proxy HTTP interim response failed")
	}
	return nil
}

func proxyCredentials(header http.Header) (username, password string, ok bool) {
	values := header.Values("Proxy-Authorization")
	if len(values) != 1 || len(values[0]) > 2048 {
		return "", "", false
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", false
	}
	username, password, ok = strings.Cut(string(decoded), ":")
	return
}

func writeHTTPError(conn net.Conn, status int) error {
	headers := make(http.Header)
	if status == http.StatusProxyAuthRequired {
		headers.Set("Proxy-Authenticate", `Basic realm="Proxy"`)
	}
	return (&http.Response{
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		StatusCode: status, Header: headers, ContentLength: 0, Close: true,
	}).Write(conn)
}

// forwardHTTP deliberately creates one transport per request. A pool-wide
// connection cache would silently carry the next session over the prior
// session's egress, bypassing the pool selector entirely.
func (h *Inbound) forwardHTTP(ctx context.Context, conn net.Conn, reader *bufio.Reader, req *http.Request) error {
	requestCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	transport := &http.Transport{
		DisableCompression: true, DisableKeepAlives: true,
		ResponseHeaderTimeout: handshakeTimeout,
		TLSHandshakeTimeout:   handshakeTimeout,
		DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			dest, err := destination.ParseString(address)
			if err != nil {
				return nil, err
			}
			return h.dialTCP(dialCtx, dest)
		},
	}
	defer transport.CloseIdleConnections()
	upgrade := isUpgrade(req.Header)
	outReq := req.WithContext(requestCtx)
	// Keep the incoming body and Trailer map paired: chunked body parsing fills
	// trailers lazily. Only headers need an independent copy for stripping.
	outReq.Header = req.Header.Clone()
	outReq.RequestURI = ""
	stripProxyHeaders(outReq.Header, upgrade)

	// A failure before any response headers arrive can be hidden from the
	// caller by replaying a safely replayable request on a fresh pool dial.
	// Non-idempotent methods, upgrades and unbounded bodies are never replayed
	// (RFC 9110 §9.2.2); those connections keep the legacy failure behaviour.
	replayable, replayBody := prepareReplay(outReq, upgrade)
	var resp *http.Response
	var roundTripErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			metrics.Default().IncDegrade("idempotent_replay")
			retryReq := outReq.Clone(outReq.Context())
			if replayBody != nil {
				retryReq.Body = io.NopCloser(bytes.NewReader(replayBody))
			}
			outReq = retryReq
		}
		resp, roundTripErr = transport.RoundTrip(outReq)
		if roundTripErr == nil || !replayable || requestCtx.Err() != nil {
			break
		}
	}
	if roundTripErr != nil {
		_ = writeHTTPError(conn, http.StatusBadGateway)
		return errors.New("proxy HTTP forwarding failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols && upgrade {
		upstream, ok := resp.Body.(io.ReadWriteCloser)
		if !ok {
			return errors.New("invalid HTTP upgrade response")
		}
		stripProxyHeaders(resp.Header, true)
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\n"); err != nil {
			return err
		}
		if err := resp.Header.Write(conn); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "\r\n"); err != nil {
			return err
		}
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, reader)
			upstream.Close()
			close(done)
		}()
		_, _ = io.Copy(conn, upstream)
		conn.Close()
		upstream.Close()
		<-done
		return nil
	}
	stripProxyHeaders(resp.Header, false)
	resp.Close = req.Close
	return resp.Write(conn)
}

func isUpgrade(headers http.Header) bool {
	if headers.Get("Upgrade") == "" {
		return false
	}
	for _, token := range strings.Split(strings.Join(headers.Values("Connection"), ","), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

func stripProxyHeaders(headers http.Header, upgrade bool) {
	for _, token := range strings.Split(strings.Join(headers.Values("Connection"), ","), ",") {
		token = strings.TrimSpace(token)
		if upgrade && strings.EqualFold(token, "upgrade") {
			continue
		}
		headers.Del(token)
	}
	for _, name := range []string{"Proxy-Authorization", "Proxy-Authenticate", "Proxy-Connection", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding"} {
		headers.Del(name)
	}
	if upgrade {
		headers.Set("Connection", "Upgrade")
	} else {
		headers.Del("Connection")
		headers.Del("Upgrade")
	}
}
