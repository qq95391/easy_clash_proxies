package session

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"easy_clash_proxies/internal/destination"
)

func writeSOCKS4Request(buf *bytes.Buffer, cmd byte, dest destination.Addr, username string, domainFallback bool) {
	buf.WriteByte(socks4Version)
	buf.WriteByte(cmd)
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], dest.Port)
	buf.Write(port[:])
	if dest.IP.IsValid() && dest.IP.Is4() {
		ip4 := dest.IP.As4()
		buf.Write(ip4[:])
	} else {
		// SOCKS4a marker: 0.0.0.x with x != 0
		buf.Write([]byte{0, 0, 0, 1})
	}
	buf.WriteString(username)
	buf.WriteByte(0)
	if domainFallback || (dest.IP.IsValid() && !dest.IP.Is4()) || (!dest.IP.IsValid() && dest.Host != "") {
		if dest.Host != "" {
			buf.WriteString(dest.Host)
			buf.WriteByte(0)
		}
	}
}

func readSOCKS4Reply(t *testing.T, reader *bufio.Reader) byte {
	t.Helper()
	reply := make([]byte, 8)
	if _, err := io.ReadFull(reader, reply); err != nil {
		t.Fatalf("read SOCKS4 reply: %v", err)
	}
	if reply[0] != 0 {
		t.Fatalf("unexpected SOCKS4 reply version %d", reply[0])
	}
	return reply[1]
}

func TestSOCKS4ConnectCompatibilityAndBufferedPayload(t *testing.T) {
	for _, tt := range []struct {
		name, username, destination, wantUser, wantSession string
		anonymous                                          bool
	}{
		{name: "ipv4_base_empty_password", username: "wang.name", destination: "192.0.2.1:80", wantUser: "wang.name"},
		{name: "socks4a_named_session", username: "wang.name.s4Session", destination: "example.com:443", wantUser: "wang.name.s4Session", wantSession: "wang.name.s4Session"},
		{name: "anonymous_unverified_username", username: "wang.name.unverified", destination: "example.com:80", anonymous: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			results := make(chan routeResult, 1)
			target := &testDialer{dial: echoDialHandler(results)}
			var users []Credential
			if !tt.anonymous {
				users = []Credential{{Username: "wang.name", Password: ""}}
			}
			in := newTestInbound(t, users, target)
			client := dialTestInbound(t, in)
			dest := destination.ParseHostPort(tt.destination)
			var request bytes.Buffer
			writeSOCKS4Request(&request, socks4CmdConnect, dest, tt.username, !dest.IsIP())
			payload := "buffered-socks4-payload"
			request.WriteString(payload)
			if _, err := client.Write(request.Bytes()); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(client)
			if reply := readSOCKS4Reply(t, reader); reply != socks4ReplyGranted {
				t.Fatalf("SOCKS4 CONNECT reply = %#x, want granted", reply)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(reader, got); err != nil || string(got) != payload {
				t.Fatalf("buffered SOCKS4 payload lost: %q, %v", got, err)
			}
			identity := <-results
			if identity.user != tt.wantUser || identity.session != tt.wantSession {
				t.Fatalf("incorrect SOCKS4 routed identity: %+v", identity)
			}
			if identity.dest != dest {
				t.Fatalf("incorrect SOCKS4 destination: %+v, want %+v", identity.dest, dest)
			}
		})
	}
}

func TestSOCKS4AuthenticationRejectsNonemptyPasswordAndInvalidUsers(t *testing.T) {
	for _, tt := range []struct {
		name, username, password string
	}{
		{name: "nonempty_password_base", username: "wang.name", password: "secret"},
		{name: "nonempty_password_session", username: "wang.name.s4Session", password: "secret"},
		{name: "wrong_account", username: "other.s4Session"},
		{name: "empty_suffix", username: "wang.name."},
		{name: "invalid_suffix", username: "wang.name.bad.dot"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := &testDialer{dial: func(context.Context, string, destination.Addr, net.Conn) {
				t.Error("rejected SOCKS4 request was routed")
			}}
			in := newTestInbound(t, []Credential{{Username: "wang.name", Password: tt.password}}, target)
			client := dialTestInbound(t, in)
			var request bytes.Buffer
			writeSOCKS4Request(&request, socks4CmdConnect, destination.ParseHostPort("192.0.2.1:80"), tt.username, false)
			if _, err := client.Write(request.Bytes()); err != nil {
				t.Fatal(err)
			}
			if reply := readSOCKS4Reply(t, bufio.NewReader(client)); reply != socks4ReplyRejected {
				t.Fatalf("expected SOCKS4 rejection, got %#x", reply)
			}
		})
	}
}

func TestSOCKS4RejectsUnsupportedCommandAndMalformedRequest(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		t.Run(fmt.Sprintf("malformed=%v", malformed), func(t *testing.T) {
			target := &testDialer{dial: func(context.Context, string, destination.Addr, net.Conn) {
				t.Error("rejected SOCKS4 request was routed")
			}}
			in := newTestInbound(t, []Credential{{Username: "wang.name", Password: ""}}, target)
			client := dialTestInbound(t, in)
			var request bytes.Buffer
			if malformed {
				request.Write([]byte{socks4Version, socks4CmdConnect, 0, 80, 192, 0, 2, 1})
				request.WriteString(strings.Repeat("x", 256))
				request.WriteByte(0)
			} else {
				writeSOCKS4Request(&request, 0x02, destination.ParseHostPort("192.0.2.1:80"), "wang.name", false)
			}
			if _, err := client.Write(request.Bytes()); err != nil {
				t.Fatal(err)
			}
			if reply := readSOCKS4Reply(t, bufio.NewReader(client)); reply != socks4ReplyRejected {
				t.Fatalf("expected SOCKS4 rejection, got %#x", reply)
			}
		})
	}
}
