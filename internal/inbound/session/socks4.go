package session

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"easy_clash_proxies/internal/destination"
)

const (
	socks4Version       = 0x04
	socks4CmdConnect    = 0x01
	socks4ReplyGranted  = 0x5a
	socks4ReplyRejected = 0x5b
)

// SOCKS4 carries only a username. As with the original mixed ingress, an
// authenticated SOCKS4 client is accepted only if its account password is empty.
func (h *Inbound) handleSOCKS4(ctx context.Context, conn net.Conn, reader *bufio.Reader) (bool, error) {
	version, err := reader.ReadByte()
	if err != nil || version != socks4Version {
		return false, errors.New("invalid SOCKS4 greeting")
	}
	cmd, err := reader.ReadByte()
	if err != nil {
		_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
		return false, errors.New("invalid SOCKS4 request")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(reader, portBuf[:]); err != nil {
		_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
		return false, errors.New("invalid SOCKS4 request")
	}
	var ipBuf [4]byte
	if _, err := io.ReadFull(reader, ipBuf[:]); err != nil {
		_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
		return false, errors.New("invalid SOCKS4 request")
	}
	username, err := readNullTerminated(reader, 255)
	if err != nil {
		_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
		return false, errors.New("invalid SOCKS4 request")
	}
	var host string
	if ipBuf[0] == 0 && ipBuf[1] == 0 && ipBuf[2] == 0 && ipBuf[3] != 0 {
		// SOCKS4a: client sends an unresolved domain name after the userid.
		host, err = readNullTerminated(reader, 256)
		if err != nil || host == "" {
			_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
			return false, errors.New("invalid SOCKS4 request")
		}
	} else {
		host = netip.AddrFrom4(ipBuf).String()
	}
	if cmd != socks4CmdConnect {
		_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
		return false, errors.New("unsupported SOCKS4 command")
	}
	users := h.currentUsers()
	if len(users) > 0 {
		var ok bool
		ctx, ok = h.authenticate(ctx, username, "")
		if !ok {
			_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
			return false, errAuthentication
		}
	}
	// Anonymous SOCKS4 username fields are unverified and do not establish
	// named sessions (or an authenticated user identity).
	_ = conn.SetReadDeadline(time.Time{})
	port := binary.BigEndian.Uint16(portBuf[:])
	if port == 0 || host == "" {
		_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
		return false, errors.New("invalid SOCKS4 destination")
	}
	dest := destination.Parse(host, port)
	upstream, dialErr := h.dialTCP(ctx, dest)
	if dialErr != nil {
		_ = writeSOCKS4Response(conn, socks4ReplyRejected, zeroDest)
		return false, errors.New("SOCKS4 CONNECT failed")
	}
	bind := destination.FromNetAddr(conn.LocalAddr())
	if err := writeSOCKS4Response(conn, socks4ReplyGranted, bind); err != nil {
		_ = upstream.Close()
		return false, err
	}
	h.relay(conn, reader, upstream)
	return true, nil
}

func readNullTerminated(reader *bufio.Reader, limit int) (string, error) {
	out := make([]byte, 0, 32)
	for {
		b, err := reader.ReadByte()
		if err != nil {
			return "", err
		}
		if b == 0 {
			return string(out), nil
		}
		if len(out) >= limit {
			return "", errors.New("field too long")
		}
		out = append(out, b)
	}
}

// writeSOCKS4Response writes the fixed eight-byte SOCKS4 reply. The address
// field is IPv4 only; non-IPv4 bind addresses emit 0.0.0.0.
func writeSOCKS4Response(conn net.Conn, reply byte, bind destination.Addr) error {
	var out [8]byte
	out[0] = 0x00
	out[1] = reply
	if bind.Port != 0 {
		binary.BigEndian.PutUint16(out[2:4], bind.Port)
	}
	if bind.IP.IsValid() && bind.IP.Is4() {
		ip4 := bind.IP.As4()
		copy(out[4:8], ip4[:])
	}
	_, err := conn.Write(out[:])
	return err
}
