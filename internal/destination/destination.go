// Package destination provides the neutral destination address type shared by
// the session ingress, the pool scheduling layer and the protocol dialer
// adapters. It replaces the previous kernel metadata dependency with a small value
// type that preserves the original host/port and whether the target was a
// domain name or an IP literal.
package destination

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// Addr is a host/port destination. Exactly one of Host (domain name) or IP
// (unmapped IP literal) is normally set.
type Addr struct {
	Host string
	IP   netip.Addr
	Port uint16
}

// Parse builds an Addr from a host string and port. Literal IPs are stored in
// IP (unmapped); anything else is kept as a domain name.
func Parse(host string, port uint16) Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		return Addr{IP: ip.Unmap(), Port: port}
	}
	return Addr{Host: host, Port: port}
}

// ParseString parses a "host:port" string.
func ParseString(hostport string) (Addr, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return Addr{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return Addr{}, fmt.Errorf("invalid port %q", portStr)
	}
	return Parse(host, uint16(port)), nil
}

// ParseHostPort parses "host:port" and returns a zero Addr on failure.
func ParseHostPort(hostport string) Addr {
	addr, err := ParseString(hostport)
	if err != nil {
		return Addr{}
	}
	return addr
}

// FromNetAddr converts a net.Addr into an Addr. Unparseable addresses yield
// the zero value.
func FromNetAddr(addr net.Addr) Addr {
	if addr == nil {
		return Addr{}
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a != nil && a.IP != nil {
			return Parse(a.IP.String(), uint16(a.Port))
		}
	case *net.UDPAddr:
		if a != nil && a.IP != nil {
			return Parse(a.IP.String(), uint16(a.Port))
		}
	}
	parsed, err := ParseString(addr.String())
	if err != nil {
		return Addr{}
	}
	return parsed
}

// Valid reports whether the address has both a host/IP and a non-zero port.
func (a Addr) Valid() bool {
	return a.Port != 0 && (a.Host != "" || a.IP.IsValid())
}

// IsIP reports whether the address holds an IP literal.
func (a Addr) IsIP() bool { return a.IP.IsValid() }

// IsIPv6 reports whether the address holds an IPv6 literal.
func (a Addr) IsIPv6() bool { return a.IP.IsValid() && a.IP.Is6() && !a.IP.Is4In6() }

// HostString returns the host name or IP literal without the port.
func (a Addr) HostString() string {
	if a.Host != "" {
		return a.Host
	}
	if a.IP.IsValid() {
		return a.IP.String()
	}
	return ""
}

// AddrString returns the host name or IP literal without the port.
func (a Addr) AddrString() string { return a.HostString() }

// String returns the address in "host:port" form.
func (a Addr) String() string {
	return net.JoinHostPort(a.HostString(), strconv.Itoa(int(a.Port)))
}

// AddrPort returns the netip.AddrPort for IP targets (invalid for domains).
func (a Addr) AddrPort() netip.AddrPort {
	return netip.AddrPortFrom(a.IP.Unmap(), a.Port)
}

// UDPAddr returns a net.Addr suitable for UDP WriteTo calls. IP literals use
// *net.UDPAddr; domain targets use a host-port address that keeps the original
// name.
func (a Addr) UDPAddr() net.Addr {
	if a.IP.IsValid() {
		return &net.UDPAddr{IP: a.IP.AsSlice(), Port: int(a.Port)}
	}
	return hostPortAddr{a: a}
}

// TCPAddr returns a net.Addr representation of the destination.
func (a Addr) TCPAddr() net.Addr {
	if a.IP.IsValid() {
		return &net.TCPAddr{IP: a.IP.AsSlice(), Port: int(a.Port)}
	}
	return hostPortAddr{a: a}
}

type hostPortAddr struct {
	a Addr
}

func (h hostPortAddr) Network() string { return "tcp" }
func (h hostPortAddr) String() string  { return h.a.String() }
