package builder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"

	"easy_clash_proxies/internal/destination"
	O "easy_clash_proxies/internal/outbound/pool"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	_ "github.com/metacubex/mihomo/dns" // initializes the system resolver used by mihomo dialers
)

// mihomoUpstream adapts a mihomo proxy adapter to the pool Upstream contract.
type mihomoUpstream struct {
	name      string
	proxy     C.Proxy
	network   []string
	closeOnce sync.Once
	closeErr  error
}

// newMihomoUpstream builds a dialable node from a Clash/mihomo proxy mapping.
func newMihomoUpstream(mapping map[string]any) (*mihomoUpstream, error) {
	proxy, err := adapter.ParseProxy(mapping)
	if err != nil {
		return nil, err
	}
	networks := []string{"tcp"}
	if proxy.SupportUDP() {
		networks = append(networks, "udp")
	}
	return &mihomoUpstream{
		name:    proxy.Name(),
		proxy:   proxy,
		network: networks,
	}, nil
}

func (u *mihomoUpstream) Network() []string {
	return append([]string(nil), u.network...)
}

func (u *mihomoUpstream) DialContext(ctx context.Context, network string, dest destination.Addr) (net.Conn, error) {
	if dest.Port == 0 || (dest.Host == "" && !dest.IP.IsValid()) {
		return nil, fmt.Errorf("invalid destination %q", dest.String())
	}
	md := metadataForDest(dest, C.TCP)
	conn, err := u.proxy.DialContext(ctx, md)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (u *mihomoUpstream) ListenPacket(ctx context.Context, dest destination.Addr) (net.PacketConn, error) {
	if !u.proxy.SupportUDP() {
		return nil, errors.New("udp is not supported by this node")
	}
	if dest.Port == 0 || (dest.Host == "" && !dest.IP.IsValid()) {
		return nil, fmt.Errorf("invalid destination %q", dest.String())
	}
	md := metadataForDest(dest, C.UDP)
	pc, err := u.proxy.ListenPacketContext(ctx, md)
	if err != nil {
		return nil, err
	}
	return pc, nil
}

func (u *mihomoUpstream) Close() error {
	u.closeOnce.Do(func() {
		u.closeErr = u.proxy.Close()
	})
	return u.closeErr
}

// normalizeProxyMap converts YAML-decoded maps into JSON-normalized maps so
// mihomo's decoder sees the canonical Clash field types.
func normalizeProxyMap(in map[string]any) (map[string]any, error) {
	data, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("encode proxy mapping: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode proxy mapping: %w", err)
	}
	return out, nil
}

// metadataForDest lives with the upstream adapter because mihomo types are
// confined to the builder package.
func metadataForDest(addr destination.Addr, network C.NetWork) *C.Metadata {
	md := &C.Metadata{
		NetWork: network,
		DstPort: addr.Port,
	}
	if addr.IP.IsValid() {
		md.DstIP = addr.IP.Unmap()
	} else if addr.Host != "" {
		md.Host = addr.Host
	}
	return md
}

var _ O.Upstream = (*mihomoUpstream)(nil)
