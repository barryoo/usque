package api

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Ask the kernel which source address it would use for this endpoint.
// UDP connect performs a route lookup without sending a probe packet.
func RouteSource(endpoint *net.UDPAddr) netip.Addr {
	c, err := net.DialUDP("udp", nil, endpoint)
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// Keep two wildcard sockets so repeated handoffs don't accumulate transports.
// Closing the original QUIC transport would also terminate the connection.
type tunnelPaths struct {
	received            atomic.Bool
	conn                *quic.Conn
	original, alternate *quic.Transport
	active              *quic.Path
	onAlternate         bool
}

func (p *tunnelPaths) closeAlternate() {
	if p.alternate != nil {
		_ = p.alternate.Close()
		_ = p.alternate.Conn.Close()
	}
}

func (p *tunnelPaths) migrate(ctx context.Context) error {
	// The first inbound datagram confirms HTTP/3 SETTINGS processing has
	// completed. Switching earlier races with quic-go reading ConnectionState.
	if !p.received.Load() {
		return errors.New("path changed before first HTTP/3 datagram")
	}
	if p.alternate == nil {
		addr := p.original.Conn.LocalAddr().(*net.UDPAddr)
		socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP})
		if err != nil {
			return err
		}
		p.alternate = &quic.Transport{Conn: socket, ConnectionIDLength: 20}
	}
	target := p.alternate
	if p.onAlternate {
		target = p.original
	}
	path, err := p.conn.AddPath(target)
	if err != nil {
		return err
	}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := path.Probe(probe); err != nil {
		return err
	}
	if err := path.Switch(); err != nil {
		return err
	}
	if p.active != nil {
		_ = p.active.Close()
	}
	p.active = path
	p.onAlternate = !p.onAlternate
	return nil
}
