package api

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Diniboy1123/usque/internal"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func TestQUICHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server := serveTestMASQUE(t, ctx)
	var paths tunnelPaths
	closeConn, conn, _, err := connectTunnel(ctx, server.clientTLS, internal.DefaultQuicConfig(time.Second, 1350), internal.ConnectURI, server.endpoint, false, &paths)
	if err != nil {
		t.Fatal(err)
	}
	defer closeConn()
	defer conn.Close()
	peer := waitFor(t, ctx, server.sessions, "session")
	initial := []byte{0x45, 0, 0, 21, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1, 0}
	setTestIPv4Checksum(initial)
	if _, err := peer.WritePacket(initial); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ReadPacketZeroCopy(); err != nil {
		t.Fatal(err)
	}
	paths.received.Store(true)
	for i := range 4 {
		if err := paths.migrate(ctx); err != nil {
			t.Fatal(err)
		}
		packet := []byte{0x45, 0, 0, 21, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, byte(i)}
		setTestIPv4Checksum(packet)
		if _, err := conn.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
		received := make(chan []byte, 1)
		go func() { b, _ := peer.ReadPacketZeroCopy(); received <- b }()
		got := waitFor(t, ctx, received, "packet on new path")
		if len(got) != len(packet) || got[20] != byte(i) {
			t.Fatal("wrong packet after migration")
		}
	}
}

func TestFailedProbeReconnects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	device, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	server := serveTestMASQUE(t, ctx)
	events := make(chan struct{}, 12)
	var checks atomic.Int32
	var changed atomic.Bool
	var resets atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		MaintainTunnel(ctx, MaintainTunnelConfig{TLSConfig: server.clientTLS, Endpoint: server.endpoint,
			Device: NewNetstackAdapter(device), MTU: 1280, InitialPacketSize: 1350, AlwaysReconnect: true,
			KeepalivePeriod: time.Second, ReconnectDelay: 10 * time.Millisecond,
			RouteEvents: events,
			RouteSource: func(*net.UDPAddr) netip.Addr {
				checks.Add(1)
				if changed.Load() {
					return netip.MustParseAddr("192.0.2.3")
				}
				return netip.MustParseAddr("192.0.2.1")
			}, ResetDNS: func() { resets.Add(1) },
		})
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("shutdown timed out")
		}
	}()
	peer := waitFor(t, ctx, server.sessions, "session")
	udp, err := stack.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.2:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	verifyUDPExchange(t, ctx, peer, udp, "first path")
	time.Sleep(1200 * time.Millisecond)
	if checks.Load() != 1 {
		t.Fatal("route checked without an event")
	}
	for range 10 {
		events <- struct{}{}
	}
	time.Sleep(750 * time.Millisecond)
	if checks.Load() != 2 {
		t.Fatalf("expected one check after burst, total checks %d", checks.Load())
	}
	server.datagrams.drop.Store(true)
	changed.Store(true)
	events <- struct{}{}
	time.Sleep(3100 * time.Millisecond)
	server.datagrams.drop.Store(false)
	next := waitFor(t, ctx, server.sessions, "reconnect")
	verifyUDPExchange(t, ctx, next, udp, "after failed migration")
	if resets.Load() < 2 {
		t.Fatal("DNS pool not renewed")
	}
}
