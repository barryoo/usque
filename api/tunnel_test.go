package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/internal"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type testTunnelDevice struct {
	readStarted chan struct{}
	outgoing    chan []byte
	incoming    chan []byte
	stopped     <-chan struct{}
}

func (d *testTunnelDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case d.readStarted <- struct{}{}:
	case <-d.stopped:
		return 0, io.EOF
	}
	select {
	case packet := <-d.outgoing:
		return copy(buf, packet), nil
	case <-d.stopped:
		return 0, io.EOF
	}
}

func (d *testTunnelDevice) WritePacket(packet []byte) error {
	select {
	case d.incoming <- append([]byte(nil), packet...):
		return nil
	case <-d.stopped:
		return io.EOF
	}
}

func TestTunnelForwardsFirstPacketAfterIdleDisconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	device := &testTunnelDevice{
		readStarted: make(chan struct{}, 16),
		outgoing:    make(chan []byte, 1),
		incoming:    make(chan []byte, 1),
		stopped:     ctx.Done(),
	}
	testServer := serveTestMASQUE(t, ctx)
	runTestTunnel(t, ctx, cancel, device, testServer)

	peer := waitFor(t, ctx, testServer.sessions, "initial MASQUE session")
	waitFor(t, ctx, device.readStarted, "device reader")
	for sequence := byte(1); sequence <= 3; sequence++ {
		if err := peer.Close(); err != nil {
			t.Fatalf("close idle peer: %v", err)
		}
		peer = waitFor(t, ctx, testServer.sessions, "new MASQUE session")
		// No traffic was sent during teardown. The previous session must
		// not consume the first packet intended for this new connection.
		packet := []byte{0x45, 0, 0, 21, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, sequence}
		device.outgoing <- packet
		received := make(chan []byte, 1)
		go func(peer *connectip.Conn) {
			read, _ := peer.ReadPacketZeroCopy(true)
			received <- read
		}(peer)
		out := waitFor(t, ctx, received, "first packet after reconnect")
		if len(out) != len(packet) || out[len(out)-1] != sequence {
			t.Fatalf("wrong outgoing packet: %x", out)
		}
		if _, err := peer.WritePacket(out); err != nil {
			t.Fatalf("send packet toward device: %v", err)
		}
		in := waitFor(t, ctx, device.incoming, "return packet after reconnect")
		if len(in) != len(packet) || in[len(in)-1] != sequence {
			t.Fatalf("wrong incoming packet: %x", in)
		}
	}
}

func waitFor[T any](t *testing.T, ctx context.Context, ch <-chan T, event string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		t.Fatalf("timed out waiting for %s", event)
		var zero T
		return zero
	}
}

type masqTestServer struct {
	endpoint  *net.UDPAddr
	clientTLS *tls.Config
	sessions  <-chan *connectip.Conn
	datagrams *testDatagramConn
}

type testDatagramConn struct {
	net.PacketConn
	drop atomic.Bool
}

func (c *testDatagramConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil || !c.drop.Load() {
			return n, addr, err
		}
	}
}

func (c *testDatagramConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	if c.drop.Load() {
		return len(buf), nil
	}
	return c.PacketConn.WriteTo(buf, addr)
}

func serveTestMASQUE(t *testing.T, ctx context.Context) masqTestServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := internal.GenerateCert(key, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := PrepareTlsConfig(key, &key.PublicKey, cert, "localhost", false)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	sessions := make(chan *connectip.Conn, 1)
	datagrams := &testDatagramConn{PacketConn: listener}
	server := &http3.Server{
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 2 * time.Second},
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{{Certificate: cert, PrivateKey: key}}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			peer, err := (&connectip.Proxy{}).Proxy(w, nil)
			if err != nil {
				t.Errorf("accept local MASQUE session: %v", err)
				return
			}
			select {
			case sessions <- peer:
			case <-ctx.Done():
				_ = peer.Close()
			}
		}),
	}
	go func() { _ = server.Serve(datagrams) }()
	t.Cleanup(func() { _ = server.Close() })
	return masqTestServer{endpoint: listener.LocalAddr().(*net.UDPAddr), clientTLS: clientTLS, sessions: sessions, datagrams: datagrams}
}

func runTestTunnel(t *testing.T, ctx context.Context, cancel context.CancelFunc, device TunnelDevice, server masqTestServer) {
	t.Helper()
	supervisorDone := make(chan struct{})
	go func() {
		defer close(supervisorDone)
		MaintainTunnel(ctx, MaintainTunnelConfig{
			TLSConfig: server.clientTLS, Endpoint: server.endpoint, Device: device,
			MTU: 1280, ReconnectDelay: 10 * time.Millisecond,
			KeepalivePeriod: 500 * time.Millisecond, AlwaysReconnect: true,
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-supervisorDone:
		case <-time.After(3 * time.Second):
			t.Error("tunnel supervisor did not stop")
		}
	})
}

func TestTunnelCarriesNetstackTrafficAfterQUICIdleTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	tunDev, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunDev.Close() })
	server := serveTestMASQUE(t, ctx)
	runTestTunnel(t, ctx, cancel, NewNetstackAdapter(tunDev), server)
	peer := waitFor(t, ctx, server.sessions, "initial MASQUE session")
	udp, err := stack.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.2:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	verifyUDPExchange(t, ctx, peer, udp, "before path loss")

	server.datagrams.drop.Store(true)
	peerClosed := make(chan error, 1)
	go func() {
		_, err := peer.ReadPacketZeroCopy(true)
		peerClosed <- err
	}()
	if err := waitFor(t, ctx, peerClosed, "idle timeout on the interrupted QUIC path"); err == nil {
		t.Fatal("expected idle MASQUE session to fail")
	}
	server.datagrams.drop.Store(false)
	next := waitFor(t, ctx, server.sessions, "new MASQUE session after path recovery")
	verifyUDPExchange(t, ctx, next, udp, "first datagram after path recovery")
}

func verifyUDPExchange(t *testing.T, ctx context.Context, peer *connectip.Conn, udp net.Conn, payload string) {
	t.Helper()
	if _, err := udp.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	received := make(chan []byte, 1)
	go func() {
		packet, _ := peer.ReadPacketZeroCopy(true)
		received <- packet
	}()
	packet := waitFor(t, ctx, received, payload)
	const ipv4Size, udpSize = 20, 8
	if len(packet) != ipv4Size+udpSize+len(payload) || string(packet[ipv4Size+udpSize:]) != payload {
		t.Fatalf("invalid outgoing UDP packet: %x", packet)
	}
	src := [4]byte(packet[12:16])
	copy(packet[12:16], packet[16:20])
	copy(packet[16:20], src[:])
	srcPort := [2]byte(packet[20:22])
	copy(packet[20:22], packet[22:24])
	copy(packet[22:24], srcPort[:])
	packet[26], packet[27] = 0, 0 // UDP checksum is optional for IPv4.
	if _, err := peer.WritePacket(packet); err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err := udp.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	n, err := udp.Read(buf)
	if err != nil || string(buf[:n]) != payload {
		t.Fatalf("round-trip UDP payload = %q, error = %v", buf[:n], err)
	}
}
