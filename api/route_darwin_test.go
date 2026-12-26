package api

import (
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestDarwinRouteEvents(t *testing.T) {
	for _, kind := range []byte{unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO, unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE} {
		msg := make([]byte, 12)
		msg[2], msg[3] = unix.RTM_VERSION, kind
		if !changesRoute(msg) {
			t.Fatalf("ignored event %d", kind)
		}
	}
	cached := make([]byte, 12)
	cached[2], cached[3] = unix.RTM_VERSION, unix.RTM_ADD
	binary.NativeEndian.PutUint32(cached[8:], unix.RTF_WASCLONED)
	if changesRoute(cached) {
		t.Fatal("cached host route triggered a check")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, err := RouteEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case _, ok := <-events:
		if !ok {
			t.Fatal("listener stopped early")
		}
	default:
	}
	cancel()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-events:
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("route socket did not close")
		}
	}
}

func TestDarwinKernelRouteLookup(t *testing.T) {
	f, err := openRouteSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	req := route.RouteMessage{Version: unix.RTM_VERSION, Type: unix.RTM_GET, ID: uintptr(os.Getpid()), Seq: 31,
		Addrs: []route.Addr{&route.Inet4Addr{IP: [4]byte{127, 0, 0, 1}}}}
	data, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65536)
	for {
		n, err := f.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n >= 4 && buf[3] == unix.RTM_GET {
			if changesRoute(buf[:n]) {
				t.Fatal("read-only lookup triggered migration")
			}
			return
		}
	}
}
