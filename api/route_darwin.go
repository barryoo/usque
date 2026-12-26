package api

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"os"

	"golang.org/x/sys/unix"
)

func openRouteSocket() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "routing socket"), nil
}

// Darwin delivers one routing message per read. Ignore lookups, ARP and
// per-destination route cache entries, including those created by RouteSource.
func changesRoute(msg []byte) bool {
	if len(msg) < 4 || msg[2] != unix.RTM_VERSION {
		return false
	}
	switch msg[3] {
	case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO, unix.RTM_IFINFO2:
		return true
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		if len(msg) < 12 {
			return false
		}
		// rtm_flags follows msglen, version, type, index and padding.
		flags := binary.NativeEndian.Uint32(msg[8:12])
		return flags&(unix.RTF_LLINFO|unix.RTF_WASCLONED) == 0
	}
	return false
}

// RouteEvents blocks in the kernel between updates. One subscription spans
// all MASQUE sessions, including the interval spent establishing a tunnel.
func RouteEvents(ctx context.Context) (<-chan struct{}, error) {
	socket, err := openRouteSocket()
	if err != nil {
		return nil, err
	}
	updates := make(chan struct{}, 1)
	go func() {
		defer close(updates)
		defer socket.Close()
		stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
		defer stop()
		buf := make([]byte, 65536)
		for {
			n, err := socket.Read(buf)
			if err != nil && !errors.Is(err, unix.ENOBUFS) {
				if ctx.Err() == nil {
					log.Printf("Route monitor stopped: %v", err)
				}
				return
			}
			// A full socket buffer means we missed updates. Recheck once.
			if err == nil && !changesRoute(buf[:n]) {
				continue
			}
			select {
			case updates <- struct{}{}:
			default:
			}
		}
	}()
	return updates, nil
}
