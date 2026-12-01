//go:build linux

// Package netiftest sets up throwaway network namespaces, links and packets
// for tests that need root.
package netiftest

import (
	"bytes"
	"encoding/binary"
	"os"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/maozdemir/GKI-Tether-Shield/internal/netif"
)

// InNewNetns runs the test body in a throwaway network namespace, so links
// and tc filters it creates never touch the host.
func InNewNetns(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces and tc")
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		t.Fatalf("new netns: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		ns.Close()
		orig.Close()
		runtime.UnlockOSThread()
	})
}

// Netns returns a netlink handle bound to the test's namespace (call
// after InNewNetns, on the test goroutine).
func Netns(t *testing.T) *netif.Netns {
	t.Helper()
	n, err := netif.Current()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

func PacketSocket(t *testing.T, ifindex int, sockType int, proto uint16) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, sockType, int(netif.Htons(proto)))
	if err != nil {
		t.Fatalf("packet socket: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: ifindex, Protocol: netif.Htons(proto)}); err != nil {
		t.Fatalf("bind packet socket: %v", err)
	}
	tv := unix.NsecToTimeval(int64(2 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return fd
}

// ReadMatching reads from fd until a packet contains marker.
func ReadMatching(t *testing.T, fd int, marker []byte) []byte {
	t.Helper()
	buf := make([]byte, 2048)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n, err := unix.Read(fd, buf)
		if err != nil {
			continue
		}
		if bytes.Contains(buf[:n], marker) {
			return append([]byte(nil), buf[:n]...)
		}
	}
	t.Fatal("packet never arrived")
	return nil
}

var Marker = []byte{0xde, 0xad, 0xbe, 0xef}

// MarkedIPv4 is a TTL-63 IPv4/UDP packet ending with Marker.
func MarkedIPv4() []byte {
	p := netif.ProbeIPv4(63, 5, [4]byte{192, 0, 2, 10})
	copy(p[len(p)-4:], Marker)
	return p
}

func AddVeth(t *testing.T) (netlink.Link, netlink.Link) {
	t.Helper()
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "tsv0"}, PeerName: "tsv1"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("veth unavailable: %v", err)
	}
	a, _ := netlink.LinkByName("tsv0")
	b, _ := netlink.LinkByName("tsv1")
	for _, l := range []netlink.Link{a, b} {
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	return a, b
}

// OpenTun creates a raw-IP tun device (no Ethernet header, like cellular
// rmnet / ccmni) and returns its file descriptor.
func OpenTun(t *testing.T, name string) (int, netlink.Link) {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		t.Skipf("tun unavailable: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	var req [unix.IFNAMSIZ + 64]byte
	copy(req[:], name)
	binary.NativeEndian.PutUint16(req[unix.IFNAMSIZ:], unix.IFF_TUN|unix.IFF_NO_PI)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&req[0]))); errno != 0 {
		t.Fatalf("TUNSETIFF: %v", errno)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	tv := unix.NsecToTimeval(int64(2 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return fd, l
}
