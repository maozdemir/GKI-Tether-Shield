//go:build linux

package ttlengine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/maozdemir/GKI-Tether-Shield/internal/netif"
)

// loadTestPrograms loads the program or skips when this process may not
// load BPF (not root / no CAP_BPF).
func loadTestPrograms(t *testing.T, target uint8) *ttlProgSet {
	t.Helper()
	p, err := loadTTLPrograms(target)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, ebpf.ErrNotSupported) {
			t.Skipf("BPF not available here (run as root): %v", err)
		}
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// run executes prog on data and returns the (possibly rewritten) packet.
func run(t *testing.T, prog *ebpf.Program, data []byte) []byte {
	t.Helper()
	out := make([]byte, len(data)+256)
	opts := &ebpf.RunOptions{Data: data, DataOut: out}
	ret, err := prog.Run(opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if ret != tcActUnspec {
		t.Fatalf("returned %#x, want TC_ACT_UNSPEC so other filters still run", ret)
	}
	return opts.DataOut
}

func checkIPv4(t *testing.T, ip []byte, wantTTL uint8) {
	t.Helper()
	if ip[8] != wantTTL {
		t.Fatalf("TTL = %d, want %d", ip[8], wantTTL)
	}
	hlen := int(ip[0]&0x0f) * 4
	if c := netif.IPv4Checksum(ip[:hlen]); c != 0 {
		t.Fatalf("IPv4 header checksum invalid (residual %#04x)", c)
	}
}

var testSrc4 = [4]byte{192, 0, 2, 10}

func TestEBPFRewritesIPv4OnEthernet(t *testing.T) {
	p := loadTestPrograms(t, 64)
	for _, tc := range []struct {
		name string
		ttl  uint8
		ihl  int
	}{
		{"forwarded from Linux/macOS", 63, 5},
		{"forwarded from Windows", 127, 5},
		{"with IP options", 63, 6},
		{"TTL 255", 255, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := run(t, p.eth, netif.EthFrame(0x0800, netif.ProbeIPv4(tc.ttl, tc.ihl, testSrc4)))
			checkIPv4(t, out[netif.EthHeaderLen:], 64)
		})
	}
}

func TestEBPFLeavesCorrectTTLAlone(t *testing.T) {
	p := loadTestPrograms(t, 64)
	in := netif.EthFrame(0x0800, netif.ProbeIPv4(64, 5, testSrc4))
	before, _ := p.counters()
	out := run(t, p.eth, in)
	if !bytes.Equal(out, in) {
		t.Fatal("a packet already at the target TTL was modified")
	}
	after, _ := p.counters()
	if after.IPv4Rewritten != before.IPv4Rewritten || after.IPv4Seen != before.IPv4Seen+1 {
		t.Fatalf("counters %+v -> %+v, want one more seen and no rewrite", before, after)
	}
}

func TestEBPFRewritesIPv6HopLimit(t *testing.T) {
	p := loadTestPrograms(t, 64)
	src := [16]byte{0x20, 0x01, 0x0d, 0xb8}
	before, _ := p.counters()
	out := run(t, p.eth, netif.EthFrame(0x86dd, netif.ProbeIPv6(63, src)))
	if hl := out[netif.EthHeaderLen+7]; hl != 64 {
		t.Fatalf("hop limit = %d, want 64", hl)
	}
	after, _ := p.counters()
	if after.IPv6Rewritten != before.IPv6Rewritten+1 {
		t.Fatalf("IPv6 rewrite not counted: %+v -> %+v", before, after)
	}
}

func TestEBPFTargetChangesLive(t *testing.T) {
	p := loadTestPrograms(t, 64)
	if err := p.setTarget(100); err != nil {
		t.Fatal(err)
	}
	out := run(t, p.eth, netif.EthFrame(0x0800, netif.ProbeIPv4(63, 5, testSrc4)))
	checkIPv4(t, out[netif.EthHeaderLen:], 100)
}

func TestEBPFIgnoresOtherAndBrokenPackets(t *testing.T) {
	p := loadTestPrograms(t, 64)
	ipv4 := netif.ProbeIPv4(63, 5, testSrc4)
	for name, frame := range map[string][]byte{
		"ARP":                  netif.EthFrame(0x0806, make([]byte, 28)),
		"truncated IPv4":       netif.EthFrame(0x0800, ipv4[:6]),
		"IPv4 type, not v4":    netif.EthFrame(0x0800, append([]byte{0x60}, ipv4[1:]...)),
		"IPv6 type, not v6":    netif.EthFrame(0x86dd, ipv4),
		"Ethernet header only": netif.EthFrame(0x0800, nil),
	} {
		t.Run(name, func(t *testing.T) {
			opts := &ebpf.RunOptions{Data: frame, DataOut: make([]byte, len(frame)+256)}
			ret, err := p.eth.Run(opts)
			if errors.Is(err, unix.EINVAL) {
				t.Skip("this kernel's test runner refuses the malformed packet before the program runs")
			}
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if ret != tcActUnspec || !bytes.Equal(opts.DataOut, frame) {
				t.Fatalf("returned %#x, packet modified: %v", ret, !bytes.Equal(opts.DataOut, frame))
			}
		})
	}
}

// On raw-IP links (cellular) the IP header starts at offset 0. The kernel's
// test runner always parses an Ethernet header to set skb->protocol, so the
// source address is chosen to make bytes 12-13 read as the right EtherType.
func TestEBPFRewritesRawIPPackets(t *testing.T) {
	p := loadTestPrograms(t, 64)

	ipv4 := netif.ProbeIPv4(63, 5, [4]byte{0x08, 0x00, 0, 1}) // src 8.0.0.1 -> 0x0800
	checkIPv4(t, run(t, p.raw, ipv4), 64)

	src6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0x86, 0xdd} // bytes 12-13 -> 0x86dd
	if hl := run(t, p.raw, netif.ProbeIPv6(63, src6))[7]; hl != 64 {
		t.Fatalf("raw IPv6 hop limit = %d, want 64", hl)
	}
}

// tcpProbe4 and tcpProbe6 are the probe packets with TCP as the protocol.
func tcpProbe4(ttl uint8) []byte {
	p := netif.ProbeIPv4(ttl, 5, testSrc4)
	p[9] = 6
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], netif.IPv4Checksum(p[:20]))
	return p
}

func tcpProbe6(hlim uint8) []byte {
	p := netif.ProbeIPv6(hlim, [16]byte{0x20, 0x01, 0x0d, 0xb8})
	p[6] = 6
	return p
}

func TestEBPFLeavesFakePacketsAlone(t *testing.T) {
	p := loadTestPrograms(t, 64)
	if err := p.setFake(3); err != nil {
		t.Fatal(err)
	}
	fake4 := netif.EthFrame(0x0800, tcpProbe4(3))
	if out := run(t, p.eth, fake4); !bytes.Equal(out, fake4) {
		t.Fatalf("IPv4 fake rewritten to TTL %d", out[netif.EthHeaderLen+8])
	}
	fake6 := netif.EthFrame(0x86dd, tcpProbe6(3))
	if out := run(t, p.eth, fake6); !bytes.Equal(out, fake6) {
		t.Fatalf("IPv6 fake rewritten to hop limit %d", out[netif.EthHeaderLen+7])
	}
	// Only TCP at exactly that TTL is a fake: UDP (traceroute) and normal
	// forwarded traffic are still fixed.
	udp := run(t, p.eth, netif.EthFrame(0x0800, netif.ProbeIPv4(3, 5, testSrc4)))
	checkIPv4(t, udp[netif.EthHeaderLen:], 64)
	tcp := run(t, p.eth, netif.EthFrame(0x0800, tcpProbe4(63)))
	checkIPv4(t, tcp[netif.EthHeaderLen:], 64)

	if err := p.setFake(0); err != nil {
		t.Fatal(err)
	}
	off := run(t, p.eth, fake4)
	checkIPv4(t, off[netif.EthHeaderLen:], 64)
}
