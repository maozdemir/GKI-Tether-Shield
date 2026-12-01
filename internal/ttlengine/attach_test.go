//go:build linux

package ttlengine

import (
	"bytes"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/maozdemir/GKI-Tether-Shield/internal/netif"
	"github.com/maozdemir/GKI-Tether-Shield/internal/netif/netiftest"
)

func startAttacher(t *testing.T) (*ttlProgSet, *tcAttacher) {
	t.Helper()
	p := loadTestPrograms(t, 64)
	a := newTCAttacher(p, netiftest.Netns(t))
	if err := a.start(); err != nil {
		t.Fatalf("attach: %v", err)
	}
	t.Cleanup(a.close)
	return p, a
}

func TestEBPFAttachRewritesOnEthernetLink(t *testing.T) {
	netiftest.InNewNetns(t)
	tx, rx := netiftest.AddVeth(t)
	_, a := startAttacher(t)
	if !hasTTLFilter(a.net, tx, a.ids) {
		t.Fatal("filter not attached to tsv0 egress")
	}

	recv := netiftest.PacketSocket(t, rx.Attrs().Index, unix.SOCK_RAW, unix.ETH_P_ALL)
	send := netiftest.PacketSocket(t, tx.Attrs().Index, unix.SOCK_RAW, unix.ETH_P_ALL)
	if _, err := unix.Write(send, netif.EthFrame(0x0800, netiftest.MarkedIPv4())); err != nil {
		t.Fatal(err)
	}
	got := netiftest.ReadMatching(t, recv, netiftest.Marker)
	checkIPv4(t, got[netif.EthHeaderLen:], 64)
}

func TestEBPFAttachRewritesOnRawIPLink(t *testing.T) {
	netiftest.InNewNetns(t)
	tunFD, tun := netiftest.OpenTun(t, "tsrmnet0")
	if !netif.IsRawIP(tun) {
		t.Fatalf("tun EncapType %q not treated as raw IP", tun.Attrs().EncapType)
	}
	_, a := startAttacher(t)
	if !hasTTLFilter(a.net, tun, a.ids) {
		t.Fatal("filter not attached to the tun device")
	}

	send := netiftest.PacketSocket(t, tun.Attrs().Index, unix.SOCK_DGRAM, unix.ETH_P_IP)
	if _, err := unix.Write(send, netiftest.MarkedIPv4()); err != nil {
		t.Fatal(err)
	}
	// Reading the tun fd returns what the device transmitted.
	buf := make([]byte, 2048)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n, err := unix.Read(tunFD, buf)
		if err == nil && bytes.Contains(buf[:n], netiftest.Marker) {
			checkIPv4(t, buf[:n], 64)
			return
		}
	}
	t.Fatal("packet never left the tun device")
}

func TestEBPFSkipsDownstreamAndReattaches(t *testing.T) {
	netiftest.InNewNetns(t)
	tx, _ := netiftest.AddVeth(t)
	down := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wlan9"}}
	if err := netlink.LinkAdd(down); err != nil {
		t.Skipf("dummy unavailable: %v", err)
	}
	wlan, _ := netlink.LinkByName("wlan9")
	_ = netlink.LinkSetUp(wlan)

	_, a := startAttacher(t)
	if hasTTLFilter(a.net, wlan, nil) {
		t.Fatal("attached to a downstream (hotspot) interface")
	}

	// Something (e.g. netd) removes the qdisc: the next sync restores us.
	qdiscs, _ := netlink.QdiscList(tx)
	for _, q := range qdiscs {
		if q.Type() == "clsact" {
			if err := netlink.QdiscDel(q); err != nil {
				t.Fatal(err)
			}
		}
	}
	if hasTTLFilter(a.net, tx, nil) {
		t.Fatal("filter survived qdisc removal")
	}
	if err := a.sync(); err != nil {
		t.Fatal(err)
	}
	if !hasTTLFilter(a.net, tx, a.ids) {
		t.Fatal("not re-attached after the qdisc was removed")
	}
}

func TestEBPFKeepsForeignFiltersAndDetachesOwn(t *testing.T) {
	netiftest.InNewNetns(t)
	tx, _ := netiftest.AddVeth(t)
	if err := netif.EnsureClsact(netiftest.Netns(t), tx); err != nil {
		t.Fatal(err)
	}
	// A filter owned by someone else (netd) on the same hook.
	other := loadTestPrograms(t, 64)
	foreign := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: tx.Attrs().Index, Parent: netlink.HANDLE_MIN_EGRESS,
			Handle: netlink.MakeHandle(0, 1), Protocol: unix.ETH_P_IPV6, Priority: 4,
		},
		Fd: other.eth.FD(), Name: "netd_prog", DirectAction: true,
	}
	if err := netlink.FilterAdd(foreign); err != nil {
		t.Fatal(err)
	}

	p := loadTestPrograms(t, 64)
	a := newTCAttacher(p, netiftest.Netns(t))
	if err := a.start(); err != nil {
		t.Fatal(err)
	}
	a.close()

	filters, _ := netlink.FilterList(tx, netlink.HANDLE_MIN_EGRESS)
	if len(filters) != 1 || filters[0].(*netlink.BpfFilter).Name != "netd_prog" {
		t.Fatalf("after detach, filters = %+v; want only the foreign one", filters)
	}
}

func TestEBPFReplacesStaleFilterFromEarlierDaemon(t *testing.T) {
	netiftest.InNewNetns(t)
	tx, _ := netiftest.AddVeth(t)
	old := loadTestPrograms(t, 64)
	oldA := newTCAttacher(old, netiftest.Netns(t))
	if err := oldA.sync(); err != nil {
		t.Fatal(err)
	}
	// The earlier daemon died without detaching; a new one starts.
	_, a := startAttacher(t)
	if !hasTTLFilter(a.net, tx, a.ids) {
		t.Fatal("stale filter from the earlier program was not replaced")
	}
}

func TestEBPFAttacherSkipsSQMIfb(t *testing.T) {
	netiftest.InNewNetns(t)
	n := netiftest.Netns(t)
	if err := n.NL.LinkAdd(&netlink.Ifb{LinkAttrs: netlink.LinkAttrs{Name: netif.SQMIfbName}}); err != nil {
		t.Fatalf("create ifb: %v", err)
	}
	ifb, err := n.NL.LinkByName(netif.SQMIfbName)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.NL.LinkSetUp(ifb); err != nil {
		t.Fatal(err)
	}
	p, err := loadTTLPrograms(64)
	if err != nil {
		t.Skipf("BPF unavailable: %v", err)
	}
	defer p.Close()
	a := newTCAttacher(p, n)
	_ = a.sync()
	defer a.close()
	if hasTTLFilter(n, ifb, nil) {
		t.Fatal("TTL program attached to the SQM ifb, which carries downloads")
	}
}
