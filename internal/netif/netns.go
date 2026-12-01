//go:build linux

// Package netif holds the interface, network namespace, tc and probe packet
// helpers the TTL engine builds on.
package netif

import (
	"errors"
	"fmt"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// downstreamIfacePatterns mirrors DOWNSTREAM_IFACES in service.sh: local and
// tethering (downstream) interfaces. Every other interface is an upstream
// and gets the program. A trailing '+' matches any suffix, as in iptables.
var downstreamIfacePatterns = []string{
	"lo", "wlan+", "swlan+", "ap+", "softap+", "p2p+", "wigig+",
	"rndis+", "ncm+", "usb+", "bt-pan+", "eth+",
}

// IsDownstream reports whether name matches a downstream pattern.
func IsDownstream(name string) bool {
	for _, p := range downstreamIfacePatterns {
		if prefix, ok := strings.CutSuffix(p, "+"); ok {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		} else if name == p {
			return true
		}
	}
	return false
}

// IsRawIP reports whether packets on link start at the IP header (no
// Ethernet header): cellular rmnet / ccmni, CLAT v4-*, tun and ppp.
func IsRawIP(l netlink.Link) bool {
	return l.Attrs().EncapType != "ether"
}

// Netns is a netlink handle bound to one network namespace. Its sockets
// stay in that namespace whichever goroutine (OS thread) uses them.
type Netns struct {
	NL *netlink.Handle
	NS netns.NsHandle
}

// Current binds to the calling thread's network namespace.
func Current() (*Netns, error) {
	ns, err := netns.Get()
	if err != nil {
		return nil, fmt.Errorf("get network namespace: %w", err)
	}
	nl, err := netlink.NewHandleAt(ns)
	if err != nil {
		ns.Close()
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	return &Netns{NL: nl, NS: ns}, nil
}

func (t *Netns) Close() {
	t.NL.Close()
	t.NS.Close()
}

func EnsureClsact(n *Netns, l netlink.Link) error {
	qdiscs, err := n.NL.QdiscList(l)
	if err != nil {
		return fmt.Errorf("list qdiscs: %w", err)
	}
	for _, q := range qdiscs {
		if q.Type() == "clsact" {
			return nil
		}
	}
	q := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: l.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := n.NL.QdiscAdd(q); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("add clsact qdisc: %w", err)
	}
	return nil
}

// InjectMark is the socket mark on the packets the daemon injects: service.sh
// keeps them out of the queue rules and the eBPF program leaves them alone
// (as TSHIELD_MARK in ttl.c). Android's routing marks use the bits below
// InjectMarkMask, which stay free for it.
const (
	InjectMark     = 0x40000000
	InjectMarkMask = 0xffe00000
)
