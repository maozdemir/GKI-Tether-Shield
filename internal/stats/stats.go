//go:build linux

// Package stats holds the daemon's live counters. Update them with
// sync/atomic.
package stats

import (
	"sync/atomic"
)

var (
	TotalPackets uint64
	TTLModified  uint64
	TCPSplitPkts uint64
	// Split pieces after the first that the raw socket refused: the server
	// is missing that part of the handshake until TCP retransmits it.
	SplitSendErrors uint64
	FakePackets     uint64
	IPv4Packets     uint64
	IPv6Packets     uint64
	DoHQueries      uint64
	DNSCacheHits    uint64
	// Unencrypted DNS: DoH was enabled but failed (fallback) / DoH is off.
	DNSFallbackQueries uint64
	DNSPlainQueries    uint64
)

// LastDNSFallback is the Unix time of the last unencrypted fallback query,
// so the dashboard can warn while DoH is failing.
var LastDNSFallback atomic.Int64
