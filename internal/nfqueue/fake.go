//go:build linux

package nfqueue

import (
	"crypto/rand"
	"encoding/binary"
	"sync/atomic"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
	"github.com/maozdemir/GKI-Tether-Shield/internal/stats"
)

// Fake packet ("--dpi-desync=fake" in zapret): ahead of a web handshake, send
// a copy of it that names another host (FAKE_SNI) and has a TTL just high enough to
// reach the carrier's DPI but too low to reach the server. DPI judges the
// connection by the decoy; the server only ever sees the real handshake.
//
// A TCP packet carrying exactly FAKE_TTL is taken to be a decoy: service.sh
// keeps it out of the NFQUEUE rules (queued, it would leave after the real
// handshake) and the eBPF program does not rewrite its TTL.

// isQueuedFake reports whether a queued packet is one of our decoys.
func isQueuedFake(c *config.Config, proto, ttl uint8) bool {
	return c.FakeActive() && proto == ipProtoTCP && ttl == c.FakeTTL
}

func sendFakeIPv4(payload []byte, raw rawSender, c *config.Config) {
	ihl, tcphl, ok := ipv4TCPHeaderLens(payload)
	if !ok {
		return
	}
	data, web := webSplitData(payload[ihl:], tcphl)
	if !web {
		return
	}
	decoy := decoyFor(data, c.FakeSNI)
	fake := buildFake(payload[:ihl+tcphl], ihl, decoy, finishIPv4(ihl, c.FakeTTL))
	countFake(raw.send4(fake, [4]byte(payload[16:20])))
}

func sendFakeIPv6(payload []byte, raw rawSender, c *config.Config) {
	tcphl, ok := ipv6TCPHeaderLen(payload)
	if !ok {
		return
	}
	data, web := webSplitData(payload[ipv6HeaderLen:], tcphl)
	if !web {
		return
	}
	decoy := decoyFor(data, c.FakeSNI)
	fake := buildFake(payload[:ipv6HeaderLen+tcphl], ipv6HeaderLen, decoy, finishIPv6(c.FakeTTL))
	countFake(raw.send6(fake, [16]byte(payload[24:40])))
}

// countFake counts a decoy that was sent. A failed one is only a missed
// disguise: the real handshake goes out either way.
func countFake(sendErr error) {
	if sendErr == nil {
		atomic.AddUint64(&stats.FakePackets, 1)
	}
}

// decoyFor returns a handshake of the same kind as real that names host.
func decoyFor(real []byte, host string) []byte {
	if isTLSClientHello(real) {
		return buildDecoyHello(host)
	}
	return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
}

// buildFake puts a decoy payload behind the real packet's IP and TCP headers,
// keeping its sequence number so DPI takes it for the handshake.
func buildFake(headers []byte, ipHdr int, decoy []byte, finish func(seg []byte) (src, dst []byte)) []byte {
	fake := append(append(make([]byte, 0, len(headers)+len(decoy)), headers...), decoy...)
	sealTCP(fake, ipHdr, finish)
	return fake
}

// buildDecoyHello builds a small TLS ClientHello naming host. crypto/tls
// would give one too large for a single packet (post-quantum key share).
func buildDecoyHello(host string) []byte {
	random := make([]byte, 96) // random, session id, key share
	_, _ = rand.Read(random)   // zeros would do: nothing completes this hello

	u16 := func(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }
	prefixed := func(b []byte) []byte { return append(u16(len(b)), b...) }
	extension := func(kind int, body []byte) []byte { return append(u16(kind), prefixed(body)...) }

	name := append([]byte{tlsServerNameHost}, prefixed([]byte(host))...)
	var ext []byte
	ext = append(ext, extension(tlsExtServerName, prefixed(name))...)
	ext = append(ext, extension(10, prefixed([]byte{0x00, 0x1d, 0x00, 0x17}))...)             // groups
	ext = append(ext, extension(13, prefixed([]byte{0x04, 0x03, 0x08, 0x04, 0x04, 0x01}))...) // signatures
	ext = append(ext, extension(43, []byte{4, 0x03, 0x04, 0x03, 0x03})...)                    // versions
	share := append([]byte{0x00, 0x1d}, prefixed(random[64:96])...)                           // x25519
	ext = append(ext, extension(51, prefixed(share))...)

	body := append([]byte{0x03, 0x03}, random[:32]...)
	body = append(append(body, 32), random[32:64]...)
	body = append(body, prefixed([]byte{0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f})...)
	body = append(body, 1, 0) // no compression
	body = append(body, prefixed(ext)...)

	handshake := append([]byte{tlsHandshakeHello, 0}, prefixed(body)...)
	return append([]byte{tlsRecordHandshake, 0x03, 0x01}, prefixed(handshake)...)
}
