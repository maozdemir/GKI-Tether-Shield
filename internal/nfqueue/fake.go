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
// a copy of it that names another host (FAKE_SNI) and that the server will not
// accept. DPI judges the connection by the decoy; the server only ever sees
// the real handshake. What stops the server is FAKE_FOOLING:
//
//	ttl     it expires between the carrier's DPI and the server (FAKE_TTL)
//	badseq  its sequence number lies before the receive window
//	badsum  its TCP checksum is wrong
//	md5sig  it carries a TCP MD5 option nobody asked for (many servers, but
//	        not all, then drop it)

const (
	badSeqShift  = 10000 // zapret's default
	tcpOptMD5    = 19
	md5OptionLen = 18
	maxTCPHeader = 60
)

func sendFakeIPv4(payload []byte, raw rawSender, c *config.Config) {
	ihl, tcphl, ok := ipv4TCPHeaderLens(payload)
	if !ok {
		return
	}
	data, web := webSplitData(payload[ihl:], tcphl)
	if !web {
		return
	}
	fake, ok := buildFake(payload[:ihl+tcphl], ihl, decoyFor(data, c.FakeSNI), c,
		func(ttl uint8) func([]byte) ([]byte, []byte) { return finishIPv4(ihl, ttl) })
	if ok {
		countFake(raw.send4(fake, [4]byte(payload[16:20])))
	}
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
	fake, ok := buildFake(payload[:ipv6HeaderLen+tcphl], ipv6HeaderLen, decoyFor(data, c.FakeSNI), c,
		finishIPv6)
	if ok {
		countFake(raw.send6(fake, [16]byte(payload[24:40])))
	}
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
// keeping its sequence number (unless badseq) so DPI takes it for the
// handshake. ok is false when the decoy could not be made harmless.
func buildFake(headers []byte, ipHdr int, decoy []byte, c *config.Config,
	finish func(ttl uint8) func(seg []byte) (src, dst []byte)) (fake []byte, ok bool) {
	ttl := c.TargetTTL
	if c.Fools(config.FoolTTL) {
		ttl = c.FakeTTL
	}
	var option []byte
	if c.Fools(config.FoolMD5Sig) {
		// Two NOPs pad the option to whole 32-bit words.
		option = append(make([]byte, md5OptionLen, md5OptionLen+2), 1, 1)
		option[0], option[1] = tcpOptMD5, md5OptionLen
		_, _ = rand.Read(option[2:md5OptionLen])
		if len(headers)-ipHdr+len(option) > maxTCPHeader {
			return nil, false
		}
	}
	// The option goes first: after an end-of-options byte it would be ignored.
	base := ipHdr + tcpMinHeaderLen
	fake = append(make([]byte, 0, len(headers)+len(option)+len(decoy)), headers[:base]...)
	fake = append(append(append(fake, option...), headers[base:]...), decoy...)
	fake[ipHdr+12] += byte(len(option)/4) << 4
	if c.Fools(config.FoolBadSeq) {
		seq := binary.BigEndian.Uint32(fake[ipHdr+4:])
		binary.BigEndian.PutUint32(fake[ipHdr+4:], seq-badSeqShift)
	}
	sealTCP(fake, ipHdr, finish(ttl))
	if c.Fools(config.FoolBadSum) {
		fake[ipHdr+16] ^= 0x01
	}
	return fake, true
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
