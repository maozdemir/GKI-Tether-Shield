//go:build linux

package nfqueue

import (
	"encoding/binary"
	"errors"
	"slices"
	"sync/atomic"
	"syscall"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
	"github.com/maozdemir/GKI-Tether-Shield/internal/logging"
	"github.com/maozdemir/GKI-Tether-Shield/internal/netif"
	"github.com/maozdemir/GKI-Tether-Shield/internal/stats"
)

const (
	ipv4MinHeaderLen = 20
	ipv6HeaderLen    = 40
	tcpMinHeaderLen  = 20
	ipProtoTCP       = 6
	ipFragOffsetMask = 0x1FFF
	ipFlagMoreFrags  = 0x2000
)

// rawSender injects fully built IP packets (the split TCP segments).
type rawSender interface {
	send4(pkt []byte, dst [4]byte) error
	send6(pkt []byte, dst [16]byte) error
}

// RawSockets sends through raw sockets that carry caller-built IP headers;
// -1 means unavailable.
type RawSockets struct {
	v4, v6 int
}

var errNoRawSocket = errors.New("raw socket unavailable")

func (r RawSockets) send4(pkt []byte, dst [4]byte) error {
	if r.v4 < 0 {
		return errNoRawSocket
	}
	return syscall.Sendto(r.v4, pkt, 0, &syscall.SockaddrInet4{Addr: dst})
}

// send6 uses an IPPROTO_RAW socket, which implies a caller-built IPv6
// header; Linux requires the sockaddr port to be 0 (or 255) for it.
func (r RawSockets) send6(pkt []byte, dst [16]byte) error {
	if r.v6 < 0 {
		return errNoRawSocket
	}
	return syscall.Sendto(r.v6, pkt, 0, &syscall.SockaddrInet6{Addr: dst})
}

func OpenRawSockets() RawSockets {
	raw := RawSockets{v4: -1, v6: -1}
	if fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW); err == nil {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1)
		raw.v4 = fd
	} else {
		logging.Logf("IPv4 raw socket unavailable, TCP splitting disabled for IPv4: %v", err)
	}
	if fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_RAW); err == nil {
		raw.v6 = fd
	} else {
		logging.Logf("IPv6 raw socket unavailable, TCP splitting disabled for IPv6: %v", err)
	}
	// Without the mark injected packets come back through the queue.
	for _, fd := range []int{raw.v4, raw.v6} {
		if fd < 0 {
			continue
		}
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, netif.InjectMark); err != nil {
			logging.Logf("mark raw socket: %v", err)
		}
	}
	return raw
}

func (r RawSockets) Close() {
	for _, fd := range []int{r.v4, r.v6} {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}
}

// onesSum adds data to a running one's-complement sum.
func onesSum(sum uint32, data []byte) uint32 {
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	return sum
}

func foldChecksum(sum uint32) uint16 {
	for sum>>16 > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func calcChecksum(data []byte) uint16 {
	return foldChecksum(onesSum(0, data))
}

// tcpChecksum computes the TCP checksum over the pseudo-header fields
// (source, destination, protocol, TCP length) and the segment; the same
// formula serves IPv4 and IPv6 since the fields are summed, not laid out.
func tcpChecksum(src, dst []byte, segment []byte) uint16 {
	sum := onesSum(0, src)
	sum = onesSum(sum, dst)
	sum += ipProtoTCP + uint32(len(segment))
	return foldChecksum(onesSum(sum, segment))
}

func isTLSClientHello(payload []byte) bool {
	return len(payload) >= 6 && payload[0] == tlsRecordHandshake && payload[1] == 0x03 &&
		payload[2] <= 0x04 && payload[5] == tlsHandshakeHello
}

func isHTTPRequest(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	s := string(payload[:4])
	return s == "GET " || s == "POST" || s == "HEAD" || s == "PUT " || s == "OPTI"
}

func isWebPort(port uint16) bool {
	return port == 80 || port == 443 || port == 8080 || port == 8443
}

// ipv4TCPHeaderLens validates an IPv4/TCP packet and returns its IP and TCP
// header lengths. ok is false for anything malformed, non-TCP, or fragmented,
// so callers can safely slice payload[ihl+tcphl:].
func ipv4TCPHeaderLens(payload []byte) (ihl, tcphl int, ok bool) {
	if len(payload) < ipv4MinHeaderLen || payload[0]>>4 != 4 || payload[9] != ipProtoTCP {
		return 0, 0, false
	}
	ihl = int(payload[0]&0x0F) * 4
	if ihl < ipv4MinHeaderLen || len(payload) < ihl+tcpMinHeaderLen {
		return 0, 0, false
	}
	fragField := binary.BigEndian.Uint16(payload[6:8])
	if fragField&(ipFragOffsetMask|ipFlagMoreFrags) != 0 {
		return 0, 0, false
	}
	tcphl = int(payload[ihl+12]>>4) * 4
	if tcphl < tcpMinHeaderLen || ihl+tcphl > len(payload) {
		return 0, 0, false
	}
	return ihl, tcphl, true
}

// ipv6TCPHeaderLen validates an IPv6 packet whose next header is TCP (no
// extension headers) and returns the TCP header length.
func ipv6TCPHeaderLen(payload []byte) (tcphl int, ok bool) {
	if len(payload) < ipv6HeaderLen+tcpMinHeaderLen || payload[0]>>4 != 6 || payload[6] != ipProtoTCP {
		return 0, false
	}
	if int(binary.BigEndian.Uint16(payload[4:6])) != len(payload)-ipv6HeaderLen {
		return 0, false
	}
	tcphl = int(payload[ipv6HeaderLen+12]>>4) * 4
	if tcphl < tcpMinHeaderLen || ipv6HeaderLen+tcphl > len(payload) {
		return 0, false
	}
	return tcphl, true
}

// TCP flags that make a segment unsafe to split or imitate.
const (
	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagURG = 0x20

	tcpControlFlags = tcpFlagFIN | tcpFlagSYN | tcpFlagRST | tcpFlagURG
)

// plainDataSegment reports whether tcp carries only ACK / PSH flags. Every
// split piece (and a decoy) gets a copy of the header, so a SYN with data
// (TCP Fast Open) would open the connection once per piece with the data at
// the wrong sequence number, and a FIN would end it after the first piece.
func plainDataSegment(tcp []byte) bool {
	return tcp[13]&tcpControlFlags == 0
}

// webSplitData returns the TCP payload if it starts a TLS ClientHello or an
// HTTP request to a web port. Only web ports are considered: P2P protocols
// carry arbitrary binary data that can look like HTTP/TLS, and splitting them
// corrupts transfers.
func webSplitData(tcp []byte, tcphl int) ([]byte, bool) {
	if !isWebPort(binary.BigEndian.Uint16(tcp[2:4])) || !plainDataSegment(tcp) {
		return nil, false
	}
	data := tcp[tcphl:]
	return data, isTLSClientHello(data) || isHTTPRequest(data)
}

// isWebSplitCandidate reports whether an IPv4 packet should be split.
func isWebSplitCandidate(payload []byte) bool {
	ihl, tcphl, ok := ipv4TCPHeaderLens(payload)
	if !ok {
		return false
	}
	_, ok = webSplitData(payload[ihl:], tcphl)
	return ok
}

// sealTCP fixes up the IP header of seg and computes its TCP checksum.
func sealTCP(seg []byte, ipHdr int, finish func(seg []byte) (src, dst []byte)) {
	src, dst := finish(seg)
	seg[ipHdr+16], seg[ipHdr+17] = 0, 0
	binary.BigEndian.PutUint16(seg[ipHdr+16:ipHdr+18], tcpChecksum(src, dst, seg[ipHdr:]))
}

// splitTCP cuts packet's TCP payload at the ascending offsets in cuts. ipHdr
// is the IP header length; finish fixes up the IP header (length, TTL / hop
// limit, checksum) of a segment and returns the pseudo-header source and
// destination addresses for the TCP checksum.
func splitTCP(packet []byte, ipHdr, tcphl int, cuts []int,
	finish func(seg []byte) (src, dst []byte)) (segs [][]byte, ok bool) {
	headerLen := ipHdr + tcphl
	dataLen := len(packet) - headerLen
	if len(cuts) == 0 {
		return nil, false
	}
	origSeq := binary.BigEndian.Uint32(packet[ipHdr+4 : ipHdr+8])
	from := 0
	for _, to := range append(slices.Clip(cuts), dataLen) {
		if to <= from || to > dataLen {
			return nil, false
		}
		seg := make([]byte, headerLen+to-from)
		copy(seg, packet[:headerLen])
		copy(seg[headerLen:], packet[headerLen+from:headerLen+to])
		binary.BigEndian.PutUint32(seg[ipHdr+4:ipHdr+8], origSeq+uint32(from))
		sealTCP(seg, ipHdr, finish)
		segs = append(segs, seg)
		from = to
	}
	return segs, true
}

func buildSplitIPv4TCP(packet []byte, cuts []int, ttl uint8) (segs [][]byte, ok bool) {
	ihl, tcphl, ok := ipv4TCPHeaderLens(packet)
	if !ok {
		return nil, false
	}
	return splitTCP(packet, ihl, tcphl, cuts, finishIPv4(ihl, ttl))
}

// finishIPv4 returns the IP header fix-up for a packet built from another.
func finishIPv4(ihl int, ttl uint8) func(seg []byte) (src, dst []byte) {
	return func(seg []byte) ([]byte, []byte) {
		binary.BigEndian.PutUint16(seg[2:4], uint16(len(seg)))
		seg[8] = ttl
		seg[10], seg[11] = 0, 0
		binary.BigEndian.PutUint16(seg[10:12], calcChecksum(seg[:ihl]))
		return seg[12:16], seg[16:20]
	}
}

// finishIPv6 is finishIPv4 for IPv6, which has no header checksum.
func finishIPv6(hopLimit uint8) func(seg []byte) (src, dst []byte) {
	return func(seg []byte) ([]byte, []byte) {
		binary.BigEndian.PutUint16(seg[4:6], uint16(len(seg)-ipv6HeaderLen))
		seg[7] = hopLimit
		return seg[8:24], seg[24:40]
	}
}

func buildSplitIPv6TCP(packet []byte, cuts []int, hopLimit uint8) (segs [][]byte, ok bool) {
	tcphl, ok := ipv6TCPHeaderLen(packet)
	if !ok {
		return nil, false
	}
	return splitTCP(packet, ipv6HeaderLen, tcphl, cuts, finishIPv6(hopLimit))
}

// processPacket decides the verdict for one queued packet and, for web
// handshakes, injects split replacement segments through raw.
func processPacket(payload []byte, raw rawSender, c *config.Config) (verdict uint32, data []byte) {
	switch {
	case len(payload) >= ipv4MinHeaderLen && payload[0]>>4 == 4:
		atomic.AddUint64(&stats.IPv4Packets, 1)
		return processIPv4(payload, raw, c)
	case len(payload) >= ipv6HeaderLen && payload[0]>>4 == 6:
		atomic.AddUint64(&stats.IPv6Packets, 1)
		return processIPv6(payload, raw, c)
	}
	return NF_ACCEPT, nil
}

// Link-scoped control traffic keeps its TTL / hop limit, as in the eBPF
// program (bpf/ttl.c): 1 is meant to stop at the next hop (MLD, traceroute),
// and Neighbor Discovery (ICMPv6, hop limit 255) is ignored by routers with
// any other value. Neither can hide a tethered client.
const (
	linkLocalTTL  = 1
	ndHopLimit    = 255
	ipProtoICMPv6 = 58
)

func linkControlIPv6(payload []byte) bool {
	return payload[7] == linkLocalTTL || (payload[6] == ipProtoICMPv6 && payload[7] == ndHopLimit)
}

func processIPv4(payload []byte, raw rawSender, c *config.Config) (uint32, []byte) {
	if c.FakePacket {
		sendFakeIPv4(payload, raw, c)
	}
	if c.TcpSplit && trySplitIPv4(payload, raw, c) {
		return NF_DROP, nil
	}
	ihl := int(payload[0]&0x0F) * 4
	if ihl < ipv4MinHeaderLen || ihl > len(payload) || payload[8] == c.TargetTTL || payload[8] == linkLocalTTL {
		return NF_ACCEPT, nil
	}
	payload[8] = c.TargetTTL
	payload[10], payload[11] = 0, 0
	binary.BigEndian.PutUint16(payload[10:12], calcChecksum(payload[:ihl]))
	atomic.AddUint64(&stats.TTLModified, 1)
	return NF_ACCEPT, payload
}

func processIPv6(payload []byte, raw rawSender, c *config.Config) (uint32, []byte) {
	if c.FakePacket {
		sendFakeIPv6(payload, raw, c)
	}
	if c.TcpSplit && trySplitIPv6(payload, raw, c) {
		return NF_DROP, nil
	}
	if payload[7] == c.TargetTTL || linkControlIPv6(payload) {
		return NF_ACCEPT, nil
	}
	payload[7] = c.TargetTTL // IPv6 has no header checksum
	atomic.AddUint64(&stats.TTLModified, 1)
	return NF_ACCEPT, payload
}

// webSegment returns the data of a TCP segment bound for a web port, its
// sequence number and a key for its connection. Segments with control flags
// (see plainDataSegment) are left alone.
func webSegment(addrs, tcp []byte, tcphl int) (key string, seq uint32, data []byte, ok bool) {
	data = tcp[tcphl:]
	if len(data) == 0 || !isWebPort(binary.BigEndian.Uint16(tcp[2:4])) || !plainDataSegment(tcp) {
		return "", 0, nil, false
	}
	return string(addrs) + string(tcp[:4]), binary.BigEndian.Uint32(tcp[4:8]), data, true
}

func trySplitIPv4(payload []byte, raw rawSender, c *config.Config) bool {
	ihl, tcphl, ok := ipv4TCPHeaderLens(payload)
	if !ok {
		return false
	}
	key, seq, data, ok := webSegment(payload[12:20], payload[ihl:], tcphl)
	if !ok {
		return false
	}
	segs, ok := buildSplitIPv4TCP(payload, segmentCuts(key, seq, data, c), c.TargetTTL)
	dst := [4]byte(payload[16:20])
	return ok && sendSplit(func(p []byte) error { return raw.send4(p, dst) }, segs, c.SplitDisorder)
}

func trySplitIPv6(payload []byte, raw rawSender, c *config.Config) bool {
	tcphl, ok := ipv6TCPHeaderLen(payload)
	if !ok {
		return false
	}
	key, seq, data, ok := webSegment(payload[8:40], payload[ipv6HeaderLen:], tcphl)
	if !ok {
		return false
	}
	segs, ok := buildSplitIPv6TCP(payload, segmentCuts(key, seq, data, c), c.TargetTTL)
	dst := [16]byte(payload[24:40])
	return ok && sendSplit(func(p []byte) error { return raw.send6(p, dst) }, segs, c.SplitDisorder)
}

// sendSplit sends the segments, last first with disorder. If the first send
// fails nothing was sent and the original packet is accepted instead; a
// failure after it is counted (SplitSendErrors): TCP retransmits the missing
// part, but only after a timeout, so the handshake stalls.
func sendSplit(send func([]byte) error, segs [][]byte, disorder bool) bool {
	if disorder {
		slices.Reverse(segs)
	}
	if err := send(segs[0]); err != nil {
		return false
	}
	for _, seg := range segs[1:] {
		if err := send(seg); err != nil {
			atomic.AddUint64(&stats.SplitSendErrors, 1)
		}
	}
	atomic.AddUint64(&stats.TCPSplitPkts, 1)
	atomic.AddUint64(&stats.TTLModified, 1)
	return true
}

// handlePacket issues exactly one verdict for every queued packet. A panic
// while parsing must never leave a packet without a verdict (it would stall in
// the queue) or kill the daemon (TTL normalization would silently stop).
func handlePacket(fd int, raw rawSender, qNum uint16, packetID uint32, payload []byte) {
	verdictSent := false
	defer func() {
		if r := recover(); r != nil {
			logging.PacketLogf("packet %d: recovered from panic: %v", packetID, r)
			if !verdictSent {
				_ = sendVerdict(fd, qNum, packetID, NF_ACCEPT, nil)
			}
		}
	}()

	verdict, data := processPacket(payload, raw, config.Snapshot())
	verdictSent = true
	_ = sendVerdict(fd, qNum, packetID, verdict, data)
}
