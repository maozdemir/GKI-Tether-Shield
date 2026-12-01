//go:build linux

package netif

import (
	"encoding/binary"
)

// EthHeaderLen is the IP header offset on Ethernet-framed links.
const EthHeaderLen = 14

// ProbePayload is the UDP header plus payload size of probe packets. It
// keeps packets complete even when the kernel's test runner strips an
// assumed Ethernet header from a raw-IP packet: newer kernels refuse a
// truncated IP packet there with EINVAL before running the program.
const ProbePayload = 8 + 40

func IPv4Checksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// ProbeIPv4 builds an IPv4/UDP packet with a valid header checksum. ihl is
// the header length in 32-bit words (5 = no options).
func ProbeIPv4(ttl uint8, ihl int, src [4]byte) []byte {
	hlen := ihl * 4
	p := make([]byte, hlen+ProbePayload)
	p[0] = 0x40 | byte(ihl)
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8] = ttl
	p[9] = 17 // UDP
	copy(p[12:16], src[:])
	copy(p[16:20], []byte{198, 51, 100, 7})
	for i := 20; i < hlen; i++ {
		p[i] = 1 // NOP options
	}
	binary.BigEndian.PutUint16(p[10:], IPv4Checksum(p[:hlen]))
	return p
}

func ProbeIPv6(hlim uint8, src [16]byte) []byte {
	p := make([]byte, 40+ProbePayload)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], ProbePayload)
	p[6] = 17
	p[7] = hlim
	copy(p[8:24], src[:])
	p[39] = 1
	return p
}

func EthFrame(ethertype uint16, payload []byte) []byte {
	f := make([]byte, EthHeaderLen, EthHeaderLen+len(payload))
	copy(f[0:6], []byte{2, 0, 0, 0, 0, 1})
	copy(f[6:12], []byte{2, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(f[12:], ethertype)
	return append(f, payload...)
}

func Htons(v uint16) uint16 { return v<<8 | v>>8 }
