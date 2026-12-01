//go:build linux

package nfqueue

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
)

// bigHello is a ClientHello too large for one packet: padding bytes of
// extension come before server_name, as with a post-quantum key share.
func bigHello(host string, before, after int) []byte {
	u16 := func(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }
	ext := func(kind int, body []byte) []byte { return append(append(u16(kind), u16(len(body))...), body...) }
	name := append(append([]byte{0}, u16(len(host))...), host...)
	exts := ext(21, make([]byte, before))
	exts = append(exts, ext(0, append(u16(len(name)), name...))...)
	exts = append(exts, ext(21, make([]byte, after))...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0)                // no session id
	body = append(body, 0, 2, 0x13, 0x01) // one cipher suite
	body = append(body, 1, 0)             // no compression
	body = append(append(body, u16(len(exts))...), exts...)
	handshake := append([]byte{1, 0}, append(u16(len(body)), body...)...)
	return append([]byte{0x16, 3, 1}, append(u16(len(handshake)), handshake...)...)
}

const helloSeq = 5000

// helloPacket is one TCP segment of a hello, from source port port, carrying
// hello[from:to].
func helloPacket(port uint16, hello []byte, from, to int) []byte {
	pkt := buildIPv4TCP(5, 443, hello[from:to])
	binary.BigEndian.PutUint16(pkt[20:22], port)
	binary.BigEndian.PutUint32(pkt[24:28], helloSeq+uint32(from))
	return pkt
}

// pieces returns the [from, to) stream ranges the sent segments carry, in
// sending order, and fails if a segment's data differs from the hello.
func pieces(t *testing.T, hello []byte, segs [][]byte) (ranges [][2]int) {
	t.Helper()
	for _, seg := range segs {
		from := int(binary.BigEndian.Uint32(seg[24:28]) - helloSeq)
		data := seg[40:]
		if from < 0 || from+len(data) > len(hello) || !bytes.Equal(data, hello[from:from+len(data)]) {
			t.Fatalf("segment at %d does not carry the hello's bytes", from)
		}
		ranges = append(ranges, [2]int{from, from + len(data)})
	}
	return ranges
}

// cutInName reports whether one of the segment boundaries falls inside name.
func cutInName(hello []byte, name string, ranges [][2]int) bool {
	start := bytes.Index(hello, []byte(name))
	for _, r := range ranges {
		if r[0] > start && r[0] < start+len(name) {
			return true
		}
	}
	return false
}

func TestSplitFindsTheNameInALaterPacket(t *testing.T) {
	const name = "blocked.example.com"
	hello := bigHello(name, 1500, 200)
	c := config.Default
	raw := &captureSender{}

	processPacket(helloPacket(40001, hello, 0, 1400), raw, &c)
	processPacket(helloPacket(40001, hello, 1400, len(hello)), raw, &c)

	ranges := pieces(t, hello, raw.v4)
	if !cutInName(hello, name, ranges) {
		t.Fatalf("no cut inside the name, segments %v", ranges)
	}
	// A retransmission of the second packet is cut the same way.
	again := &captureSender{}
	processPacket(helloPacket(40001, hello, 1400, len(hello)), again, &c)
	if len(again.v4) != 2 || !cutInName(hello, name, pieces(t, hello, again.v4)) {
		t.Fatalf("retransmission sent whole (%d segments)", len(again.v4))
	}
}

// When the packet boundary already falls in the name, the name is split; the
// second packet must not be reassembled into one with it.
func TestSplitNameStraddlingTwoPackets(t *testing.T) {
	const name = "blocked.example.com"
	hello := bigHello(name, 300, 600)
	boundary := bytes.Index(hello, []byte(name)) + 4
	c := config.Default
	c.SplitMode, c.SplitCuts = config.SplitModeCustom, "endsni-2"
	raw := &captureSender{}

	processPacket(helloPacket(40002, hello, 0, boundary), raw, &c)
	processPacket(helloPacket(40002, hello, boundary, len(hello)), raw, &c)

	end := bytes.Index(hello, []byte(name)) + len(name)
	for _, r := range pieces(t, hello, raw.v4) {
		if r[0] == end-2 {
			return
		}
	}
	t.Fatalf("no cut 2 bytes before the end of the name: %v", pieces(t, hello, raw.v4))
}

func TestLaterPacketsAreOnlySplitWhenTheyContinueATrackedHello(t *testing.T) {
	const name = "blocked.example.com"
	hello := bigHello(name, 1500, 1500)
	c := config.Default
	for label, tc := range map[string]struct {
		firstPort, nextPort uint16
		from                int
	}{
		"another connection":    {40003, 40004, 1400},
		"gap in the sequence":   {40005, 40005, 1450},
		"past the end of hello": {40006, 40006, len(hello) + 100},
	} {
		processPacket(helloPacket(tc.firstPort, hello, 0, 1400), &captureSender{}, &c)
		next := helloPacket(tc.nextPort, append(hello, make([]byte, 400)...), tc.from, tc.from+200)
		raw := &captureSender{}
		if verdict, _ := processPacket(next, raw, &c); verdict != NF_ACCEPT || len(raw.v4) != 0 {
			t.Errorf("%s: verdict %d, %d segments", label, verdict, len(raw.v4))
		}
	}
}

func TestTrackedHellosAreBounded(t *testing.T) {
	tracker := newHelloTracker()
	partial := bigHello("a.example.com", 1500, 1500)[:1400]
	for i := range maxTrackedHellos * 3 {
		tracker.start(string(binary.BigEndian.AppendUint32(nil, uint32(i))), 0, partial)
	}
	if n := len(tracker.flows); n > maxTrackedHellos {
		t.Fatalf("tracking %d hellos, limit %d", n, maxTrackedHellos)
	}
}
