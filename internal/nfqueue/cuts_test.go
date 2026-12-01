//go:build linux

package nfqueue

import (
	"bytes"
	"slices"
	"testing"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
)

func TestCutPoints(t *testing.T) {
	const name = "blocked.example.com"
	hello := bigHello(name, 20, 20)
	at := bytes.Index(hello, []byte(name))
	for _, tc := range []struct {
		mode, cuts string
		want       []int
	}{
		{config.SplitModeAuto, "", []int{at + len(name)/2}},
		{config.SplitModeFixed, "", []int{2}},
		{config.SplitModeCustom, "1,midsni", []int{1, at + len(name)/2}},
		{config.SplitModeCustom, "endsni-2,sni+1,3,3", []int{3, at + 1, at + len(name) - 2}},
		{config.SplitModeCustom, "sni,sni-999,endsni+999", []int{at}},
	} {
		c := config.Default
		c.SplitMode, c.SplitCuts = tc.mode, tc.cuts
		if got := cutPoints(hello, &c); !slices.Equal(got, tc.want) {
			t.Errorf("%s %q: cuts %v, want %v", tc.mode, tc.cuts, got, tc.want)
		}
	}
}

func TestSeveralCutsMakeSeveralSegments(t *testing.T) {
	const name = "blocked.example.com"
	hello := bigHello(name, 20, 20)
	c := config.Default
	c.SplitMode, c.SplitCuts = config.SplitModeCustom, "1,midsni,endsni"
	raw := &captureSender{}

	if verdict, _ := processPacket(helloPacket(40010, hello, 0, len(hello)), raw, &c); verdict != NF_DROP {
		t.Fatalf("verdict %d", verdict)
	}
	ranges := pieces(t, hello, raw.v4)
	if len(ranges) != 4 || ranges[0] != [2]int{0, 1} || ranges[3][1] != len(hello) {
		t.Fatalf("segments %v", ranges)
	}
	for i, seg := range raw.v4 {
		if calcChecksum(seg[:20]) != 0 || tcpChecksum(seg[12:16], seg[16:20], seg[20:]) != 0 {
			t.Fatalf("segment %d: bad checksum", i)
		}
		if i > 0 && ranges[i][0] != ranges[i-1][1] {
			t.Fatalf("segments are not contiguous: %v", ranges)
		}
	}
}

// Without a resolvable marker the first packet is still split, at SPLIT_POS.
func TestCustomCutsFallBackToTheFixedByte(t *testing.T) {
	hello := bigHello("x.example.com", 1500, 10)[:600] // the name is not here
	c := config.Default
	c.SplitMode, c.SplitCuts, c.SplitPos = config.SplitModeCustom, "midsni", 3
	raw := &captureSender{}
	processPacket(helloPacket(40011, hello, 0, len(hello)), raw, &c)
	if ranges := pieces(t, hello, raw.v4); len(ranges) != 2 || ranges[0] != [2]int{0, 3} {
		t.Fatalf("segments %v", ranges)
	}
}

func TestDisorderSendsTheSegmentsBackwards(t *testing.T) {
	hello := bigHello("blocked.example.com", 20, 20)
	c := config.Default
	c.SplitMode, c.SplitCuts, c.SplitDisorder = config.SplitModeCustom, "1,midsni", true
	raw := &captureSender{}

	processPacket(helloPacket(40012, hello, 0, len(hello)), raw, &c)
	ranges := pieces(t, hello, raw.v4)
	if len(ranges) != 3 || ranges[0][1] != len(hello) || ranges[2][0] != 0 || ranges[1][0] != 1 {
		t.Fatalf("segments in sending order: %v", ranges)
	}
}

func TestDecoyStillGoesFirstWithDisorder(t *testing.T) {
	hello := bigHello("blocked.example.com", 20, 20)
	c := fakeConfig()
	c.SplitDisorder = true
	raw := &captureSender{}
	processPacket(helloPacket(40013, hello, 0, len(hello)), raw, &c)
	if len(raw.v4) != 3 || sniOf(raw.v4[0][40:]) != c.FakeSNI {
		t.Fatalf("sent %d packets, decoy not first", len(raw.v4))
	}
}
