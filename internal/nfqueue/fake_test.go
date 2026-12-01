//go:build linux

package nfqueue

import (
	"bytes"
	"encoding/binary"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
	"github.com/maozdemir/GKI-Tether-Shield/internal/stats"
)

const realName = "blocked.example.com"

func fakeConfig() config.Config {
	c := config.Default
	c.FakePacket, c.FakeTTL, c.FakeFooling = true, 3, config.FoolTTL
	return c
}

// sniOf returns the server name in a ClientHello, or "".
func sniOf(data []byte) string {
	start, length, ok := findTLSServerName(data)
	if !ok {
		return ""
	}
	return string(data[start : start+length])
}

func TestFakePacketGoesBeforeTheSplitSegments(t *testing.T) {
	pkt := buildIPv4TCP(5, 443, captureClientHello(t, realName))
	binary.BigEndian.PutUint32(pkt[24:28], 7000) // sequence number
	raw := &captureSender{}
	c := fakeConfig()
	before := atomic.LoadUint64(&stats.FakePackets)

	if verdict, _ := processPacket(pkt, raw, &c); verdict != NF_DROP {
		t.Fatalf("verdict %d, want NF_DROP", verdict)
	}
	if len(raw.v4) != 3 {
		t.Fatalf("sent %d packets, want the fake and two segments", len(raw.v4))
	}
	fake := raw.v4[0]
	if fake[8] != c.FakeTTL || calcChecksum(fake[:20]) != 0 || int(binary.BigEndian.Uint16(fake[2:4])) != len(fake) {
		t.Fatalf("fake IP header: TTL %d, % x", fake[8], fake[:20])
	}
	if tcpChecksum(fake[12:16], fake[16:20], fake[20:]) != 0 {
		t.Fatal("fake TCP checksum does not verify")
	}
	if got := binary.BigEndian.Uint32(fake[24:28]); got != 7000 {
		t.Fatalf("fake sequence %d, want the real one so DPI takes it for the hello", got)
	}
	if got := sniOf(fake[40:]); got != config.Default.FakeSNI {
		t.Fatalf("fake server name %q, want %q", got, config.Default.FakeSNI)
	}
	if bytes.Contains(fake, []byte(realName)) {
		t.Fatal("fake carries the real name")
	}
	if len(fake) > 1280 {
		t.Fatalf("fake is %d bytes; it must fit any path MTU", len(fake))
	}
	for _, seg := range raw.v4[1:] {
		if seg[8] != c.TargetTTL {
			t.Fatalf("real segment TTL %d, want %d", seg[8], c.TargetTTL)
		}
	}
	if got := atomic.LoadUint64(&stats.FakePackets) - before; got != 1 {
		t.Fatalf("fake counter rose by %d, want 1", got)
	}
}

func TestFakePacketOverIPv6(t *testing.T) {
	pkt := buildIPv6TCP(443, captureClientHello(t, realName), 63)
	raw := &captureSender{}
	c := fakeConfig()

	processPacket(pkt, raw, &c)
	if len(raw.v6) != 3 {
		t.Fatalf("sent %d packets, want the fake and two segments", len(raw.v6))
	}
	fake := raw.v6[0]
	if fake[7] != c.FakeTTL || int(binary.BigEndian.Uint16(fake[4:6])) != len(fake)-ipv6HeaderLen {
		t.Fatalf("fake IPv6 header: hop limit %d", fake[7])
	}
	if tcpChecksum(fake[8:24], fake[24:40], fake[ipv6HeaderLen:]) != 0 {
		t.Fatal("fake TCP checksum does not verify")
	}
	if got := sniOf(fake[ipv6HeaderLen+20:]); got != config.Default.FakeSNI {
		t.Fatalf("fake server name %q, want %q", got, config.Default.FakeSNI)
	}
}

func TestFakePacketWithSplittingOff(t *testing.T) {
	hello := captureClientHello(t, realName)
	pkt := buildIPv4TCP(5, 443, hello)
	raw := &captureSender{}
	c := fakeConfig()
	c.TcpSplit = false

	verdict, data := processPacket(pkt, raw, &c)
	if verdict != NF_ACCEPT || data == nil || data[8] != c.TargetTTL || !bytes.Equal(data[40:], hello) {
		t.Fatal("the real hello must go out whole, with its TTL fixed")
	}
	if len(raw.v4) != 1 || raw.v4[0][8] != c.FakeTTL {
		t.Fatalf("sent %d packets, want only the fake", len(raw.v4))
	}
}

func TestFakePacketForHTTPRequest(t *testing.T) {
	pkt := buildIPv4TCP(5, 80, []byte("GET / HTTP/1.1\r\nHost: "+realName+"\r\n\r\n"))
	raw := &captureSender{}
	c := fakeConfig()
	c.TcpSplit = false

	processPacket(pkt, raw, &c)
	if len(raw.v4) != 1 {
		t.Fatalf("sent %d packets, want the fake", len(raw.v4))
	}
	body := raw.v4[0][40:]
	if !isHTTPRequest(body) || !bytes.Contains(body, []byte("Host: "+config.Default.FakeSNI+"\r\n")) {
		t.Fatalf("fake HTTP request: %q", body)
	}
}

func TestNoFakePacketWhenOffOrNotAWebHandshake(t *testing.T) {
	on := fakeConfig()
	off := config.Default
	for name, tc := range map[string]struct {
		c   config.Config
		pkt []byte
	}{
		"setting off":  {off, buildIPv4TCP(5, 443, captureClientHello(t, realName))},
		"not web port": {on, buildIPv4TCP(5, 6881, captureClientHello(t, realName))},
		"not a hello":  {on, buildIPv4TCP(5, 443, []byte("application data"))},
	} {
		raw := &captureSender{}
		tc.c.TcpSplit = false
		processPacket(tc.pkt, raw, &tc.c)
		if len(raw.v4) != 0 {
			t.Errorf("%s: sent %d packets", name, len(raw.v4))
		}
	}
}

func TestFakePacketNamesTheConfiguredHost(t *testing.T) {
	// The longest names the setting allows must still fit one packet.
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 57) + ".com"
	for _, host := range []string{"cdn.example.org", longest} {
		c := fakeConfig()
		c.TcpSplit, c.FakeSNI = false, host

		tls := &captureSender{}
		processPacket(buildIPv4TCP(5, 443, captureClientHello(t, realName)), tls, &c)
		if len(tls.v4) != 1 || sniOf(tls.v4[0][40:]) != host || len(tls.v4[0]) > 1280-40 {
			t.Fatalf("TLS decoy for %q", host)
		}

		web := &captureSender{}
		processPacket(buildIPv4TCP(5, 80, []byte("GET / HTTP/1.1\r\nHost: "+realName+"\r\n\r\n")), web, &c)
		if len(web.v4) != 1 || !bytes.Contains(web.v4[0], []byte("Host: "+host+"\r\n")) {
			t.Fatalf("HTTP decoy for %q", host)
		}
	}
}

// decoy runs one hello through the packet path with the given fooling and
// returns the real packet and the decoy (nil if none was sent).
func decoy(t *testing.T, fooling string, tcpOptionWords int) (sent, fake []byte) {
	t.Helper()
	c := fakeConfig()
	c.TcpSplit, c.FakeFooling = false, fooling
	hello := captureClientHello(t, realName)
	sent = buildIPv4TCP(5+tcpOptionWords, 443, hello)
	binary.BigEndian.PutUint32(sent[24:28], 100000) // sequence number
	raw := &captureSender{}
	processPacket(append([]byte(nil), sent...), raw, &c)
	if len(raw.v4) == 0 {
		return sent, nil
	}
	return sent, raw.v4[0]
}

func TestDecoyFooling(t *testing.T) {
	verifies := func(p []byte) bool { return tcpChecksum(p[12:16], p[16:20], p[20:]) == 0 }
	seqOf := func(p []byte) uint32 { return binary.BigEndian.Uint32(p[24:28]) }
	target, short := config.Default.TargetTTL, fakeConfig().FakeTTL

	_, f := decoy(t, "ttl", 0)
	if f[8] != short || seqOf(f) != 100000 || !verifies(f) || f[32]>>4 != 5 {
		t.Errorf("ttl: TTL %d seq %d", f[8], seqOf(f))
	}
	_, f = decoy(t, "badseq", 0)
	if f[8] != target || seqOf(f) != 100000-10000 || !verifies(f) {
		t.Errorf("badseq: TTL %d seq %d", f[8], seqOf(f))
	}
	_, f = decoy(t, "badsum", 0)
	if f[8] != target || seqOf(f) != 100000 || verifies(f) || calcChecksum(f[:20]) != 0 {
		t.Errorf("badsum: TTL %d, TCP checksum verifies=%v", f[8], verifies(f))
	}
	_, f = decoy(t, "md5sig", 0)
	if f[8] != target || f[32]>>4 != 10 || f[40] != 19 || f[41] != 18 || f[58] != 1 || f[59] != 1 || !verifies(f) {
		t.Errorf("md5sig: TTL %d, header % x", f[8], f[20:60])
	}
	if sniOf(f[60:]) != config.Default.FakeSNI || int(binary.BigEndian.Uint16(f[2:4])) != len(f) {
		t.Error("md5sig: decoy payload or length wrong")
	}
	_, f = decoy(t, "ttl,md5sig", 0)
	if f[8] != short || f[32]>>4 != 10 {
		t.Errorf("ttl,md5sig: TTL %d, offset %d", f[8], f[32]>>4)
	}
}

// With no room for the MD5 option the decoy would reach the server as real
// data, so none is sent.
func TestNoDecoyWhenTheMD5OptionDoesNotFit(t *testing.T) {
	if _, f := decoy(t, "md5sig", 6); f != nil {
		t.Fatal("decoy sent without the option that protects it")
	}
	if _, f := decoy(t, "md5sig", 5); f == nil || f[32]>>4 != 15 {
		t.Fatal("a 60-byte TCP header is still allowed")
	}
}
