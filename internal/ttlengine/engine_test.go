//go:build linux

package ttlengine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
	"github.com/maozdemir/GKI-Tether-Shield/internal/netif"
	"github.com/maozdemir/GKI-Tether-Shield/internal/netif/netiftest"
)

func TestTTLEngineManagerIsInertUntilStarted(t *testing.T) {
	m := &Engine{active: config.TTLEngineNFQueue}
	m.Apply(config.Config{TtlEngine: config.TTLEngineEBPF, TargetTTL: 64})
	if engine, _, _ := m.Stats(); engine != config.TTLEngineNFQueue || m.progs != nil {
		t.Fatal("manager acted before start (tests and the CLI must never load BPF)")
	}
}

func useTempEngineStatus(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ttl_engine")
	orig, origHandover := ttlEngineStatusPath, ttlEngineHandover
	ttlEngineStatusPath = func() string { return path }
	ttlEngineHandover = 200 * time.Millisecond
	t.Cleanup(func() { ttlEngineStatusPath, ttlEngineHandover = orig, origHandover })
	return path
}

func readStatus(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("status file: %v", err)
	}
	return strings.TrimSpace(string(b))
}

func TestTTLEngineSwitchesAndHandsOver(t *testing.T) {
	netiftest.InNewNetns(t)
	tx, _ := netiftest.AddVeth(t)
	loadTestPrograms(t, 64) // skips when BPF is unavailable
	status := useTempEngineStatus(t)

	m := &Engine{active: config.TTLEngineNFQueue}
	t.Cleanup(m.Shutdown)
	m.Start(config.Config{TtlEngine: config.TTLEngineEBPF, TargetTTL: 64})
	if got := readStatus(t, status); got != config.TTLEngineEBPF {
		t.Fatalf("status = %q, want ebpf", got)
	}
	if !hasTTLFilter(netiftest.Netns(t), tx, nil) {
		t.Fatal("eBPF engine active but not attached")
	}

	// Switching to NFQUEUE reports it at once but keeps the program attached
	// until service.sh has restored the queue rules.
	m.Apply(config.Config{TtlEngine: config.TTLEngineNFQueue, TargetTTL: 64})
	if got := readStatus(t, status); got != config.TTLEngineNFQueue {
		t.Fatalf("status = %q, want nfqueue", got)
	}
	if !hasTTLFilter(netiftest.Netns(t), tx, nil) {
		t.Fatal("detached before the NFQUEUE rules could be restored")
	}
	deadline := time.Now().Add(3 * time.Second)
	for hasTTLFilter(netiftest.Netns(t), tx, nil) {
		if time.Now().After(deadline) {
			t.Fatal("still attached after the handover")
		}
		time.Sleep(50 * time.Millisecond)
	}

	m.Shutdown()
	if _, err := os.Stat(status); !os.IsNotExist(err) {
		t.Fatal("status file left behind after shutdown")
	}
}

func TestTTLEngineStartClearsFiltersFromEarlierDaemon(t *testing.T) {
	netiftest.InNewNetns(t)
	tx, _ := netiftest.AddVeth(t)
	old := loadTestPrograms(t, 64)
	if err := newTCAttacher(old, netiftest.Netns(t)).sync(); err != nil {
		t.Fatal(err)
	}
	useTempEngineStatus(t)

	m := &Engine{active: config.TTLEngineNFQueue}
	t.Cleanup(m.Shutdown)
	m.Start(config.Config{TtlEngine: config.TTLEngineNFQueue, TargetTTL: 64})
	if hasTTLFilter(netiftest.Netns(t), tx, nil) {
		t.Fatal("a filter left by an earlier eBPF daemon kept running in NFQUEUE mode")
	}
}

// The daemon's injected packets (decoys with a short TTL among them) carry
// its mark and keep the TTL it gave them.
func TestTTLEngineLeavesInjectedPacketsAlone(t *testing.T) {
	netiftest.InNewNetns(t)
	tx, rx := netiftest.AddVeth(t)
	loadTestPrograms(t, 64) // skips when BPF is unavailable
	useTempEngineStatus(t)
	recv := netiftest.PacketSocket(t, rx.Attrs().Index, unix.SOCK_RAW, unix.ETH_P_ALL)
	send := netiftest.PacketSocket(t, tx.Attrs().Index, unix.SOCK_RAW, unix.ETH_P_ALL)

	m := &Engine{active: config.TTLEngineNFQueue}
	t.Cleanup(m.Shutdown)
	m.Start(config.Config{TtlEngine: config.TTLEngineEBPF, TargetTTL: 64})

	for _, tc := range []struct {
		mark uint32
		want uint8
	}{
		{netif.InjectMark, 3},
		{netif.InjectMark | 0x30064, 3}, // Android's routing bits added
		{0, 64},
		{0xdeadc1a7, 64}, // Android's CLAT mark, which also has bit 30 set
	} {
		if err := unix.SetsockoptInt(send, unix.SOL_SOCKET, unix.SO_MARK, int(int32(tc.mark))); err != nil {
			t.Fatal(err)
		}
		p := netif.ProbeIPv4(3, 5, testSrc4)
		copy(p[len(p)-4:], netiftest.Marker)
		if _, err := unix.Write(send, netif.EthFrame(0x0800, p)); err != nil {
			t.Fatal(err)
		}
		if got := netiftest.ReadMatching(t, recv, netiftest.Marker)[netif.EthHeaderLen+8]; got != tc.want {
			t.Errorf("mark %#x: TTL %d, want %d", tc.mark, got, tc.want)
		}
	}
}
