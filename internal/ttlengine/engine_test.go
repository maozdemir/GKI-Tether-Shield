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

func TestTTLEngineFollowsFakePacketSetting(t *testing.T) {
	netiftest.InNewNetns(t)
	tx, rx := netiftest.AddVeth(t)
	loadTestPrograms(t, 64) // skips when BPF is unavailable
	useTempEngineStatus(t)
	recv := netiftest.PacketSocket(t, rx.Attrs().Index, unix.SOCK_RAW, unix.ETH_P_ALL)
	send := netiftest.PacketSocket(t, tx.Attrs().Index, unix.SOCK_RAW, unix.ETH_P_ALL)
	arrivingTTL := func() uint8 {
		p := tcpProbe4(3)
		copy(p[len(p)-4:], netiftest.Marker)
		if _, err := unix.Write(send, netif.EthFrame(0x0800, p)); err != nil {
			t.Fatal(err)
		}
		return netiftest.ReadMatching(t, recv, netiftest.Marker)[netif.EthHeaderLen+8]
	}

	c := config.Config{TtlEngine: config.TTLEngineEBPF, TargetTTL: 64, FakePacket: true, FakeTTL: 3}
	m := &Engine{active: config.TTLEngineNFQueue}
	t.Cleanup(m.Shutdown)
	m.Start(c)
	if got := arrivingTTL(); got != 3 {
		t.Fatalf("fake packet arrived with TTL %d, want 3", got)
	}
	c.FakePacket = false
	m.Apply(c)
	if got := arrivingTTL(); got != 64 {
		t.Fatalf("with fake packets off TTL = %d, want 64", got)
	}
}
