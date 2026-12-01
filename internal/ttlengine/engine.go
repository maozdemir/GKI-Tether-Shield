//go:build linux

package ttlengine

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
	"github.com/maozdemir/GKI-Tether-Shield/internal/logging"
	"github.com/maozdemir/GKI-Tether-Shield/internal/module"
	"github.com/maozdemir/GKI-Tether-Shield/internal/netif"
)

// ttlEngineHandover is how long the eBPF program stays attached after
// switching to NFQUEUE: service.sh restores the iptables queue rules within
// one loop (LOOP_INTERVAL, 10s), so TTL fixing never pauses in between.
var ttlEngineHandover = 25 * time.Second

// Engine runs the configured TTL engine. The eBPF engine falls back
// to NFQUEUE (whose iptables rules service.sh keeps until the status file
// says eBPF is active) whenever it can't load or attach.
type Engine struct {
	mu      sync.Mutex
	enabled bool // set by main; tests and the CLI leave it off
	net     *netif.Netns
	progs   *ttlProgSet
	att     *tcAttacher
	active  string
	lastErr string
	detach  *time.Timer
	// Counts from earlier eBPF sessions, so totals survive a detach.
	base Counters
}

var Default = &Engine{active: config.TTLEngineNFQueue}

// ttlEngineStatusPath is read by service.sh to decide whether the iptables
// TTL queue rules are needed.
var ttlEngineStatusPath = func() string {
	return filepath.Join(module.Dir(), "ttl_engine")
}

// Start enables the manager and applies c.
func (m *Engine) Start(c config.Config) {
	n, err := netif.Current()
	if err != nil {
		logging.Logf("eBPF TTL engine unavailable: %v", err)
		return
	}
	m.mu.Lock()
	m.enabled = true
	m.net = n
	m.mu.Unlock()
	if c.TtlEngine != config.TTLEngineEBPF {
		removeTTLFilters(n)
	}
	m.Apply(c)
}

// Apply switches to the engine c asks for and updates the eBPF target TTL.
func (m *Engine) Apply(c config.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		return
	}
	if m.progs != nil {
		if err := m.progs.configure(c); err != nil {
			logging.Logf("eBPF: %v", err)
		}
	}
	if c.TtlEngine != config.TTLEngineEBPF {
		// Report NFQUEUE first so service.sh restores the queue rules, and
		// detach only once it has.
		m.setActive(config.TTLEngineNFQueue)
		m.lastErr = ""
		if m.progs != nil && m.detach == nil {
			m.detach = time.AfterFunc(ttlEngineHandover, m.detachIfNFQueue)
		}
		return
	}
	m.cancelDetach()
	if m.progs == nil {
		if err := m.startEBPF(c); err != nil {
			m.lastErr = err.Error()
			logging.Logf("eBPF TTL engine unavailable, using NFQUEUE: %v", err)
			m.setActive(config.TTLEngineNFQueue)
			return
		}
		logging.Logf("eBPF TTL engine active (target %d)", c.TargetTTL)
	}
	m.lastErr = ""
	m.setActive(config.TTLEngineEBPF)
}

func (m *Engine) startEBPF(c config.Config) error {
	progs, err := loadTTLPrograms(c.TargetTTL)
	if err != nil {
		return err
	}
	// Before attaching, so no decoy is ever rewritten.
	if err := progs.configure(c); err != nil {
		progs.Close()
		return err
	}
	att := newTCAttacher(progs, m.net)
	if err := att.start(); err != nil {
		att.close()
		progs.Close()
		return err
	}
	m.progs, m.att = progs, att
	return nil
}

// stopEBPF detaches and unloads the program, keeping its counts. Callers
// hold m.mu.
func (m *Engine) stopEBPF() {
	if m.progs == nil {
		return
	}
	if c, err := m.progs.counters(); err == nil {
		m.base = m.base.add(c)
	}
	m.att.close()
	m.progs.Close()
	m.progs, m.att = nil, nil
	logging.Logf("eBPF TTL engine detached")
}

func (m *Engine) detachIfNFQueue() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.detach = nil
	if m.active == config.TTLEngineNFQueue {
		m.stopEBPF()
	}
}

func (m *Engine) cancelDetach() {
	if m.detach != nil {
		m.detach.Stop()
		m.detach = nil
	}
}

// setActive records the running engine and publishes it for service.sh.
func (m *Engine) setActive(engine string) {
	m.active = engine
	if err := module.WriteFileAtomic(ttlEngineStatusPath(), []byte(engine+"\n"), 0o644); err != nil {
		logging.Logf("write TTL engine status: %v", err)
	}
}

// Shutdown detaches the program and removes the status file, so service.sh
// goes back to the full NFQUEUE rules.
func (m *Engine) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		return
	}
	m.cancelDetach()
	m.stopEBPF()
	m.active = config.TTLEngineNFQueue
	_ = os.Remove(ttlEngineStatusPath())
	m.net.Close()
	m.net, m.enabled = nil, false
}

// Stats returns the running engine, the eBPF counts (including detached
// sessions) and the last eBPF failure, if any.
func (m *Engine) Stats() (engine string, counts Counters, lastErr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	counts = m.base
	if m.progs != nil {
		if c, err := m.progs.counters(); err == nil {
			counts = counts.add(c)
		}
	}
	return m.active, counts, m.lastErr
}

func (c Counters) add(o Counters) Counters {
	return Counters{
		IPv4Seen:      c.IPv4Seen + o.IPv4Seen,
		IPv6Seen:      c.IPv6Seen + o.IPv6Seen,
		IPv4Rewritten: c.IPv4Rewritten + o.IPv4Rewritten,
		IPv6Rewritten: c.IPv6Rewritten + o.IPv6Rewritten,
	}
}

// configure writes c's TTL settings into the programs' maps.
func (p *ttlProgSet) configure(c config.Config) error {
	fake := uint8(0)
	if c.FakeActive() {
		fake = c.FakeTTL
	}
	return errors.Join(p.setTarget(c.TargetTTL), p.setFake(fake))
}
