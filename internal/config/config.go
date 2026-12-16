//go:build linux

// Package config holds the module's settings: config.conf, validation and the
// live snapshot.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/maozdemir/GKI-Tether-Shield/internal/logging"
	"github.com/maozdemir/GKI-Tether-Shield/internal/module"
)

// Ports the daemon serves on (loopback API, redirected DNS).
const (
	WebPort = 64640
	DNSPort = 53545
)

// NumQueues must match the --queue-balance range in service.sh. Each queue
// gets its own netlink socket and goroutine, so packet processing scales
// across CPU cores; flow hashing keeps a flow on one queue, preserving order.
const NumQueues = 4

// maxFakeTTL bounds FAKE_TTL: a decoy must die in the carrier's network, so
// a larger value would only let it reach the server.
const maxFakeTTL = 32

// TTL engines: the eBPF engine rewrites TTL / hop limit in the kernel (tc
// egress); NFQUEUE copies each packet to this daemon. eBPF falls back to
// NFQUEUE whenever it can't load or attach.
const (
	TTLEngineNFQueue = "nfqueue"
	TTLEngineEBPF    = "ebpf"
)

// ParseTTLEngine accepts nfqueue or ebpf (case-insensitive).
func ParseTTLEngine(v string) (string, bool) {
	switch e := strings.ToLower(strings.TrimSpace(v)); e {
	case TTLEngineNFQueue, TTLEngineEBPF:
		return e, true
	}
	return "", false
}

// Where to split the first data segment of a web connection so that SNI-
// or Host-based DPI never sees the full server name in one packet.
const (
	SplitModeAuto   = "auto"   // inside the TLS SNI / HTTP Host name; fixed position if not found
	SplitModeFixed  = "fixed"  // always at SPLIT_POS bytes
	SplitModeCustom = "custom" // at the SPLIT_CUTS markers
)

// Config is the content of config.conf.
type Config struct {
	QueueNum          uint16 `json:"QUEUE_NUM"`
	TargetTTL         uint8  `json:"TARGET_TTL"`
	TtlEngine         string `json:"TTL_ENGINE"`
	TcpSplit          bool   `json:"TCP_SPLIT"`
	SplitPos          int    `json:"SPLIT_POS"`
	SplitMode         string `json:"SPLIT_MODE"`
	SplitCuts         string `json:"SPLIT_CUTS"`
	SplitDisorder     bool   `json:"SPLIT_DISORDER"`
	SplitExcludeApps  string `json:"SPLIT_EXCLUDE_APPS"`
	BlockQUIC         bool   `json:"BLOCK_QUIC"`
	FakePacket        bool   `json:"FAKE_PACKET"`
	FakeTTL           uint8  `json:"FAKE_TTL"`
	FakeSNI           string `json:"FAKE_SNI"`
	FakeFooling       string `json:"FAKE_FOOLING"`
	BufferbloatQoS    bool   `json:"BUFFERBLOAT_QOS"`
	WifiPowerSaveLock bool   `json:"WIFI_POWER_SAVE_LOCK"`
	TcpLowLatency     bool   `json:"TCP_LOW_LATENCY"`
	DohEnabled        bool   `json:"DOH_ENABLED"`
	DohLocal          bool   `json:"DOH_LOCAL"`
	DohProvider       string `json:"DOH_PROVIDER"`
}

// Default is what a missing or invalid setting falls back to.
var Default = Config{
	QueueNum:          6464,
	TargetTTL:         64,
	TtlEngine:         TTLEngineNFQueue,
	TcpSplit:          true,
	SplitPos:          2,
	SplitMode:         SplitModeAuto,
	SplitCuts:         "1,midsni",
	SplitDisorder:     false,
	SplitExcludeApps:  DefaultSplitExcludeApps,
	BlockQUIC:         false,
	FakePacket:        false,
	FakeTTL:           2,
	FakeSNI:           "www.google.com",
	FakeFooling:       FoolTTL + "," + FoolMD5Sig,
	BufferbloatQoS:    true,
	WifiPowerSaveLock: true,
	TcpLowLatency:     true,
	DohEnabled:        true,
	DohLocal:          false,
	DohProvider:       "cloudflare",
}

// The active config is an immutable snapshot: readers (packet workers, DNS,
// web UI) take one consistent snapshot per use, writers publish a new one.
var currentCfg atomic.Pointer[Config]

// WriteMu serializes read-modify-write updates (web API, SIGHUP reload)
// so concurrent writers cannot lose each other's changes.
var WriteMu sync.Mutex

func init() {
	Set(Default)
}

// Snapshot returns the active config. Callers must not modify it.
func Snapshot() *Config {
	return currentCfg.Load()
}

// Set publishes a new active config.
func Set(c Config) {
	currentCfg.Store(&c)
}

func parseBool(v string) bool {
	return v == "1" || strings.EqualFold(v, "true")
}

// Parse returns base with the valid KEY=VALUE lines from r applied.
// Invalid or out-of-range values keep the base value.
func Parse(base Config, r io.Reader) Config {
	c := base
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		applyConfigValue(&c, strings.TrimSpace(k), strings.TrimSpace(v))
	}
	return c
}

func applyConfigValue(c *Config, k, v string) {
	switch k {
	case "TARGET_TTL":
		if val, err := strconv.Atoi(v); err == nil && val > 0 && val <= 255 {
			c.TargetTTL = uint8(val)
		}
	case "TTL_ENGINE":
		if e, ok := ParseTTLEngine(v); ok {
			c.TtlEngine = e
		}
	case "TCP_SPLIT":
		c.TcpSplit = parseBool(v)
	case "BLOCK_QUIC":
		c.BlockQUIC = parseBool(v)
	case "FAKE_PACKET":
		c.FakePacket = parseBool(v)
	case "FAKE_TTL":
		if val, err := strconv.Atoi(v); err == nil && val > 0 && val <= maxFakeTTL {
			c.FakeTTL = uint8(val)
		}
	case "FAKE_SNI":
		if host, ok := parseHostName(v); ok {
			c.FakeSNI = host
		}
	case "SPLIT_CUTS":
		if cuts, err := normalizeCuts(v); err == nil {
			c.SplitCuts = cuts
		}
	case "SPLIT_DISORDER":
		c.SplitDisorder = parseBool(v)
	case "SPLIT_EXCLUDE_APPS":
		if apps, err := normalizeApps(v); err == nil {
			c.SplitExcludeApps = apps
		}
	case "FAKE_FOOLING":
		if fooling, err := normalizeFooling(v); err == nil {
			c.FakeFooling = fooling
		}
	case "SPLIT_MODE":
		if mode, ok := ParseSplitMode(v); ok {
			c.SplitMode = mode
		}
	case "SPLIT_POS":
		if val, err := strconv.Atoi(v); err == nil && val > 0 && val < 100 {
			c.SplitPos = val
		}
	case "BUFFERBLOAT_QOS":
		c.BufferbloatQoS = parseBool(v)
	case "WIFI_POWER_SAVE_LOCK":
		c.WifiPowerSaveLock = parseBool(v)
	case "TCP_LOW_LATENCY":
		c.TcpLowLatency = parseBool(v)
	case "DOH_ENABLED":
		c.DohEnabled = parseBool(v)
	case "DOH_LOCAL":
		c.DohLocal = parseBool(v)
	case "DOH_PROVIDER":
		if _, ok := LookupDoHProvider(v); ok {
			c.DohProvider = strings.ToLower(v)
		}
	case "QUEUE_NUM":
		if val, err := strconv.Atoi(v); err == nil && val > 0 && val <= 65535-NumQueues {
			c.QueueNum = uint16(val)
		}
	}
}

// ParseSplitMode accepts "auto", "fixed" or "custom" (case-insensitive).
func ParseSplitMode(v string) (string, bool) {
	switch mode := strings.ToLower(strings.TrimSpace(v)); mode {
	case SplitModeAuto, SplitModeFixed, SplitModeCustom:
		return mode, true
	}
	return "", false
}

// LoadFile returns base overlaid with the file's settings; a missing
// or unreadable file yields base unchanged.
func LoadFile(path string, base Config) Config {
	f, err := os.Open(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logging.Logf("read config %s: %v", path, err)
		}
		return base
	}
	defer f.Close()
	return Parse(base, f)
}

// SaveFile writes the config atomically (temp file + rename) so a
// crash mid-write never leaves an empty or truncated config behind.
func SaveFile(path string, c Config) error {
	content := fmt.Sprintf(`# GKI Hotspot Shield Configuration
TARGET_TTL=%d
TTL_ENGINE=%s
TCP_SPLIT=%t
SPLIT_POS=%d
SPLIT_MODE=%s
SPLIT_CUTS=%s
SPLIT_DISORDER=%t
SPLIT_EXCLUDE_APPS=%s
BLOCK_QUIC=%t
FAKE_PACKET=%t
FAKE_TTL=%d
FAKE_SNI=%s
FAKE_FOOLING=%s
BUFFERBLOAT_QOS=%t
WIFI_POWER_SAVE_LOCK=%t
TCP_LOW_LATENCY=%t
DOH_ENABLED=%t
DOH_LOCAL=%t
DOH_PROVIDER=%s
QUEUE_NUM=%d
`, c.TargetTTL, c.TtlEngine, c.TcpSplit, c.SplitPos, c.SplitMode, c.SplitCuts, c.SplitDisorder, c.SplitExcludeApps, c.BlockQUIC, c.FakePacket, c.FakeTTL, c.FakeSNI, c.FakeFooling, c.BufferbloatQoS, c.WifiPowerSaveLock, c.TcpLowLatency, c.DohEnabled, c.DohLocal, c.DohProvider, c.QueueNum)

	return module.WriteFileAtomic(path, []byte(content), 0o644)
}

// hostLabel is one dot-separated part of a host name.
var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// parseHostName accepts a DNS name with at least one dot, lower-cased. It is
// strict because the name is written to config.conf and into an HTTP header.
func parseHostName(v string) (string, bool) {
	host := strings.ToLower(strings.TrimSpace(v))
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return "", false
		}
	}
	// A numeric last part means an IP address, not a name.
	if _, err := strconv.Atoi(labels[len(labels)-1]); err == nil {
		return "", false
	}
	return host, true
}
