//go:build linux

package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// withConfig installs a modified copy of the current config for one test.
func withConfig(t *testing.T, modify func(*Config)) {
	t.Helper()
	original := *Snapshot()
	next := original
	modify(&next)
	Set(next)
	t.Cleanup(func() { Set(original) })
}

func TestParseConfigAppliesValidValuesOnly(t *testing.T) {
	in := strings.Join([]string{
		"# comment",
		"TARGET_TTL=65",
		"TCP_SPLIT=false",
		"SPLIT_POS=500", // out of range: keep default
		"DOH_PROVIDER=Quad9",
		"DOH_ENABLED=1",
		"QUEUE_NUM=65535", // would overflow the queue range: keep default
		"garbage line",
	}, "\n")

	got := Parse(Default, strings.NewReader(in))

	if got.TargetTTL != 65 || got.TcpSplit || got.SplitPos != Default.SplitPos ||
		got.DohProvider != "quad9" || !got.DohEnabled || got.QueueNum != Default.QueueNum {
		t.Fatalf("unexpected config: %+v", got)
	}
	if Default.TargetTTL != 64 {
		t.Fatal("parseConfig must not mutate its base")
	}
}

func TestLoadConfigFileMissingReturnsBase(t *testing.T) {
	got := LoadFile(filepath.Join(t.TempDir(), "missing.conf"), Default)
	if got != Default {
		t.Fatalf("missing file should yield the base config, got %+v", got)
	}
}

func TestLoadConfigFileIgnoresUnknownProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := os.WriteFile(path, []byte("DOH_PROVIDER=evil.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadFile(path, Default); got.DohProvider != "cloudflare" {
		t.Fatalf("unknown provider was loaded: %q", got.DohProvider)
	}
}

// Run under -race (CI does): readers and writers must not race.
func TestConfigConcurrentAccess(t *testing.T) {
	original := *Snapshot()
	defer Set(original)

	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 1000 {
				c := *Snapshot()
				c.TargetTTL = uint8(60 + i)
				c.DohProvider = "quad9"
				Set(c)
			}
		}()
		go func() {
			defer wg.Done()
			for range 1000 {
				c := Snapshot()
				_ = c.TargetTTL
				_ = c.DohProvider
			}
		}()
	}
	wg.Wait()
}

func TestSplitModeParsingAndUpdates(t *testing.T) {
	if got := Parse(Default, strings.NewReader("SPLIT_MODE=FIXED\n")); got.SplitMode != SplitModeFixed {
		t.Fatalf("SPLIT_MODE=FIXED -> %q", got.SplitMode)
	}
	if got := Parse(Default, strings.NewReader("SPLIT_MODE=sideways\n")); got.SplitMode != SplitModeAuto {
		t.Fatalf("invalid SPLIT_MODE must keep the default, got %q", got.SplitMode)
	}
	if _, err := ApplyUpdate(Default, map[string]any{"SPLIT_MODE": "sideways"}); err == nil {
		t.Fatal("invalid SPLIT_MODE must be rejected by the API")
	}
	next, err := ApplyUpdate(Default, map[string]any{"SPLIT_MODE": "fixed"})
	if err != nil || next.SplitMode != SplitModeFixed {
		t.Fatalf("SPLIT_MODE update: %+v, %v", next, err)
	}
}

func TestBlockQUICSetting(t *testing.T) {
	if Default.BlockQUIC {
		t.Fatal("BLOCK_QUIC defaults to off")
	}
	if got := Parse(Default, strings.NewReader("BLOCK_QUIC=1\n")); !got.BlockQUIC {
		t.Fatal("BLOCK_QUIC=1 must enable it")
	}
	next, err := ApplyUpdate(Default, map[string]any{"BLOCK_QUIC": "1"})
	if err != nil || !next.BlockQUIC {
		t.Fatalf("API update: %+v, %v", next, err)
	}
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	if got := LoadFile(path, Default); !got.BlockQUIC {
		t.Fatal("BLOCK_QUIC must round-trip through config.conf")
	}
}

func TestTTLEngineSetting(t *testing.T) {
	if Default.TtlEngine != TTLEngineNFQueue {
		t.Fatalf("TTL_ENGINE defaults to %q, want nfqueue until proven on devices", Default.TtlEngine)
	}
	for in, want := range map[string]string{"ebpf": "ebpf", " eBPF ": "ebpf", "NFQUEUE": "nfqueue", "auto": "nfqueue", "": "nfqueue"} {
		if got := Parse(Default, strings.NewReader("TTL_ENGINE="+in+"\n")).TtlEngine; got != want {
			t.Errorf("TTL_ENGINE=%q -> %q, want %q", in, got, want)
		}
	}
	next, err := ApplyUpdate(Default, map[string]any{"TTL_ENGINE": "ebpf"})
	if err != nil || next.TtlEngine != TTLEngineEBPF {
		t.Fatalf("API update: %+v, %v", next, err)
	}
	if _, err := ApplyUpdate(Default, map[string]any{"TTL_ENGINE": "kernel"}); err == nil {
		t.Fatal("unknown TTL_ENGINE must be rejected")
	}
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	if got := LoadFile(path, Default); got.TtlEngine != TTLEngineEBPF {
		t.Fatal("TTL_ENGINE must round-trip through config.conf")
	}
}

func TestApplyConfigUpdate(t *testing.T) {
	base := Config{TargetTTL: 64, SplitPos: 2, DohProvider: "cloudflare"}

	got, err := ApplyUpdate(base, map[string]any{
		"TARGET_TTL": float64(65), "TCP_SPLIT": "1", "DOH_PROVIDER": "Quad9",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.TargetTTL != 65 || !got.TcpSplit || got.DohProvider != "quad9" {
		t.Fatalf("update not applied: %+v", got)
	}
	if base.TargetTTL != 64 || base.DohProvider != "cloudflare" {
		t.Fatal("applyConfigUpdate must not mutate its input")
	}

	for _, bad := range []string{"cloudflare\nQUEUE_NUM=1", "evil.example", ""} {
		if _, err := ApplyUpdate(base, map[string]any{"DOH_PROVIDER": bad}); err == nil {
			t.Fatalf("DOH_PROVIDER %q must be rejected", bad)
		}
	}
}

func TestLookupDoHProvider(t *testing.T) {
	for _, name := range []string{"cloudflare", "quad9", "google", "adguard", "Cloudflare"} {
		p, ok := LookupDoHProvider(name)
		if !ok {
			t.Fatalf("provider %q should be known", name)
		}
		if !strings.HasPrefix(p.URL, "https://"+p.Host+"/") {
			t.Fatalf("provider %q url %q must use its TLS hostname %q", name, p.URL, p.Host)
		}
	}
	for _, name := range []string{"", "evil.example", "cloudflare\nQUEUE_NUM=1"} {
		if _, ok := LookupDoHProvider(name); ok {
			t.Fatalf("provider %q must be rejected", name)
		}
	}
}

func TestFakePacketSettings(t *testing.T) {
	if Default.FakePacket || Default.FakeTTL != 2 {
		t.Fatalf("fake packets default to off with TTL 2, got %v / %d", Default.FakePacket, Default.FakeTTL)
	}
	got := Parse(Default, strings.NewReader("FAKE_PACKET=1\nFAKE_TTL=5\n"))
	if !got.FakePacket || got.FakeTTL != 5 {
		t.Fatalf("parsed %v / %d", got.FakePacket, got.FakeTTL)
	}
	for _, bad := range []string{"0", "33", "-1", "two"} {
		if got := Parse(Default, strings.NewReader("FAKE_TTL="+bad+"\n")); got.FakeTTL != 2 {
			t.Errorf("FAKE_TTL=%q -> %d, want the default", bad, got.FakeTTL)
		}
	}
	next, err := ApplyUpdate(Default, map[string]any{"FAKE_PACKET": "1", "FAKE_TTL": float64(4)})
	if err != nil || !next.FakePacket || next.FakeTTL != 4 {
		t.Fatalf("API update: %+v, %v", next, err)
	}
	if ignored, _ := ApplyUpdate(next, map[string]any{"FAKE_TTL": float64(64)}); ignored.FakeTTL != 4 {
		t.Fatalf("out-of-range FAKE_TTL applied: %d", ignored.FakeTTL)
	}
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	if got := LoadFile(path, Default); !got.FakePacket || got.FakeTTL != 4 {
		t.Fatalf("round trip through config.conf: %v / %d", got.FakePacket, got.FakeTTL)
	}
}

func TestFakeSNISetting(t *testing.T) {
	if Default.FakeSNI != "www.google.com" {
		t.Fatalf("default decoy name %q", Default.FakeSNI)
	}
	if got := Parse(Default, strings.NewReader("FAKE_SNI= Www.Example-1.COM \n")); got.FakeSNI != "www.example-1.com" {
		t.Fatalf("parsed %q", got.FakeSNI)
	}
	next, err := ApplyUpdate(Default, map[string]any{"FAKE_SNI": "cdn.example.org"})
	if err != nil || next.FakeSNI != "cdn.example.org" {
		t.Fatalf("API update: %q, %v", next.FakeSNI, err)
	}
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	if got := LoadFile(path, Default); got.FakeSNI != "cdn.example.org" {
		t.Fatalf("round trip through config.conf: %q", got.FakeSNI)
	}
}

func TestSplitExcludeAppsSetting(t *testing.T) {
	if Default.SplitExcludeApps != "com.pozitron.iscep" {
		t.Fatalf("default excluded apps %q", Default.SplitExcludeApps)
	}
	if got := Parse(Default, strings.NewReader("SPLIT_EXCLUDE_APPS= com.a.b , com.c.d,com.a.b\n")); got.SplitExcludeApps != "com.a.b,com.c.d" {
		t.Fatalf("parsed %q", got.SplitExcludeApps)
	}
	if got := Parse(Default, strings.NewReader("SPLIT_EXCLUDE_APPS=\n")); got.SplitExcludeApps != "" {
		t.Fatalf("an empty list must split every app, got %q", got.SplitExcludeApps)
	}
	for _, bad := range []string{"iscep", "com.a.b;reboot", "com.a.b $(id)", "1com.a", "com..a"} {
		if got := Parse(Default, strings.NewReader("SPLIT_EXCLUDE_APPS="+bad+"\n")); got.SplitExcludeApps != Default.SplitExcludeApps {
			t.Errorf("%q accepted as %q", bad, got.SplitExcludeApps)
		}
		if _, err := ApplyUpdate(Default, map[string]any{"SPLIT_EXCLUDE_APPS": bad}); err == nil {
			t.Errorf("API accepted %q", bad)
		}
	}
	next, err := ApplyUpdate(Default, map[string]any{"SPLIT_EXCLUDE_APPS": "com.pozitron.iscep, com.example.bank"})
	if err != nil || next.SplitExcludeApps != "com.pozitron.iscep,com.example.bank" {
		t.Fatalf("API update: %q, %v", next.SplitExcludeApps, err)
	}
	// An update that doesn't name the key (the WebUI form) keeps the list.
	if kept, _ := ApplyUpdate(next, map[string]any{"TCP_SPLIT": true}); kept.SplitExcludeApps != next.SplitExcludeApps {
		t.Fatalf("list lost on an unrelated update: %q", kept.SplitExcludeApps)
	}
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	if got := LoadFile(path, Default); got.SplitExcludeApps != next.SplitExcludeApps {
		t.Fatalf("round trip through config.conf: %q", got.SplitExcludeApps)
	}
}

// The name goes into config.conf and into an HTTP header, so anything that
// is not a plain host name is refused.
func TestFakeSNIRejectsWhatIsNotAHostName(t *testing.T) {
	label := strings.Repeat("a", 63)
	for _, bad := range []string{
		"", "nodots", "a..com", ".example.com", "example.com.", "-a.example.com", "a-.example.com",
		"exa mple.com", "example.com/path", "example.com:443", "https://example.com",
		"a.com\nTARGET_TTL=1", "a.com\r\nX-Evil: 1", "$(reboot).com", "bücher.de", "1.2.3.4",
		label + "a.com", strings.Repeat(label+".", 4) + "com",
	} {
		if _, err := ApplyUpdate(Default, map[string]any{"FAKE_SNI": bad}); err == nil {
			t.Errorf("API accepted %q", bad)
		}
		if !strings.ContainsAny(bad, "\r\n") {
			if got := Parse(Default, strings.NewReader("FAKE_SNI="+bad+"\n")); got.FakeSNI != Default.FakeSNI {
				t.Errorf("config.conf accepted %q as %q", bad, got.FakeSNI)
			}
		}
	}
	if _, err := ApplyUpdate(Default, map[string]any{"FAKE_SNI": 5.0}); err == nil {
		t.Error("API accepted a number")
	}
	if _, err := ApplyUpdate(Default, map[string]any{"FAKE_SNI": label + ".com"}); err != nil {
		t.Errorf("a 63-character label is valid: %v", err)
	}
}

func TestSplitCutsAndDisorderSettings(t *testing.T) {
	if Default.SplitCuts != "1,midsni" || Default.SplitDisorder {
		t.Fatalf("defaults: %q / %v", Default.SplitCuts, Default.SplitDisorder)
	}
	got := Parse(Default, strings.NewReader("SPLIT_MODE=custom\nSPLIT_CUTS= 2, MidSNI ,endsni-3\nSPLIT_DISORDER=1\n"))
	if got.SplitMode != SplitModeCustom || got.SplitCuts != "2,midsni,endsni-3" || !got.SplitDisorder {
		t.Fatalf("parsed %+v", got)
	}
	for _, bad := range []string{"", "0", "70000", "midsni+", "midsni+1000", "sni*2", "host", "1,,2", "1;2", "1,2,3,4,5,6,7,8,9"} {
		if _, err := ApplyUpdate(Default, map[string]any{"SPLIT_CUTS": bad}); err == nil {
			t.Errorf("API accepted cuts %q", bad)
		}
		if got := Parse(Default, strings.NewReader("SPLIT_CUTS="+bad+"\n")); got.SplitCuts != Default.SplitCuts {
			t.Errorf("config.conf accepted cuts %q", bad)
		}
	}
	if _, err := ApplyUpdate(Default, map[string]any{"SPLIT_CUTS": "1\nTARGET_TTL=1"}); err == nil {
		t.Error("API accepted a newline")
	}
	next, err := ApplyUpdate(Default, map[string]any{"SPLIT_MODE": "custom", "SPLIT_CUTS": "sni+1", "SPLIT_DISORDER": "1"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	if got := LoadFile(path, Default); got != next {
		t.Fatalf("round trip: %+v != %+v", got, next)
	}
}

func TestParseCuts(t *testing.T) {
	got, err := ParseCuts("7,sni,midsni+2,endsni-3")
	want := []Cut{{Offset: 7}, {Anchor: "sni"}, {Anchor: "midsni", Offset: 2}, {Anchor: "endsni", Offset: -3}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("ParseCuts = %+v, %v", got, err)
	}
}

func TestFakeFoolingSetting(t *testing.T) {
	if Default.FakeFooling != "ttl,md5sig" {
		t.Fatalf("default fooling %q", Default.FakeFooling)
	}
	for in, want := range map[string]string{"badseq": "badseq", " TTL, md5sig ": "ttl,md5sig", "badsum,badsum": "badsum"} {
		if got := Parse(Default, strings.NewReader("FAKE_FOOLING="+in+"\n")).FakeFooling; got != want {
			t.Errorf("FAKE_FOOLING=%q -> %q, want %q", in, got, want)
		}
		next, err := ApplyUpdate(Default, map[string]any{"FAKE_FOOLING": in})
		if err != nil || next.FakeFooling != want {
			t.Errorf("API %q -> %q, %v", in, next.FakeFooling, err)
		}
	}
	// A decoy that nothing stops from reaching the server breaks connections.
	for _, bad := range []string{"", "none", "ttl,", "badack", "ttl\nQUEUE_NUM=1"} {
		if _, err := ApplyUpdate(Default, map[string]any{"FAKE_FOOLING": bad}); err == nil {
			t.Errorf("API accepted %q", bad)
		}
	}
}

// The config.conf a fresh install ships must set every key to what the daemon
// would use on its own: starting from a zero Config catches missing keys.
func TestShippedConfigMatchesDefaults(t *testing.T) {
	if got := LoadFile("../../config.conf", Config{}); got != Default {
		t.Fatalf("config.conf:\n%+v\ndefaults:\n%+v", got, Default)
	}
}

func TestDohLocalSetting(t *testing.T) {
	if Default.DohLocal {
		t.Fatal("DOH_LOCAL must default to off")
	}
	if c := Parse(Default, strings.NewReader("DOH_LOCAL=1\n")); !c.DohLocal {
		t.Fatal("DOH_LOCAL=1 not parsed")
	}
	next, err := ApplyUpdate(Default, map[string]any{"DOH_LOCAL": "1"})
	if err != nil || !next.DohLocal {
		t.Fatalf("API update: %+v, %v", next.DohLocal, err)
	}
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	if got := LoadFile(path, Default); !got.DohLocal {
		t.Fatal("DOH_LOCAL lost in a save and load")
	}
}
