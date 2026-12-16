//go:build linux

package config

import (
	"fmt"
	"strings"
)

func parseBoolValue(v any) bool {
	return v == "1" || v == true || v == "true"
}

// ApplyUpdate returns a copy of base with the update applied. Numeric
// values out of range are ignored (as before); an unknown DoH provider rejects
// the whole update so arbitrary text can never reach the config file.
func ApplyUpdate(base Config, update map[string]any) (Config, error) {
	next := base
	if f, ok := update["TARGET_TTL"].(float64); ok && f > 0 && f <= 255 {
		next.TargetTTL = uint8(f)
	}
	if f, ok := update["SPLIT_POS"].(float64); ok && f > 0 && f < 100 {
		next.SplitPos = int(f)
	}
	if f, ok := update["FAKE_TTL"].(float64); ok && f >= 1 && f <= maxFakeTTL {
		next.FakeTTL = uint8(f)
	}
	if v, ok := update["FAKE_SNI"]; ok {
		s, _ := v.(string)
		host, valid := parseHostName(s)
		if !valid {
			return base, fmt.Errorf("FAKE_SNI must be a host name such as www.example.com, got %q", s)
		}
		next.FakeSNI = host
	}
	for key, f := range map[string]struct {
		field     *string
		normalize func(string) (string, error)
	}{
		"SPLIT_CUTS":         {&next.SplitCuts, normalizeCuts},
		"FAKE_FOOLING":       {&next.FakeFooling, normalizeFooling},
		"SPLIT_EXCLUDE_APPS": {&next.SplitExcludeApps, normalizeApps},
	} {
		if v, ok := update[key]; ok {
			s, _ := v.(string)
			value, err := f.normalize(s)
			if err != nil {
				return base, err
			}
			*f.field = value
		}
	}
	if v, ok := update["SPLIT_MODE"]; ok {
		s, _ := v.(string)
		mode, valid := ParseSplitMode(s)
		if !valid {
			return base, fmt.Errorf("SPLIT_MODE must be %q, %q or %q", SplitModeAuto, SplitModeFixed, SplitModeCustom)
		}
		next.SplitMode = mode
	}
	boolFields := map[string]*bool{
		"TCP_SPLIT":            &next.TcpSplit,
		"SPLIT_DISORDER":       &next.SplitDisorder,
		"BLOCK_QUIC":           &next.BlockQUIC,
		"FAKE_PACKET":          &next.FakePacket,
		"BUFFERBLOAT_QOS":      &next.BufferbloatQoS,
		"WIFI_POWER_SAVE_LOCK": &next.WifiPowerSaveLock,
		"TCP_LOW_LATENCY":      &next.TcpLowLatency,
		"DOH_ENABLED":          &next.DohEnabled,
		"DOH_LOCAL":            &next.DohLocal,
	}
	for key, field := range boolFields {
		if v, ok := update[key]; ok {
			*field = parseBoolValue(v)
		}
	}
	if v, ok := update["TTL_ENGINE"]; ok {
		s, _ := v.(string)
		engine, valid := ParseTTLEngine(s)
		if !valid {
			return base, fmt.Errorf("TTL_ENGINE must be %q or %q", TTLEngineNFQueue, TTLEngineEBPF)
		}
		next.TtlEngine = engine
	}
	if v, ok := update["DOH_PROVIDER"]; ok {
		name, _ := v.(string)
		if _, known := LookupDoHProvider(name); !known {
			return base, fmt.Errorf("unknown DOH_PROVIDER %q", name)
		}
		next.DohProvider = strings.ToLower(strings.TrimSpace(name))
	}
	return next, nil
}
