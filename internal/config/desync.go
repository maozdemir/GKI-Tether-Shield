//go:build linux

package config

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// SPLIT_CUTS markers relative to the server name (TLS SNI or HTTP Host).
const (
	CutSNI    = "sni"    // first byte of the name
	CutMidSNI = "midsni" // middle of the name
	CutEndSNI = "endsni" // just past the name
)

// FAKE_FOOLING methods: what keeps the server from accepting a decoy.
const (
	FoolTTL    = "ttl"    // it expires on the way (FAKE_TTL)
	FoolBadSeq = "badseq" // its sequence number is outside the window
	FoolBadSum = "badsum" // its TCP checksum is wrong
	FoolMD5Sig = "md5sig" // it carries an unexpected TCP MD5 option
)

const (
	maxCuts    = 8
	maxCutByte = 65535
)

// Cut is one split position: a byte offset into the request, or an offset
// from an anchor in the server name.
type Cut struct {
	Anchor string
	Offset int
}

var anchoredCut = regexp.MustCompile(`^(sni|midsni|endsni)([+-][0-9]{1,3})?$`)

// ParseCuts parses SPLIT_CUTS, a comma-separated list such as
// "1,midsni,endsni-2".
func ParseCuts(v string) ([]Cut, error) {
	parts := strings.Split(strings.ToLower(v), ",")
	if len(parts) > maxCuts {
		return nil, fmt.Errorf("SPLIT_CUTS takes at most %d positions", maxCuts)
	}
	cuts := make([]Cut, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if m := anchoredCut.FindStringSubmatch(part); m != nil {
			offset, _ := strconv.Atoi(m[2]) // empty means 0
			cuts = append(cuts, Cut{Anchor: m[1], Offset: offset})
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > maxCutByte {
			return nil, fmt.Errorf("SPLIT_CUTS: %q is not a byte number or sni, midsni, endsni (+/- up to 999)", part)
		}
		cuts = append(cuts, Cut{Offset: n})
	}
	return cuts, nil
}

// normalizeCuts returns v in its canonical form: lower case, no spaces.
func normalizeCuts(v string) (string, error) {
	if _, err := ParseCuts(v); err != nil {
		return "", err
	}
	parts := strings.Split(strings.ToLower(v), ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, ","), nil
}

// normalizeFooling accepts a comma-separated list of at least one method. A
// decoy that nothing stops would reach the server and break the connection.
func normalizeFooling(v string) (string, error) {
	var out []string
	for _, part := range strings.Split(strings.ToLower(v), ",") {
		switch part = strings.TrimSpace(part); part {
		case FoolTTL, FoolBadSeq, FoolBadSum, FoolMD5Sig:
			if !slices.Contains(out, part) {
				out = append(out, part)
			}
		default:
			return "", fmt.Errorf("FAKE_FOOLING: %q is not one of ttl, badseq, badsum, md5sig", part)
		}
	}
	return strings.Join(out, ","), nil
}

// Fools reports whether FAKE_FOOLING includes method.
func (c Config) Fools(method string) bool {
	return slices.Contains(strings.Split(c.FakeFooling, ","), method)
}
