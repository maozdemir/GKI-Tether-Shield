//go:build linux

package web

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"golang.org/x/net/html"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
)

// The dashboard is one HTML file: English in the markup and script, Turkish in
// a JSON block that is applied when the phone's language is Turkish.

type dashboard struct {
	source string
	doc    *html.Node
	script string
	tr     map[string]string
}

func loadDashboard(t *testing.T) dashboard {
	t.Helper()
	raw, err := os.ReadFile("../../index.html")
	if err != nil {
		t.Fatal(err)
	}
	d := dashboard{source: string(raw), tr: map[string]string{}}
	if d.doc, err = html.Parse(strings.NewReader(d.source)); err != nil {
		t.Fatal(err)
	}
	for n := range d.doc.Descendants() {
		if n.Type != html.ElementNode || n.Data != "script" || n.FirstChild == nil {
			continue
		}
		if attr(n, "id") == "i18n-tr" {
			if err := json.Unmarshal([]byte(n.FirstChild.Data), &d.tr); err != nil {
				t.Fatalf("Turkish block is not valid JSON: %v", err)
			}
		} else {
			d.script += n.FirstChild.Data
		}
	}
	if len(d.tr) == 0 {
		t.Fatal("no Turkish translations (script#i18n-tr)")
	}
	return d
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

// Names that read the same in Turkish.
var untranslated = []string{
	"GKI Tether Shield", "NFQUEUE", "eBPF", "TTL", "TTL + MD5", "Disorder",
	"Cloudflare", "Quad9", "Google", "AdGuard", "DNS", "·",
}

// translatedBy returns the data-i18n key covering n, or "".
func translatedBy(n *html.Node) string {
	for p := n; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && attr(p, "data-i18n") != "" {
			return attr(p, "data-i18n")
		}
	}
	return ""
}

func hidden(n *html.Node) bool {
	for p := n; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && slices.Contains([]string{"script", "style", "svg", "head"}, p.Data) {
			return true
		}
	}
	return false
}

func TestEveryVisibleTextHasATurkishVersion(t *testing.T) {
	d := loadDashboard(t)
	for n := range d.doc.Descendants() {
		if n.Type != html.TextNode || hidden(n) || strings.IndexFunc(n.Data, unicode.IsLetter) < 0 {
			continue
		}
		text := strings.TrimSpace(n.Data)
		if translatedBy(n) == "" && !slices.Contains(untranslated, text) {
			t.Errorf("not translated: %q", text)
		}
	}
	for n := range d.doc.Descendants() {
		if n.Type == html.ElementNode && attr(n, "aria-label") != "" && !hidden(n) && attr(n, "data-i18n-label") == "" {
			t.Errorf("aria-label not translated: %q", attr(n, "aria-label"))
		}
	}
}

var (
	tCall       = regexp.MustCompile(`\bt\('([\w.]+)',\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")`)
	placeholder = regexp.MustCompile(`\{\w+\}`)
	markupRefs  = regexp.MustCompile(`<\w+|(?:id|href)="[^"]*"`)
)

// keys returns every translation key the page uses, with the English of the
// script's strings.
func (d dashboard) keys(t *testing.T) map[string]string {
	t.Helper()
	keys, seen := map[string]string{}, map[string]string{}
	for n := range d.doc.Descendants() {
		if n.Type != html.ElementNode {
			continue
		}
		for _, a := range []string{"data-i18n", "data-i18n-label"} {
			if k := attr(n, a); k != "" {
				// A key may repeat only for the same English text.
				var english string
				if a == "data-i18n" && n.FirstChild != nil {
					english = strings.TrimSpace(n.FirstChild.Data)
				}
				if prev, dup := seen[k]; dup && prev != english {
					t.Errorf("key %q is used for %q and %q", k, prev, english)
				}
				seen[k], keys[k] = english, ""
			}
		}
	}
	for _, m := range tCall.FindAllStringSubmatch(d.script, -1) {
		keys[m[1]] = m[2][1 : len(m[2])-1]
	}
	return keys
}

func TestTranslationKeysMatchTheirUses(t *testing.T) {
	d := loadDashboard(t)
	keys := d.keys(t)
	for k, english := range keys {
		turkish, ok := d.tr[k]
		if !ok || strings.TrimSpace(turkish) == "" {
			t.Errorf("no Turkish for %q", k)
			continue
		}
		want, got := placeholder.FindAllString(english, -1), placeholder.FindAllString(turkish, -1)
		slices.Sort(want)
		slices.Sort(got)
		if english != "" && !slices.Equal(want, got) {
			t.Errorf("%q: placeholders %v in English, %v in Turkish", k, want, got)
		}
	}
	for k := range d.tr {
		if _, used := keys[k]; !used {
			t.Errorf("unused translation %q", k)
		}
	}
}

// A translation replaces an element's content, so it must keep the elements,
// ids and links that were there.
func TestTranslationsKeepTheMarkup(t *testing.T) {
	d := loadDashboard(t)
	for n := range d.doc.Descendants() {
		if n.Type != html.ElementNode || attr(n, "data-i18n") == "" {
			continue
		}
		var english strings.Builder
		for c := range n.ChildNodes() {
			if err := html.Render(&english, c); err != nil {
				t.Fatal(err)
			}
		}
		key := attr(n, "data-i18n")
		want, got := markupRefs.FindAllString(english.String(), -1), markupRefs.FindAllString(d.tr[key], -1)
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(want, got) {
			t.Errorf("%q: markup %v became %v", key, want, got)
		}
	}
}

func TestScriptStringsGoThroughTheTranslator(t *testing.T) {
	d := loadDashboard(t)
	for _, direct := range []string{
		`textContent = ['"][^'"]*[A-Za-z]{3}`, `setSaveMessage\(\s*['"]`, `showNotice\(\s*['"][A-Za-z]`,
		`setState\('\w+',\s*['"]`, `setPlanRow\([^;]*\?\s*['"][A-Z]`,
	} {
		if m := regexp.MustCompile(direct).FindString(d.script); m != "" {
			t.Errorf("untranslated string in the script: %s", m)
		}
	}
}

func TestDashboardFallbacksMatchTheDaemonDefaults(t *testing.T) {
	d := loadDashboard(t)
	c := config.Default
	for field, want := range map[string]string{
		"TARGET_TTL": strconv.Itoa(int(c.TargetTTL)), "SPLIT_POS": strconv.Itoa(c.SplitPos),
		"FAKE_TTL": strconv.Itoa(int(c.FakeTTL)), "FAKE_SNI": c.FakeSNI,
		"SPLIT_CUTS": c.SplitCuts, "FAKE_FOOLING": c.FakeFooling,
	} {
		m := regexp.MustCompile(`cfg\.` + field + ` \|\| '?([^';)]*)'?`).FindStringSubmatch(d.script)
		if m == nil || m[1] != want {
			t.Errorf("%s: dashboard falls back to %v, daemon default %q", field, m, want)
		}
	}
	// An empty app list is valid, so this one falls back only when missing.
	if m := regexp.MustCompile(`cfg\.SPLIT_EXCLUDE_APPS \?\? '([^']*)'`).FindStringSubmatch(d.script); m == nil || m[1] != c.SplitExcludeApps {
		t.Errorf("SPLIT_EXCLUDE_APPS: dashboard falls back to %v, daemon default %q", m, c.SplitExcludeApps)
	}
	off := regexp.MustCompile(`DEFAULT_OFF = new Set\(\[([^\]]*)\]\)`).FindStringSubmatch(d.script)
	for key, on := range map[string]bool{
		"TCP_SPLIT": c.TcpSplit, "SPLIT_DISORDER": c.SplitDisorder, "FAKE_PACKET": c.FakePacket,
		"BLOCK_QUIC": c.BlockQUIC, "DOH_ENABLED": c.DohEnabled, "BUFFERBLOAT_QOS": c.BufferbloatQoS,
		"WIFI_POWER_SAVE_LOCK": c.WifiPowerSaveLock, "TCP_LOW_LATENCY": c.TcpLowLatency, "DOH_LOCAL": c.DohLocal,
	} {
		if off == nil || strings.Contains(off[1], "'"+key+"'") == on {
			t.Errorf("%s: default %v, but DEFAULT_OFF is %v", key, on, off)
		}
	}
}

func TestRiskySettingsHaveWarnings(t *testing.T) {
	d := loadDashboard(t)
	ids := map[string]bool{}
	for n := range d.doc.Descendants() {
		if n.Type == html.ElementNode && attr(n, "class") == "risk" {
			ids[attr(n, "id")] = true
		}
	}
	for _, id := range []string{
		"riskGeneral", "riskTtl", "riskSplitOff", "riskDisorder", "riskFake",
		"riskFooling", "riskFakeTtl", "riskQuic", "riskDoh", "riskDohLocal",
	} {
		if !ids[id] {
			t.Errorf("no warning element %s", id)
		}
		if id != "riskGeneral" && !strings.Contains(d.script, "'"+id+"'") {
			t.Errorf("the script never shows %s", id)
		}
	}
}

// With lang="tr" CSS capitalises i as a dotted capital I, which would
// misspell the product name.
func TestBrandKeepsEnglishCapitals(t *testing.T) {
	d := loadDashboard(t)
	for n := range d.doc.Descendants() {
		if n.Type == html.ElementNode && attr(n, "class") == "brand" {
			if attr(n, "lang") != "en" {
				t.Error(`the brand needs lang="en"`)
			}
			return
		}
	}
	t.Error("no brand element")
}
