//go:build linux

package module

import (
	"encoding/xml"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// installerSays runs customize.sh's language detection and say() with the
// phone's locale properties stubbed.
func installerSays(t *testing.T, persist, product string) string {
	t.Helper()
	src, err := os.ReadFile("../../customize.sh")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?ms)^# --- language ---.*?^# --- end language ---`).Find(src)
	if block == nil {
		t.Fatal("customize.sh has no language block")
	}
	script := `getprop() { case "$1" in persist.sys.locale) echo "$P" ;; ro.product.locale) echo "$R" ;; esac; }
ui_print() { echo "$1"; }
` + string(block) + "\nsay english turkce\n"
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "P="+persist, "R="+product)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestInstallerSpeaksThePhonesLanguage(t *testing.T) {
	for _, tc := range []struct{ persist, product, want string }{
		{"tr-TR", "en-US", "turkce"},
		{"", "tr-TR", "turkce"}, // never changed in Settings
		{"tr", "", "turkce"},
		{"en-US", "tr-TR", "english"}, // the user's choice wins
		{"de-DE", "", "english"},
		{"", "", "english"},
	} {
		if got := installerSays(t, tc.persist, tc.product); got != tc.want {
			t.Errorf("locale %q (factory %q): said %q, want %q", tc.persist, tc.product, got, tc.want)
		}
	}
}

// Every installer message goes through say() with both languages.
func TestInstallerMessagesAreAllTranslated(t *testing.T) {
	src, err := os.ReadFile("../../customize.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(src), "\n") {
		code := strings.TrimSpace(line)
		if strings.HasPrefix(code, "say() {") {
			continue
		}
		// Banner lines and the self-test's own error text stay as they are.
		if strings.HasPrefix(code, "ui_print") && regexp.MustCompile(`[A-Za-z]{4}`).MatchString(code) &&
			!strings.Contains(code, "*") && !strings.Contains(code, "$ST") {
			t.Errorf("not translated: %s", code)
		}
	}
}

type stringsXML struct {
	Strings []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:",chardata"`
	} `xml:"string"`
}

func appStrings(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile("../../app/res/" + dir + "/strings.xml")
	if err != nil {
		t.Fatal(err)
	}
	var s stringsXML
	if err := xml.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range s.Strings {
		if strings.TrimSpace(v.Value) == "" {
			t.Errorf("%s: %s is empty", dir, v.Name)
		}
		names = append(names, v.Name)
	}
	slices.Sort(names)
	return names
}

func TestCompanionAppHasTurkishStrings(t *testing.T) {
	en, tr := appStrings(t, "values"), appStrings(t, "values-tr")
	if len(en) == 0 || !slices.Equal(en, tr) {
		t.Fatalf("string names differ: %v / %v", en, tr)
	}
	java, err := os.ReadFile("../../app/src/com/alperozd/hotspotshield/MainActivity.java")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range en {
		if !strings.Contains(string(java), "R.string."+name) {
			t.Errorf("R.string.%s is unused", name)
		}
	}
	if m := regexp.MustCompile(`showMessage\(\s*"`).Find(java); m != nil {
		t.Error("MainActivity still shows a hard-coded message")
	}
}
