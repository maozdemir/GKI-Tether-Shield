//go:build linux

package apps

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListReadsPackagesListAndMarksSystemApps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "packages.list")
	content := "com.pozitron.iscep 10234 0 /data/user/0/com.pozitron.iscep default:targetSdkVersion=34 3003\n" +
		"android 1000 0 /data/system platform:privapp 1065,3002\n" +
		"broken line\n" +
		"com.bad notanumber 0 /x default\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	oldList, oldThird := PackagesList, thirdParty
	t.Cleanup(func() { PackagesList, thirdParty = oldList, oldThird })
	PackagesList = path
	thirdParty = func() map[string]bool { return map[string]bool{"com.pozitron.iscep": true} }

	got, err := List()
	if err != nil {
		t.Fatal(err)
	}
	want := []App{{"android", 1000, true}, {"com.pozitron.iscep", 10234, false}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	// Without the system/user split, every app is offered as a user app.
	thirdParty = func() map[string]bool { return nil }
	got, _ = List()
	for _, a := range got {
		if a.System {
			t.Fatalf("%s marked as a system app without information", a.Package)
		}
	}
}

func TestParsePackageNames(t *testing.T) {
	got := parsePackageNames(stringsReader("package:com.a.b\npackage:com.c.d\r\nnoise\npackage:\n"))
	if len(got) != 2 || !got["com.a.b"] || !got["com.c.d"] {
		t.Fatalf("got %v", got)
	}
}

func stringsReader(s string) *strings.Reader { return strings.NewReader(s) }
