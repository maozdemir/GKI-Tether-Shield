//go:build linux

package config

import (
	"fmt"
	"regexp"
	"strings"
)

// DefaultSplitExcludeApps lists apps whose web handshakes are never split:
// İşCep (İşbank) refuses connections whose TLS handshake arrives in pieces.
const DefaultSplitExcludeApps = "com.pozitron.iscep"

const maxExcludedApps = 64

// androidPackage is an Android package name: two or more dot-separated
// parts, each starting with a letter.
var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

// normalizeApps accepts a comma-separated list of package names (or nothing,
// to split every app's traffic) and returns it without spaces or repeats. It
// is strict because service.sh reads the list from config.conf.
func normalizeApps(v string) (string, error) {
	var apps []string
	seen := map[string]bool{}
	for _, part := range strings.Split(v, ",") {
		app := strings.TrimSpace(part)
		if app == "" {
			continue
		}
		if len(app) > 255 || !androidPackage.MatchString(app) {
			return "", fmt.Errorf("SPLIT_EXCLUDE_APPS: %q is not a package name such as com.pozitron.iscep", app)
		}
		if !seen[app] {
			seen[app] = true
			apps = append(apps, app)
		}
	}
	if len(apps) > maxExcludedApps {
		return "", fmt.Errorf("SPLIT_EXCLUDE_APPS takes at most %d apps", maxExcludedApps)
	}
	return strings.Join(apps, ","), nil
}
