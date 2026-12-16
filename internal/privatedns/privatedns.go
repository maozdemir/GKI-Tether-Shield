// Package privatedns reads Android's Private DNS setting, so the dashboard
// can tell when the phone's own lookups bypass the DNS proxy: with a Private
// DNS host set, Android sends them encrypted to that host (port 853), which
// the port-53 redirect of DOH_LOCAL never sees.
package privatedns

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Modes, as Android stores them in Settings.Global "private_dns_mode".
const (
	ModeOff           = "off"
	ModeOpportunistic = "opportunistic" // "Automatic"
	ModeHostname      = "hostname"      // "Private DNS provider hostname"
)

// Setting is the Private DNS mode and, in hostname mode, the host.
type Setting struct {
	Mode string
	Host string
}

// cacheFor bounds how often the setting is read: the dashboard polls stats
// every few seconds, and a change in Android's settings shows up this late.
const cacheFor = 10 * time.Second

var (
	mu      sync.Mutex
	cached  Setting
	readAt  time.Time
	now     = time.Now
	getFunc = getGlobal
)

// Current returns the Private DNS setting. Mode is "" when it can't be read.
func Current() Setting {
	mu.Lock()
	defer mu.Unlock()
	if !readAt.IsZero() && now().Sub(readAt) < cacheFor {
		return cached
	}
	cached = read()
	readAt = now()
	return cached
}

func read() Setting {
	mode, ok := getFunc("private_dns_mode")
	if !ok {
		return Setting{}
	}
	switch mode {
	case ModeOff:
		return Setting{Mode: ModeOff}
	case ModeHostname:
		if host, _ := getFunc("private_dns_specifier"); host != "" {
			return Setting{Mode: ModeHostname, Host: host}
		}
		// Hostname mode without a host: Android falls back to Automatic.
		return Setting{Mode: ModeOpportunistic}
	default:
		// Unset ("null") means Android's default, Automatic.
		return Setting{Mode: ModeOpportunistic}
	}
}

// getGlobal reads a Settings.Global value; "null" (unset) reads as "".
func getGlobal(name string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "cmd", "settings", "get", "global", name).Output()
	if err != nil {
		return "", false
	}
	v := strings.TrimSpace(string(out))
	if v == "null" {
		v = ""
	}
	return v, true
}
