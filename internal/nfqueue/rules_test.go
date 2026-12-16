//go:build linux

package nfqueue

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/maozdemir/GKI-Tether-Shield/internal/netif"
)

// queueRules runs service.sh's setup_queue_rules with conf as config.conf and
// iptables stubbed, and returns the rules it adds.
func queueRules(t *testing.T, conf string) []string {
	t.Helper()
	return queueRulesWith(t, conf, "", nil)
}

// queueRulesWith is queueRules with packages.list content and the users
// (directories in /data/user) the phone has.
func queueRulesWith(t *testing.T, conf, packages string, users []string) []string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "packages.list"), []byte(packages), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if err := os.MkdirAll(filepath.Join(dir, "user", u), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	src, err := os.ReadFile("../../service.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := "CONF=\"$1\"\n"
	for _, name := range []string{"DOWNSTREAM_IFACES", "WAN_CHAIN", "CHAIN", "SKIP_MATCH", "SKIP_UIDS_APPLIED"} {
		script += string(regexp.MustCompile(`(?m)^`+name+`=[^#\n]*`).Find(src)) + "\n"
	}
	for _, name := range []string{"conf_enabled", "conf_value", "read_net_settings", "setup_queue_rules",
		"resolve_split_exclusions", "apply_split_exclusions"} {
		body := regexp.MustCompile(`(?ms)^` + name + `\(\) \{.*?^\}`).Find(src)
		if body == nil {
			t.Fatalf("service.sh has no function %s", name)
		}
		script += string(body) + "\n"
	}
	script += "PACKAGES_LIST=\"$2/packages.list\"\nUSER_DATA_DIR=\"$2/user\"\n"
	script += `iptables() { echo "iptables $*"; return 0; }
ip6tables() { echo "ip6tables $*"; return 0; }
sysctl() { :; }
TTL_ENGINE_ACTIVE=nfqueue
read_net_settings
setup_queue_rules
`
	path := filepath.Join(dir, "config.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", "-c", script, "sh", path, dir).CombinedOutput()
	if err != nil {
		t.Fatalf("setup_queue_rules: %v\n%s", err, out)
	}
	return strings.Split(string(out), "\n")
}

func indexOfRule(rules []string, want string) int {
	for i, r := range rules {
		if strings.Contains(r, want) {
			return i
		}
	}
	return -1
}

// The daemon's own packets must not come back through the queue: a queued
// decoy would leave after the handshake, and segments would be split again.
func TestServiceRulesLetInjectedPacketsSkipTheQueue(t *testing.T) {
	rules := queueRules(t, "")
	mark := fmt.Sprintf("-m mark --mark %#x/%#x -j RETURN", netif.InjectMark, netif.InjectMarkMask)
	for _, ipt := range []string{"iptables", "ip6tables"} {
		skip := indexOfRule(rules, ipt+" -t mangle -A tshield_wan "+mark)
		jump := indexOfRule(rules, ipt+" -t mangle -A tshield_wan -j tshield_out")
		if netif.InjectMark == 0 || skip < 0 || jump < 0 || skip > jump {
			t.Fatalf("%s: mark rule at %d, jump to the queue rules at %d:\n%s", ipt, skip, jump, strings.Join(rules, "\n"))
		}
		// A hello over several packets, plus injected segments and decoys,
		// needs more than the first six packets.
		if indexOfRule(rules, ipt+" -t mangle -I tshield_out 1 -p tcp -m multiport --dports 80,443 -m connbytes --connbytes-dir original --connbytes-mode packets --connbytes 1:12") < 0 {
			t.Fatalf("%s: web handshake rule:\n%s", ipt, strings.Join(rules, "\n"))
		}
	}
}

// Excluded apps' web packets leave tshield_out before the handshake rule, for
// every user the app is installed for; other apps are still split.
func TestServiceRulesSkipExcludedApps(t *testing.T) {
	packages := "com.other.app 10100 0 /data/user/0/com.other.app default 3003\n" +
		"com.pozitron.iscep 10234 0 /data/user/0/com.pozitron.iscep default:targetSdkVersion=34 3003\n"
	rules := queueRulesWith(t, "", packages, []string{"0", "10"})
	for _, ipt := range []string{"iptables", "ip6tables"} {
		dpi := indexOfRule(rules, ipt+" -t mangle -I tshield_out 1 -p tcp -m multiport --dports 80,443 -m connbytes")
		for _, uid := range []string{"10234", "1010234"} {
			skip := indexOfRule(rules, ipt+" -t mangle -I tshield_out 1 -p tcp -m multiport --dports 80,443 -m owner --uid-owner "+uid+" -j RETURN")
			// Both insert at position 1, so the one added later comes first.
			if dpi < 0 || skip < dpi {
				t.Fatalf("%s: skip rule for %s at %d, handshake rule at %d:\n%s", ipt, uid, skip, dpi, strings.Join(rules, "\n"))
			}
		}
		if i := indexOfRule(rules, "--uid-owner 10100"); i >= 0 {
			t.Fatalf("an app not in the list is excluded: %s", rules[i])
		}
	}

	rules = queueRulesWith(t, "SPLIT_EXCLUDE_APPS=\n", packages, []string{"0"})
	if i := indexOfRule(rules, "--uid-owner"); i >= 0 {
		t.Fatalf("empty SPLIT_EXCLUDE_APPS still excludes: %s", rules[i])
	}
}
