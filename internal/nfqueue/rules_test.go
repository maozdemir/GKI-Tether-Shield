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

// localDNSRules runs service.sh's apply_local_dns twice with conf as
// config.conf, iptables stubbed and the daemon running or not, and returns
// the iptables calls of each run.
func localDNSRules(t *testing.T, conf string, daemonUp bool) (first, second []string) {
	t.Helper()
	src, err := os.ReadFile("../../service.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := "CONF=\"$1\"\n"
	for _, name := range []string{"DNS_OUT_CHAIN", "LOCAL_DNS_APPLIED"} {
		script += string(regexp.MustCompile(`(?m)^`+name+`=[^#\n]*`).Find(src)) + "\n"
	}
	for _, name := range []string{"conf_enabled", "apply_local_dns"} {
		body := regexp.MustCompile(`(?ms)^` + name + `\(\) \{.*?^\}`).Find(src)
		if body == nil {
			t.Fatalf("service.sh has no function %s", name)
		}
		script += string(body) + "\n"
	}
	up := "1"
	if daemonUp {
		up = "0"
	}
	script += `iptables() { echo "iptables $*"; case "$*" in *" -C "*) return 1 ;; esac; return 0; }
ip6tables() { echo "ip6tables $*"; case "$*" in *" -C "*) return 1 ;; esac; return 0; }
pidof() { return ` + up + `; }
apply_local_dns
echo ---
apply_local_dns
`
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", "-c", script, "sh", path).CombinedOutput()
	if err != nil {
		t.Fatalf("apply_local_dns: %v\n%s", err, out)
	}
	runs := strings.SplitN(string(out), "---\n", 2)
	return strings.Split(runs[0], "\n"), strings.Split(strings.TrimSpace(runs[1]), "\n")
}

// DOH_LOCAL redirects the phone's own port-53 lookups to the proxy, except
// the proxy's own plain queries (marked), which would otherwise loop.
func TestServiceRulesRedirectPhoneDNSWithDohLocal(t *testing.T) {
	rules, again := localDNSRules(t, "DOH_LOCAL=1\n", true)
	mark := fmt.Sprintf("-m mark --mark %#x/%#x -j RETURN", netif.InjectMark, netif.InjectMarkMask)
	for _, ipt := range []string{"iptables", "ip6tables"} {
		hook := indexOfRule(rules, ipt+" -t nat -I OUTPUT -j tshield_dns_out")
		skipMark := indexOfRule(rules, ipt+" -t nat -A tshield_dns_out "+mark)
		skipLo := indexOfRule(rules, ipt+" -t nat -A tshield_dns_out -o lo -j RETURN")
		for _, proto := range []string{"udp", "tcp"} {
			redirect := indexOfRule(rules, ipt+" -t nat -A tshield_dns_out -p "+proto+" --dport 53 -j REDIRECT --to-ports 53545")
			if hook < 0 || skipMark < 0 || skipLo < 0 || redirect < skipMark || redirect < skipLo {
				t.Fatalf("%s %s: hook %d, mark skip %d, lo skip %d, redirect %d:\n%s",
					ipt, proto, hook, skipMark, skipLo, redirect, strings.Join(rules, "\n"))
			}
		}
	}
	if len(again) != 1 || again[0] != "" {
		t.Fatalf("an unchanged setting rewrote the rules:\n%s", strings.Join(again, "\n"))
	}

	for name, c := range map[string]struct {
		conf string
		up   bool
	}{
		"off by default": {"", true},
		"DoH off":        {"DOH_LOCAL=1\nDOH_ENABLED=0\n", true},
		"daemon down":    {"DOH_LOCAL=1\n", false},
	} {
		rules, _ := localDNSRules(t, c.conf, c.up)
		if i := indexOfRule(rules, "REDIRECT"); i >= 0 {
			t.Errorf("%s: phone DNS redirected: %s", name, rules[i])
		}
		if indexOfRule(rules, "iptables -t nat -F tshield_dns_out") < 0 {
			t.Errorf("%s: old redirect rules not flushed:\n%s", name, strings.Join(rules, "\n"))
		}
	}
}

// Neighbor Discovery (hop limit 255) and hop-limit-1 traffic never reach
// the queue, whose TTL rules would rewrite them.
func TestServiceRulesSkipLinkControlTraffic(t *testing.T) {
	rules := queueRules(t, "")
	jump := map[string]int{
		"iptables":  indexOfRule(rules, "iptables -t mangle -A tshield_wan -j tshield_out"),
		"ip6tables": indexOfRule(rules, "ip6tables -t mangle -A tshield_wan -j tshield_out"),
	}
	for _, want := range []string{
		"iptables -t mangle -A tshield_wan -m ttl --ttl-eq 1 -j RETURN",
		"ip6tables -t mangle -A tshield_wan -m hl --hl-eq 1 -j RETURN",
		"ip6tables -t mangle -A tshield_wan -p ipv6-icmp -m hl --hl-eq 255 -j RETURN",
	} {
		i := indexOfRule(rules, want)
		if i < 0 || i > jump[strings.Fields(want)[0]] {
			t.Fatalf("%q at %d, jump to the queue rules at %v:\n%s", want, i, jump, strings.Join(rules, "\n"))
		}
	}
}
