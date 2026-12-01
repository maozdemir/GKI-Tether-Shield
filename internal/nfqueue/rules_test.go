//go:build linux

package nfqueue

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// queueRules runs service.sh's setup_queue_rules with conf as config.conf and
// iptables stubbed, and returns the rules it adds.
func queueRules(t *testing.T, conf string) []string {
	t.Helper()
	src, err := os.ReadFile("../../service.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := "CONF=\"$1\"\n"
	for _, name := range []string{"DOWNSTREAM_IFACES", "WAN_CHAIN", "CHAIN"} {
		script += string(regexp.MustCompile(`(?m)^`+name+`=[^#\n]*`).Find(src)) + "\n"
	}
	for _, name := range []string{"conf_enabled", "conf_value", "read_net_settings", "setup_queue_rules"} {
		body := regexp.MustCompile(`(?ms)^` + name + `\(\) \{.*?^\}`).Find(src)
		if body == nil {
			t.Fatalf("service.sh has no function %s", name)
		}
		script += string(body) + "\n"
	}
	script += `iptables() { echo "iptables $*"; return 0; }
ip6tables() { echo "ip6tables $*"; return 0; }
sysctl() { :; }
TTL_ENGINE_ACTIVE=nfqueue
read_net_settings
setup_queue_rules
`
	path := filepath.Join(t.TempDir(), "config.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", "-c", script, "sh", path).CombinedOutput()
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

// A queued fake would leave after the real handshake, so the firewall must
// let it pass before anything can queue it.
func TestServiceRulesLetFakePacketsSkipTheQueue(t *testing.T) {
	rules := queueRules(t, "FAKE_PACKET=1\nFAKE_TTL=3\n")
	for ipt, match := range map[string]string{"iptables": "-m ttl --ttl-eq 3", "ip6tables": "-m hl --hl-eq 3"} {
		skip := indexOfRule(rules, ipt+" -t mangle -A tshield_wan -p tcp "+match+" -j RETURN")
		jump := indexOfRule(rules, ipt+" -t mangle -A tshield_wan -j tshield_out")
		if skip < 0 || jump < 0 || skip > jump {
			t.Fatalf("%s: fake rule at %d, jump to the queue rules at %d:\n%s", ipt, skip, jump, strings.Join(rules, "\n"))
		}
	}
}

func TestServiceRulesWithoutFakePackets(t *testing.T) {
	for name, conf := range map[string]string{
		"default":            "",
		"off":                "FAKE_PACKET=0\nFAKE_TTL=3\n",
		"same as TARGET_TTL": "FAKE_PACKET=1\nFAKE_TTL=10\nTARGET_TTL=10\n",
	} {
		if rules := queueRules(t, conf); indexOfRule(rules, "-p tcp -m ttl --ttl-eq") >= 0 || indexOfRule(rules, "-p tcp -m hl --hl-eq") >= 0 {
			t.Errorf("%s: unexpected exemption:\n%s", name, strings.Join(rules, "\n"))
		}
	}
	// An out-of-range value falls back to 2, as in the daemon.
	if rules := queueRules(t, "FAKE_PACKET=1\nFAKE_TTL=99\n"); indexOfRule(rules, "--ttl-eq 2 -j RETURN") < 0 {
		t.Errorf("FAKE_TTL=99:\n%s", strings.Join(rules, "\n"))
	}
}
