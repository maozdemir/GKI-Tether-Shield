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
