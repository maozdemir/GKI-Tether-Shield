//go:build linux

package netif

import (
	"bytes"
	"os"
	"testing"
)

func TestDownstreamIfacePatternsMatchServiceScript(t *testing.T) {
	data, err := os.ReadFile("../../service.sh")
	if err != nil {
		t.Fatal(err)
	}
	var want string
	for _, line := range bytes.Split(data, []byte("\n")) {
		if v, ok := bytes.CutPrefix(line, []byte("DOWNSTREAM_IFACES=")); ok {
			want = string(bytes.Trim(v, `"`))
		}
	}
	if got := joinWords(downstreamIfacePatterns); got != want {
		t.Fatalf("downstreamIfacePatterns = %q, service.sh DOWNSTREAM_IFACES = %q", got, want)
	}
}

func joinWords(w []string) string {
	var b bytes.Buffer
	for i, s := range w {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s)
	}
	return b.String()
}

func TestIsDownstreamIface(t *testing.T) {
	for name, want := range map[string]bool{
		"lo": true, "wlan0": true, "swlan0": true, "ap0": true, "rndis0": true, "ncm0": true,
		"bt-pan": true, "eth0": true, "rmnet_data0": false, "ccmni1": false, "v4-rmnet_data0": false,
		"tun0": false, "seth_lte0": false, "lox": false,
	} {
		if got := IsDownstream(name); got != want {
			t.Errorf("isDownstreamIface(%q) = %v, want %v", name, got, want)
		}
	}
}
