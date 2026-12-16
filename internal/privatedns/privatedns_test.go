package privatedns

import (
	"testing"
	"time"
)

func fakeSettings(t *testing.T, values map[string]string, ok bool) *int {
	t.Helper()
	calls := 0
	origGet, origNow := getFunc, now
	getFunc = func(name string) (string, bool) {
		calls++
		return values[name], ok
	}
	clock := time.Unix(1000, 0)
	now = func() time.Time { return clock }
	readAt = time.Time{}
	t.Cleanup(func() { getFunc, now, readAt = origGet, origNow, time.Time{} })
	return &calls
}

func TestCurrentReadsTheMode(t *testing.T) {
	for name, tc := range map[string]struct {
		values map[string]string
		ok     bool
		want   Setting
	}{
		"off":                {map[string]string{"private_dns_mode": "off"}, true, Setting{Mode: ModeOff}},
		"automatic":          {map[string]string{"private_dns_mode": "opportunistic"}, true, Setting{Mode: ModeOpportunistic}},
		"unset is automatic": {map[string]string{}, true, Setting{Mode: ModeOpportunistic}},
		"provider": {map[string]string{"private_dns_mode": "hostname", "private_dns_specifier": "dns.google"}, true,
			Setting{Mode: ModeHostname, Host: "dns.google"}},
		"provider without a host": {map[string]string{"private_dns_mode": "hostname"}, true, Setting{Mode: ModeOpportunistic}},
		"unreadable":              {nil, false, Setting{}},
	} {
		t.Run(name, func(t *testing.T) {
			fakeSettings(t, tc.values, tc.ok)
			if got := Current(); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestCurrentIsCached(t *testing.T) {
	calls := fakeSettings(t, map[string]string{"private_dns_mode": "off"}, true)
	Current()
	Current()
	if *calls != 1 {
		t.Fatalf("read the setting %d times, want 1 while cached", *calls)
	}
	now = func() time.Time { return time.Unix(1000, 0).Add(cacheFor) }
	Current()
	if *calls != 2 {
		t.Fatalf("read the setting %d times, want 2 after the cache expired", *calls)
	}
}
