//go:build linux

package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maozdemir/GKI-Tether-Shield/internal/apps"
	"github.com/maozdemir/GKI-Tether-Shield/internal/privatedns"
)

func TestIsTrustedLocalRequest(t *testing.T) {
	tests := []struct {
		name, host, origin string
		want               bool
	}{
		{"same origin via 127.0.0.1", "127.0.0.1:64640", "http://127.0.0.1:64640", true},
		{"same origin via localhost", "localhost:64640", "http://localhost:64640", true},
		{"no origin header (GET / native client)", "127.0.0.1:64640", "", true},
		{"cross-site origin (CSRF)", "127.0.0.1:64640", "https://evil.example", false},
		{"null origin (sandboxed iframe)", "127.0.0.1:64640", "null", false},
		{"rebound hostname (DNS rebinding)", "evil.example:64640", "http://evil.example:64640", false},
		{"wrong port", "127.0.0.1:80", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/config", nil)
			r.Host = tt.host
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if got := isTrustedLocalRequest(r); got != tt.want {
				t.Fatalf("isTrustedLocalRequest() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConfigHandlerRejectsCrossSiteAndNonJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.conf")
	h := configHandler(func() string { return path }, func(*http.Request) bool { return true })

	post := func(contentType, origin, body string) int {
		r := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(body))
		r.Host = "127.0.0.1:64640"
		r.Header.Set("Content-Type", contentType)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h(w, r)
		return w.Code
	}

	if code := post("text/plain", "", `{"DOH_ENABLED":"0"}`); code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST got %d, want 415", code)
	}
	if code := post("application/json", "https://evil.example", `{"DOH_ENABLED":"0"}`); code != http.StatusForbidden {
		t.Fatalf("cross-site POST got %d, want 403", code)
	}
	if code := post("application/json", "", `{"DOH_PROVIDER":"x\nQUEUE_NUM=1"}`); code != http.StatusBadRequest {
		t.Fatalf("injected provider got %d, want 400", code)
	}
	if code := post("application/json", "", strings.Repeat(" ", maxConfigBodyBytes)+"{}"); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body got %d, want 413", code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("rejected requests must not write the config file")
	}

	if code := post("application/json; charset=utf-8", "http://127.0.0.1:64640", `{"TARGET_TTL":64}`); code != http.StatusOK {
		t.Fatalf("valid POST got %d, want 200", code)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "TARGET_TTL=64") {
		t.Fatalf("config not written: %q, %v", data, err)
	}
}

func TestConfigHandlerRejectsUntrustedWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.conf")
	h := configHandler(func() string { return path }, func(*http.Request) bool { return false })

	post := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(`{"DOH_ENABLED":"0"}`))
	post.Host = "127.0.0.1:64640"
	post.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h(w, post)
	if w.Code != http.StatusForbidden {
		t.Fatalf("untrusted POST got %d, want 403", w.Code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("rejected write must not touch the config file")
	}

	get := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	get.Host = "127.0.0.1:64640"
	w = httptest.NewRecorder()
	h(w, get)
	if w.Code != http.StatusOK {
		t.Fatalf("GET got %d, want 200 (reads are not UID-restricted)", w.Code)
	}
}

func TestAppsHandler(t *testing.T) {
	list := func() ([]apps.App, error) {
		return []apps.App{{Package: "com.pozitron.iscep", UID: 10234}}, nil
	}
	get := func(h http.HandlerFunc, method, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/apps", nil)
		r.Host = "127.0.0.1:64640"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}

	w := get(appsHandler(list), http.MethodGet, "")
	var got []apps.App
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil ||
		len(got) != 1 || got[0].Package != "com.pozitron.iscep" || got[0].UID != 10234 {
		t.Fatalf("GET got %d %q", w.Code, w.Body.String())
	}
	if w := get(appsHandler(list), http.MethodGet, "https://evil.example"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site GET got %d, want 403", w.Code)
	}
	if w := get(appsHandler(list), http.MethodPost, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST got %d, want 405", w.Code)
	}
	failing := func() ([]apps.App, error) { return nil, errors.New("no packages.list") }
	if w := get(appsHandler(failing), http.MethodGet, ""); w.Code != http.StatusInternalServerError ||
		!strings.Contains(w.Body.String(), "error") {
		t.Fatalf("failing list got %d %q", w.Code, w.Body.String())
	}
}

// The dashboard warns that "Also encrypt this phone's DNS" can't see the
// phone's lookups while a Private DNS host is set.
func TestStatsReportPrivateDNS(t *testing.T) {
	orig := privateDNS
	privateDNS = func() privatedns.Setting {
		return privatedns.Setting{Mode: privatedns.ModeHostname, Host: "dns.google"}
	}
	t.Cleanup(func() { privateDNS = orig })

	rec := httptest.NewRecorder()
	StatsHandler(Info{})(rec, httptest.NewRequest(http.MethodGet, "/api/stats", nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["private_dns_mode"] != "hostname" || body["private_dns_host"] != "dns.google" {
		t.Fatalf("private DNS fields: %v / %v", body["private_dns_mode"], body["private_dns_host"])
	}
}
