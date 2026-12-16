//go:build linux

// Package web serves the dashboard and the settings API on loopback.
package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/maozdemir/GKI-Tether-Shield/internal/apps"
	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
	"github.com/maozdemir/GKI-Tether-Shield/internal/logging"
	"github.com/maozdemir/GKI-Tether-Shield/internal/module"
	"github.com/maozdemir/GKI-Tether-Shield/internal/privatedns"
	"github.com/maozdemir/GKI-Tether-Shield/internal/stats"
	"github.com/maozdemir/GKI-Tether-Shield/internal/ttlengine"
)

// Room for SPLIT_EXCLUDE_APPS at its 64 apps.
const maxConfigBodyBytes = 8192

// Info is what package main knows and the dashboard needs.
type Info struct {
	Page        []byte // the embedded dashboard
	Version     string
	VersionCode int
}

var trustedWebHosts = map[string]bool{
	fmt.Sprintf("127.0.0.1:%d", config.WebPort): true,
	fmt.Sprintf("localhost:%d", config.WebPort): true,
}

// isTrustedLocalRequest blocks DNS rebinding (Host must be our loopback
// address) and cross-site requests from web pages (Origin, when a browser
// sends one, must be our own origin). It cannot stop a local app that forges
// both headers; that needs per-UID authentication.
func isTrustedLocalRequest(r *http.Request) bool {
	if !trustedWebHosts[r.Host] {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	host, ok := strings.CutPrefix(origin, "http://")
	return ok && trustedWebHosts[host]
}

func requireTrustedLocal(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isTrustedLocalRequest(r) {
			writeJSONError(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r)
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func handleConfigPost(w http.ResponseWriter, r *http.Request, configPath func() string) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		// Requiring JSON forces a CORS preflight for cross-origin fetches,
		// which this server never answers.
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	var update map[string]any
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxConfigBodyBytes))
	if err := dec.Decode(&update); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	config.WriteMu.Lock()
	defer config.WriteMu.Unlock()
	next, err := config.ApplyUpdate(*config.Snapshot(), update)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.SaveFile(configPath(), next); err != nil {
		logging.Logf("save config: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to save config")
		return
	}
	config.Set(next)
	ttlengine.Default.Apply(next)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// configHandler serves GET/POST /api/config. canWrite decides whether the
// caller may change settings (see auth.go); reads only need the Host/Origin
// checks of requireTrustedLocal.
func configHandler(configPath func() string, canWrite func(*http.Request) bool) http.HandlerFunc {
	return requireTrustedLocal(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(config.Snapshot())
		case http.MethodPost:
			if !canWrite(r) {
				writeJSONError(w, http.StatusForbidden, "settings can only be changed from the Hotspot Shield app")
				return
			}
			handleConfigPost(w, r, configPath)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
}

// privateDNS reads Android's Private DNS setting (a var for tests).
var privateDNS = privatedns.Current

func StatsHandler(info Info) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		c := config.Snapshot()
		// In-kernel (eBPF) counts add to the daemon's own NFQUEUE counts.
		engine, bpf, engineErr := ttlengine.Default.Stats()
		pdns := privateDNS()
		body := map[string]any{
			"total_packets":        atomic.LoadUint64(&stats.TotalPackets) + bpf.IPv4Seen + bpf.IPv6Seen,
			"ipv4_packets":         atomic.LoadUint64(&stats.IPv4Packets) + bpf.IPv4Seen,
			"ipv6_packets":         atomic.LoadUint64(&stats.IPv6Packets) + bpf.IPv6Seen,
			"ttl_modified":         atomic.LoadUint64(&stats.TTLModified) + bpf.IPv4Rewritten + bpf.IPv6Rewritten,
			"ttl_engine":           engine,
			"ttl_engine_setting":   c.TtlEngine,
			"ttl_engine_error":     engineErr,
			"tcp_split_packets":    atomic.LoadUint64(&stats.TCPSplitPkts),
			"split_send_errors":    atomic.LoadUint64(&stats.SplitSendErrors),
			"doh_queries":          atomic.LoadUint64(&stats.DoHQueries),
			"dns_cache_hits":       atomic.LoadUint64(&stats.DNSCacheHits),
			"dns_fallback_queries": atomic.LoadUint64(&stats.DNSFallbackQueries),
			"dns_plain_queries":    atomic.LoadUint64(&stats.DNSPlainQueries),
			"dns_last_fallback":    stats.LastDNSFallback.Load(),
			"target_ttl":           c.TargetTTL,
			"tcp_split_enabled":    c.TcpSplit,
			"block_quic":           c.BlockQUIC,
			"fake_packet_enabled":  c.FakePacket,
			"fake_ttl":             c.FakeTTL,
			"fake_sni":             c.FakeSNI,
			"fake_fooling":         c.FakeFooling,
			"split_disorder":       c.SplitDisorder,
			"split_exclude_apps":   c.SplitExcludeApps,
			"fake_packets":         atomic.LoadUint64(&stats.FakePackets),
			"bufferbloat_qos":      c.BufferbloatQoS,
			"doh_enabled":          c.DohEnabled,
			"doh_local":            c.DohLocal,
			"private_dns_mode":     pdns.Mode,
			"private_dns_host":     pdns.Host,
			"doh_provider":         c.DohProvider,
			"version":              info.Version,
			"version_code":         info.VersionCode,
			"updated_at":           time.Now().Format(time.RFC3339),
		}
		_ = json.NewEncoder(w).Encode(body)
	}
}

// indexHandler serves the dashboard. When the companion app sends a nonce,
// the response carries a MAC over the exact page bytes (see pageMAC).
func indexHandler(token string, embedded []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := embedded
		if len(page) == 0 {
			data, err := os.ReadFile(module.WebrootFile())
			if err != nil {
				http.Error(w, "dashboard not found", http.StatusNotFound)
				return
			}
			page = data
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if nonce := r.Header.Get(pageNonceHeader); token != "" && validNonce(nonce) {
			w.Header().Set(pageMACHeader, pageMAC(token, nonce, page))
		}
		_, _ = w.Write(page)
	}
}

// appsHandler serves GET /api/apps: the installed apps, for the dashboard's
// picker of apps whose handshakes are never split.
func appsHandler(list func() ([]apps.App, error)) http.HandlerFunc {
	return requireTrustedLocal(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		installed, err := list()
		if err != nil {
			logging.Logf("list apps: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "can't list the installed apps")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(installed)
	})
}

// Start serves the dashboard and API on loopback in the background.
func Start(info Info) {
	token, err := createWebUIToken()
	if err != nil {
		// Without a token only UID-authorized callers (the app) can save.
		logging.Logf("web UI token: %v", err)
	}
	auth := newWriteAuthorizer(token)

	mux := http.NewServeMux()
	mux.HandleFunc("/", requireTrustedLocal(indexHandler(token, info.Page)))
	mux.HandleFunc("/api/stats", requireTrustedLocal(StatsHandler(info)))
	mux.HandleFunc("/api/config", configHandler(module.ConfigPath, auth.allowed))
	mux.HandleFunc("/api/apps", appsHandler(apps.List))

	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", config.WebPort),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil {
			logging.Logf("web UI server stopped: %v", err)
		}
	}()
}
