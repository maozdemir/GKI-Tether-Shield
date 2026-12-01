//go:build linux

package config

import (
	"strings"
)

// DoHProvider describes a DoH resolver. The URL uses the provider's real
// hostname so TLS certificates are verified against it; the connection is
// dialed straight to the pinned IP so no bootstrap DNS lookup is needed.
type DoHProvider struct {
	URL  string
	Host string
	IP   string
}

var DoHProviders = map[string]DoHProvider{
	"cloudflare": {URL: "https://cloudflare-dns.com/dns-query", Host: "cloudflare-dns.com", IP: "1.1.1.1"},
	"quad9":      {URL: "https://dns.quad9.net/dns-query", Host: "dns.quad9.net", IP: "9.9.9.9"},
	"google":     {URL: "https://dns.google/dns-query", Host: "dns.google", IP: "8.8.8.8"},
	"adguard":    {URL: "https://dns.adguard-dns.com/dns-query", Host: "dns.adguard-dns.com", IP: "94.140.14.14"},
}

const DefaultDoHProvider = "cloudflare"

func LookupDoHProvider(name string) (DoHProvider, bool) {
	p, ok := DoHProviders[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}
