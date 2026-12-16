//go:build linux

// Package dnsproxy answers redirected DNS queries over DoH.
package dnsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
	"github.com/maozdemir/GKI-Tether-Shield/internal/logging"
	"github.com/maozdemir/GKI-Tether-Shield/internal/netif"
	"github.com/maozdemir/GKI-Tether-Shield/internal/stats"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const dohMaxResponseBytes = 64 * 1024

// pinnedDoHAddr maps "host:port" of a known DoH provider to "ip:port".
// Unknown hosts are refused so the client can never be steered elsewhere.
func pinnedDoHAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid DoH address %q: %w", addr, err)
	}
	for _, p := range config.DoHProviders {
		if p.Host == host {
			return net.JoinHostPort(p.IP, port), nil
		}
	}
	return "", fmt.Errorf("refusing to dial unknown DoH host %q", host)
}

var dohDialer = &net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}

var dohClient = &http.Client{
	Timeout: 3 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			pinned, err := pinnedDoHAddr(addr)
			if err != nil {
				return nil, err
			}
			return dohDialer.DialContext(ctx, network, pinned)
		},
	},
}

// androidCertDirs lists where Android keeps trusted root CAs. Go only adds
// these automatically for GOOS=android, but the daemon is built as GOOS=linux.
// User-installed CAs (/data/misc/keychain/certs-added) are deliberately excluded:
// they are how corporate/carrier TLS interception works, and Android apps
// targeting API 24+ do not trust them by default either.
const androidCertDirs = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"

func ConfigureAndroidCertDirs() {
	if os.Getenv("SSL_CERT_DIR") == "" {
		_ = os.Setenv("SSL_CERT_DIR", androidCertDirs)
	}
}

func currentDoHProvider() config.DoHProvider {
	if p, ok := config.LookupDoHProvider(config.Snapshot().DohProvider); ok {
		return p
	}
	return config.DoHProviders[config.DefaultDoHProvider]
}

func queryDoH(query []byte) ([]byte, error) {
	p := currentDoHProvider()
	req, err := http.NewRequest(http.MethodPost, p.URL, bytes.NewReader(query))
	if err != nil {
		return nil, fmt.Errorf("build DoH request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := dohClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH request to %s: %w", p.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH %s returned status %d", p.Host, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dohMaxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read DoH response: %w", err)
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("DoH %s returned a truncated response", p.Host)
	}
	return body, nil
}

// plainDNSUpstream is used when DoH is disabled or fails. A var so tests
// can point it at a local server.
var plainDNSUpstream = "1.1.1.1:53"

const plainDNSTimeout = 2 * time.Second

// plainDialer marks its sockets with netif.InjectMark. With DOH_LOCAL,
// service.sh redirects the phone's own port-53 traffic to this proxy and
// skips marked packets, so the proxy's plain queries are not sent back to it.
// Marking needs root (CAP_NET_ADMIN); without it (tests) the socket is
// left unmarked.
var plainDialer = &net.Dialer{
	Timeout: plainDNSTimeout,
	Control: func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, netif.InjectMark); err != nil &&
				os.Geteuid() == 0 {
				if ok, _ := markLogLimiter.Allow(time.Now()); ok {
					logging.Logf("mark plain DNS socket: %v", err)
				}
			}
		})
	},
}

var markLogLimiter = logging.NewLimiter(1, time.Hour)

// resolvePlainUDP sends query to plainDNSUpstream and returns the first
// reply whose transaction ID matches and has the QR (response) bit set, so
// stray or spoofed datagrams are ignored.
func resolvePlainUDP(query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, fmt.Errorf("query too short")
	}
	conn, err := plainDialer.Dial("udp", plainDNSUpstream)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", plainDNSUpstream, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(plainDNSTimeout))
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("send to %s: %w", plainDNSUpstream, err)
	}

	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("read from %s: %w", plainDNSUpstream, err)
		}
		if n >= 12 && buf[0] == query[0] && buf[1] == query[1] && buf[2]&0x80 != 0 {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

// resolveDNS answers a redirected client query. iptables keeps redirecting
// port 53 here even when DoH is switched off, so queries must still be
// answered (in plain DNS) rather than dropped.
func resolveDNS(query []byte) ([]byte, error) {
	if config.Snapshot().DohEnabled {
		return resolveDoH(query)
	}
	atomic.AddUint64(&stats.DNSPlainQueries, 1)
	return resolvePlainUDP(query)
}

var dnsLogLimiter = logging.NewLimiter(3, time.Minute)

// resolveFallback answers in plain DNS after DoH failed, and records it:
// the user chose encrypted DNS, so silently downgrading is not acceptable.
func resolveFallback(query []byte, dohErr error) ([]byte, error) {
	atomic.AddUint64(&stats.DNSFallbackQueries, 1)
	stats.LastDNSFallback.Store(dnsNow().Unix())
	if ok, suppressed := dnsLogLimiter.Allow(time.Now()); ok {
		logging.Logf("DoH failed, answering in plain DNS (%d similar suppressed): %v", suppressed, dohErr)
	}
	return resolvePlainUDP(query)
}

// answerDNS resolves query, or returns a SERVFAIL for it when no upstream
// answered. Without a reply the client would wait out its own timeout
// (several seconds per attempt) before trying again; SERVFAIL lets it move
// on at once. nil means the query was not even a parsable DNS query.
func answerDNS(query []byte) []byte {
	if resp, err := resolveDNS(query); err == nil && len(resp) > 0 {
		return resp
	}
	return servFail(query)
}

// servFail builds a SERVFAIL response echoing query's ID, opcode, RD bit
// and question.
func servFail(query []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 h.ID,
		Response:           true,
		OpCode:             h.OpCode,
		RecursionDesired:   h.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeServerFailure,
	})
	if q, err := p.Question(); err == nil {
		if b.StartQuestions() != nil || b.Question(q) != nil {
			return nil
		}
	}
	resp, err := b.Finish()
	if err != nil {
		return nil
	}
	return resp
}

const (
	maxConcurrentDNSQueries = 256
	maxConcurrentDNSConns   = 64
)

var (
	dnsQuerySlots = make(chan struct{}, maxConcurrentDNSQueries)
	dnsConnSlots  = make(chan struct{}, maxConcurrentDNSConns)
	dnsTCPTimeout = 5 * time.Second
)

// tryAcquire takes a slot without blocking; release with <-sem.
func tryAcquire(sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

// udpListener reads queries together with the address each was sent to and
// answers from that same address. A socket bound to the wildcard address
// would otherwise pick the reply's source from the route back to the
// client. For the phone's own DNS (DOH_LOCAL) that breaks every lookup:
// iptables redirects a query for the carrier's server to 127.0.0.1, the
// route back to the phone's address gives a source of that address, not
// 127.0.0.1, so conntrack doesn't recognise the reply and doesn't restore
// the carrier server's address, and the app's resolver, which only accepts
// answers from the server it asked, drops it.
type udpListener interface {
	readQuery(buf []byte) (n int, to net.IP, ifIndex int, from net.Addr, err error)
	answer(resp []byte, from net.IP, ifIndex int, to net.Addr) error
	Close() error
}

type udp4Listener struct{ *ipv4.PacketConn }

func (l udp4Listener) readQuery(buf []byte) (int, net.IP, int, net.Addr, error) {
	n, cm, src, err := l.ReadFrom(buf)
	if cm == nil {
		return n, nil, 0, src, err
	}
	return n, cm.Dst, cm.IfIndex, src, err
}

func (l udp4Listener) answer(resp []byte, from net.IP, _ int, to net.Addr) error {
	var cm *ipv4.ControlMessage
	if from != nil {
		cm = &ipv4.ControlMessage{Src: from}
	}
	_, err := l.WriteTo(resp, cm, to)
	return err
}

type udp6Listener struct{ *ipv6.PacketConn }

func (l udp6Listener) readQuery(buf []byte) (int, net.IP, int, net.Addr, error) {
	n, cm, src, err := l.ReadFrom(buf)
	if cm == nil {
		return n, nil, 0, src, err
	}
	return n, cm.Dst, cm.IfIndex, src, err
}

func (l udp6Listener) answer(resp []byte, from net.IP, ifIndex int, to net.Addr) error {
	var cm *ipv6.ControlMessage
	if from != nil {
		cm = &ipv6.ControlMessage{Src: from}
		if from.IsLinkLocalUnicast() {
			cm.IfIndex = ifIndex // a link-local source needs its link
		}
	}
	_, err := l.WriteTo(resp, cm, to)
	return err
}

func serveDNSUDP(conn udpListener) {
	buf := make([]byte, 4096)
	for {
		n, dst, ifIndex, clientAddr, err := conn.readQuery(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// Under a flood, drop queries instead of piling up goroutines;
		// clients retry.
		if n < 12 || !tryAcquire(dnsQuerySlots) {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-dnsQuerySlots }()
			if resp := answerDNS(q); len(resp) > 0 {
				_ = conn.answer(resp, dst, ifIndex, clientAddr)
			}
		}()
	}
}

// serveDNSTCPConn answers one length-prefixed query, bounded by a deadline
// so idle or slow clients cannot hold the connection open.
func serveDNSTCPConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(dnsTCPTimeout))

	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return
	}
	q := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(c, q); err != nil {
		return
	}
	resp := answerDNS(q)
	if len(resp) == 0 || len(resp) > 0xffff {
		return
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
	_, _ = c.Write(append(out, resp...))
}

func serveDNSTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !tryAcquire(dnsConnSlots) {
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-dnsConnSlots }()
			serveDNSTCPConn(c)
		}()
	}
}

// dnsListeners are the proxy's sockets: UDP for IPv4 and for IPv6 (when the
// kernel has IPv6) and a dual-stack TCP listener, all on one port.
// service.sh only accepts this port from loopback and downstream interfaces
// (iptables and ip6tables), so no modem interface can reach it.
type dnsListeners struct {
	udp  []udpListener
	tcp  net.Listener
	port int
}

// listenDNS opens the proxy's sockets on port (0: any free port).
func listenDNS(port int) (*dnsListeners, error) {
	pc4, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, fmt.Errorf("DNS UDP listen on port %d: %w", port, err)
	}
	d := &dnsListeners{port: pc4.LocalAddr().(*net.UDPAddr).Port}
	v4 := ipv4.NewPacketConn(pc4)
	d.udp = append(d.udp, udp4Listener{v4})
	if err := v4.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true); err != nil {
		d.Close()
		return nil, fmt.Errorf("DNS UDP: IPv4 packet info: %w", err)
	}
	// udp6 is IPv6-only, so it doesn't collide with the IPv4 socket.
	if pc6, err := net.ListenPacket("udp6", fmt.Sprintf(":%d", d.port)); err == nil {
		v6 := ipv6.NewPacketConn(pc6)
		d.udp = append(d.udp, udp6Listener{v6})
		if err := v6.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true); err != nil {
			d.Close()
			return nil, fmt.Errorf("DNS UDP: IPv6 packet info: %w", err)
		}
	} else {
		logging.Logf("DNS UDP over IPv6 unavailable (IPv4 only): %v", err)
	}
	if d.tcp, err = net.Listen("tcp", fmt.Sprintf(":%d", d.port)); err != nil {
		d.Close()
		return nil, fmt.Errorf("DNS TCP listen on port %d: %w", d.port, err)
	}
	return d, nil
}

func (d *dnsListeners) serve() {
	for _, u := range d.udp {
		go serveDNSUDP(u)
	}
	go serveDNSTCP(d.tcp)
}

func (d *dnsListeners) Close() {
	for _, u := range d.udp {
		_ = u.Close()
	}
	if d.tcp != nil {
		_ = d.tcp.Close()
	}
}

func Start() {
	d, err := listenDNS(config.DNSPort)
	if err != nil {
		logging.Logf("%v", err)
		return
	}
	d.serve()
}
