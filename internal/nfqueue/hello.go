//go:build linux

package nfqueue

import (
	"encoding/binary"
	"slices"
	"sync"
	"time"

	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
)

// A TLS ClientHello with a post-quantum key share does not fit one packet, so
// the server name may arrive in a later one. The tracker keeps the bytes of
// such a hello, per connection, so that later segments can be cut where the
// name is. Packets are never held back.

const (
	maxTrackedHellos = 256
	maxHelloBytes    = tlsRecordHeaderLen + 16384 // the largest TLS record
	helloLifetime    = 5 * time.Second            // covers retransmissions
)

type trackedHello struct {
	startSeq uint32
	data     []byte // the stream from startSeq, without gaps
	need     int    // length of the whole TLS record
	expires  time.Time
}

type helloTracker struct {
	mu    sync.Mutex
	flows map[string]*trackedHello
}

func newHelloTracker() *helloTracker {
	return &helloTracker{flows: map[string]*trackedHello{}}
}

var hellos = newHelloTracker()

// tlsRecordLen is the full length of the TLS record data starts with.
func tlsRecordLen(data []byte) int {
	return tlsRecordHeaderLen + int(binary.BigEndian.Uint16(data[3:5]))
}

// start remembers the first segment of a hello that continues in later ones.
func (h *helloTracker) start(key string, seq uint32, data []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.flows, key)
	need := tlsRecordLen(data)
	if need <= len(data) || need > maxHelloBytes {
		return
	}
	now := time.Now()
	if len(h.flows) >= maxTrackedHellos {
		for k, f := range h.flows {
			if now.After(f.expires) {
				delete(h.flows, k)
			}
		}
	}
	for k := range h.flows { // still full: forget any one
		if len(h.flows) < maxTrackedHellos {
			break
		}
		delete(h.flows, k)
	}
	h.flows[key] = &trackedHello{startSeq: seq, data: slices.Clone(data), need: need, expires: now.Add(helloLifetime)}
}

func (h *helloTracker) forget(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.flows, key)
}

// extend adds a later segment to the connection's hello and returns the hello
// so far and where in it the segment starts. ok is false if the segment does
// not continue (or repeat) a tracked hello.
func (h *helloTracker) extend(key string, seq uint32, data []byte) (stream []byte, from int, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f, found := h.flows[key]
	if !found || time.Now().After(f.expires) {
		return nil, 0, false
	}
	from = int(int32(seq - f.startSeq)) // sequence numbers wrap
	if from <= 0 || from > len(f.data) || from >= f.need {
		return nil, 0, false
	}
	if from+len(data) > len(f.data) {
		// A new slice, so streams returned earlier never change.
		f.data = append(f.data[:from:from], data...)
	}
	return f.data, from, true
}

// serverName locates the host name of a TLS ClientHello or HTTP request.
func serverName(stream []byte) (start, length int, ok bool) {
	if start, length, ok = findTLSServerName(stream); ok {
		return start, length, true
	}
	return findHTTPHost(stream)
}

// cutPoints returns where to cut a hello or request, as ascending offsets
// into stream.
func cutPoints(stream []byte, c *config.Config) []int {
	var cuts []config.Cut
	switch c.SplitMode {
	case config.SplitModeCustom:
		cuts, _ = config.ParseCuts(c.SplitCuts) // validated when loaded
	case config.SplitModeFixed:
		cuts = []config.Cut{{Offset: max(c.SplitPos, 1)}}
	default:
		cuts = []config.Cut{{Offset: splitPosition(stream, c.SplitMode, c.SplitPos)}}
	}
	start, length, named := serverName(stream)
	var out []int
	for _, cut := range cuts {
		p := cut.Offset
		if cut.Anchor != "" {
			if !named {
				continue
			}
			switch cut.Anchor {
			case config.CutSNI:
				p += start
			case config.CutMidSNI:
				p += start + length/2
			case config.CutEndSNI:
				p += start + length
			}
		}
		if p > 0 && p < len(stream) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// segmentCuts returns where to cut one TCP segment's data, relative to it.
// Only segments of a ClientHello or HTTP request are cut.
func segmentCuts(key string, seq uint32, data []byte, c *config.Config) []int {
	tls := isTLSClientHello(data)
	if tls || isHTTPRequest(data) {
		if tls {
			hellos.start(key, seq, data)
		} else {
			hellos.forget(key)
		}
		cuts := cutPoints(data, c)
		// Nothing to anchor on yet: still cut the first packet.
		if len(cuts) == 0 && c.SplitPos > 0 && c.SplitPos < len(data) {
			cuts = []int{c.SplitPos}
		}
		return cuts
	}
	stream, from, ok := hellos.extend(key, seq, data)
	if !ok {
		return nil
	}
	var out []int
	for _, p := range cutPoints(stream, c) {
		if p > from && p < from+len(data) {
			out = append(out, p-from)
		}
	}
	return out
}
