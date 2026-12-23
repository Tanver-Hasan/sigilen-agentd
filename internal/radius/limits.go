package radius

import (
	"net/netip"
	"sync"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius/wire"
)

// Bounds of the store of answers. A device repeats a request for well under
// a minute; an entry lives longer than that plus the longest decision.
const (
	answerTTL  = 90 * time.Second
	maxAnswers = 8192
)

// requestKey identifies one request: a repeat of it has the same source
// address and port, identifier and Request Authenticator.
type requestKey struct {
	device        string
	source        netip.AddrPort
	id            byte
	authenticator [16]byte
}

func keyOf(device string, from netip.AddrPort, p *wire.Packet) requestKey {
	return requestKey{device, from, p.Identifier, p.Authenticator}
}

type stored struct {
	expires time.Time
	done    bool
	answer  []byte // nil: the request got no answer
}

// answers remembers every request that was decided or is being decided, so
// that a repeat never causes a second decision. When it is full of live
// entries it takes no new request: evicting one could decide it twice.
type answers struct {
	mu    sync.Mutex
	m     map[requestKey]*stored
	order []requestKey // by expiry
}

func newAnswers() *answers { return &answers{m: map[requestKey]*stored{}} }

// find returns the state of a request already seen.
func (a *answers) find(k requestKey, now time.Time) (answer []byte, done, seen bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prune(now)
	s, ok := a.m[k]
	if !ok {
		return nil, false, false
	}
	return s.answer, s.done, true
}

// begin records a new request. It is false when the store is full.
func (a *answers) begin(k requestKey, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prune(now)
	if len(a.m) >= maxAnswers {
		return false
	}
	a.m[k] = &stored{expires: now.Add(answerTTL)}
	a.order = append(a.order, k)
	return true
}

// finish stores the answer, nil for none.
func (a *answers) finish(k requestKey, answer []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.m[k]; ok {
		s.done, s.answer = true, answer
	}
}

func (a *answers) prune(now time.Time) {
	n := 0
	for n < len(a.order) && !now.Before(a.m[a.order[n]].expires) {
		delete(a.m, a.order[n])
		n++
	}
	a.order = a.order[n:]
}

// rateGate is one token bucket for each device: perMinute requests at once,
// refilled evenly. Used by the read loop only.
type rateGate struct {
	perMinute float64
	buckets   map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newRateGate(perMinute int) *rateGate {
	return &rateGate{perMinute: float64(perMinute), buckets: map[string]*bucket{}}
}

func (g *rateGate) allow(device string, now time.Time) bool {
	b, ok := g.buckets[device]
	if !ok {
		if len(g.buckets) >= 1024 { // devices come and go; a full bucket is no loss
			for id, o := range g.buckets {
				if now.Sub(o.at) >= time.Minute {
					delete(g.buckets, id)
				}
			}
		}
		b = &bucket{tokens: g.perMinute, at: now}
		g.buckets[device] = b
	}
	if d := now.Sub(b.at); d > 0 {
		b.tokens = min(g.perMinute, b.tokens+d.Minutes()*g.perMinute)
		b.at = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
