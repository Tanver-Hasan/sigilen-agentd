// Package listener holds what the agent's network login interfaces (packages
// radius and ldapserver) share: the rules for their config files and their
// rate gate.
package listener

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
)

const maxConfigBytes = 64 << 10

var connectorIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ReadConfig returns the content of a config file.
func ReadConfig(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxConfigBytes {
		return nil, errors.New("file is too large")
	}
	return raw, nil
}

// DecodeConfig reads one JSON object without unknown members into v.
func DecodeConfig(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("invalid JSON: data after the object")
	}
	return nil
}

// BindAddress reads the address to listen on. The unspecified address
// (0.0.0.0 or ::) needs allowAll.
func BindAddress(s string, allowAll bool) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, errors.New("bind_address is required: name the exact address of this host that the devices or applications use")
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return ip, fmt.Errorf("bind_address %q must be an IP address", s)
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() && !allowAll {
		return ip, errors.New("bind_address is every interface of this host: name one address, or set allow_all_interfaces to true")
	}
	if ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return ip, fmt.Errorf("bind_address %q must be an address of this host", s)
	}
	return ip, nil
}

// CheckTenant checks the two members that name the tenant and this agent.
func CheckTenant(issuer, connectorID string) error {
	if err := netauth.CheckIssuer(issuer); err != nil {
		return err
	}
	if !connectorIDPattern.MatchString(connectorID) {
		return errors.New("connector_id is missing or not a connector id")
	}
	return nil
}

// InRange gives a member that is absent (0) its default and checks that it
// is between 1 and most.
func InRange(name string, v *int, def, most int) error {
	if *v == 0 {
		*v = def
	}
	if *v < 1 || *v > most {
		return fmt.Errorf("%s must be between 1 and %d", name, most)
	}
	return nil
}

// RateGate is one token bucket for each device or application: perMinute
// requests at once, refilled evenly.
type RateGate struct {
	perMinute float64
	mu        sync.Mutex
	buckets   map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

// NewRateGate returns a gate that lets perMinute requests through.
func NewRateGate(perMinute int) *RateGate {
	return &RateGate{perMinute: float64(max(1, perMinute)), buckets: map[string]*bucket{}}
}

// Allow takes one request of id.
func (g *RateGate) Allow(id string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.buckets[id]
	if !ok {
		if len(g.buckets) >= 1024 { // devices come and go; a full bucket is no loss
			for id, o := range g.buckets {
				if now.Sub(o.at) >= time.Minute {
					delete(g.buckets, id)
				}
			}
		}
		b = &bucket{tokens: g.perMinute, at: now}
		g.buckets[id] = b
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
