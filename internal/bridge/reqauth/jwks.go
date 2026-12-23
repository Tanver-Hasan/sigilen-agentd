package reqauth

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const maxJWKSBytes = 256 << 10

// jwksCache holds the issuer's ES256 keys. It fails closed: when the cache is
// older than ttl and cannot be refreshed, no key is returned. Fetches are
// serialized and at most one happens per minFetch interval.
type jwksCache struct {
	url      string
	client   *http.Client
	ttl      time.Duration
	minFetch time.Duration
	now      func() time.Time
	onFetch  func(ok bool, kids []string)

	mu          sync.Mutex
	keys        map[string]*ecdsa.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
	fetches     int
}

// newJWKSCache returns the cache for issuer's published keys. client may be
// nil; ttl and minFetch have defaults when not positive.
func newJWKSCache(issuer string, client *http.Client, now func() time.Time, ttl, minFetch time.Duration, onFetch func(bool, []string)) *jwksCache {
	if ttl <= 0 {
		ttl = DefaultJWKSCacheTTL
	}
	if minFetch <= 0 {
		minFetch = defaultMinFetch
	}
	return &jwksCache{
		url:      strings.TrimSuffix(issuer, "/") + JWKSPath,
		client:   jwksClient(client),
		ttl:      ttl,
		minFetch: minFetch,
		now:      now,
		onFetch:  onFetch,
	}
}

// verify checks a compact JWS with the issuer's keys and decodes its claims
// into claims: alg exactly ES256, typ exactly typ, a kid that names one of
// the issuer's keys, and no header that brings a key along (jwk, jku, x5u) or
// asks for an extension (crit). It returns the kid. It checks no claim.
func (c *jwksCache) verify(ctx context.Context, token, typ string, claims ...any) (string, error) {
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return "", fail("malformed_or_disallowed_alg")
	}
	if len(tok.Headers) != 1 {
		return "", fail("bad_header")
	}
	h := tok.Headers[0]
	if h.Algorithm != string(jose.ES256) {
		return "", fail("bad_alg")
	}
	if got, _ := h.ExtraHeaders[jose.HeaderType].(string); got != typ {
		return "", fail("bad_typ")
	}
	if h.JSONWebKey != nil {
		return "", fail("embedded_key")
	}
	for _, k := range []jose.HeaderKey{"crit", "jku", "x5u"} {
		if _, ok := h.ExtraHeaders[k]; ok {
			return "", fail("disallowed_header")
		}
	}
	if h.KeyID == "" {
		return "", fail("missing_kid")
	}
	key, reason := c.key(ctx, h.KeyID)
	if key == nil {
		return "", fail(reason)
	}
	if err := tok.Claims(key, claims...); err != nil {
		return "", fail("bad_signature")
	}
	return h.KeyID, nil
}

// KeySet verifies other tokens signed by a tenant issuer (network login's
// decisions and device lists, package netauth) with the same key handling as
// the bridge's request tokens: keys only from <issuer>/.well-known/jwks.json,
// cached, fetches rate limited, no redirects, and no key at all when the
// cache is too old to trust.
type KeySet struct{ cache *jwksCache }

// NewKeySet returns the keys of issuer, which the caller has validated and
// pinned. client may be nil (the agent's proxy-aware client), now too.
func NewKeySet(issuer string, client *http.Client, now func() time.Time) *KeySet {
	if now == nil {
		now = time.Now
	}
	return &KeySet{cache: newJWKSCache(issuer, client, now, 0, 0, nil)}
}

// Verify checks token's header and signature (exactly as for a request
// token, but for the given typ) and decodes its claims into claims. Every
// failure is an *Error. The caller bounds token's size and checks every
// claim.
func (s *KeySet) Verify(ctx context.Context, token, typ string, claims ...any) error {
	_, err := s.cache.verify(ctx, token, typ, claims...)
	return err
}

func (c *jwksCache) key(ctx context.Context, kid string) (*ecdsa.PublicKey, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.keys == nil || now.Sub(c.fetchedAt) >= c.ttl {
		if c.mayFetch(now) {
			c.refresh(ctx, now)
		}
		if c.keys == nil || now.Sub(c.fetchedAt) >= c.ttl {
			return nil, "jwks_unavailable"
		}
	}
	if k, ok := c.keys[kid]; ok {
		return k, ""
	}
	// Unknown kid: the issuer may have rotated. Refresh once, rate-limited.
	if c.mayFetch(now) {
		c.refresh(ctx, now)
		if k, ok := c.keys[kid]; ok {
			return k, ""
		}
	}
	return nil, "unknown_kid"
}

func (c *jwksCache) mayFetch(now time.Time) bool {
	return c.lastAttempt.IsZero() || now.Sub(c.lastAttempt) >= c.minFetch
}

// refresh replaces the key set on success and keeps the old one on failure.
func (c *jwksCache) refresh(ctx context.Context, now time.Time) {
	c.lastAttempt = now
	c.fetches++
	keys, err := c.fetch(ctx)
	if c.onFetch != nil {
		kids := make([]string, 0, len(keys))
		for kid := range keys {
			kids = append(kids, kid)
		}
		sort.Strings(kids)
		c.onFetch(err == nil, kids)
	}
	if err != nil {
		return
	}
	c.keys = keys
	c.fetchedAt = now
}

func (c *jwksCache) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	// Detach from the caller's cancellation (the result serves every waiter)
	// but keep its values; the client timeout bounds the request.
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("jwks: unexpected status")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxJWKSBytes {
		return nil, errors.New("jwks: response too large")
	}
	// Decode each key separately: the issuer also publishes keys this
	// bridge cannot use (for example ML-DSA), which must not break parsing.
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	keys := make(map[string]*ecdsa.PublicKey)
	for _, rk := range set.Keys {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(rk); err != nil {
			continue
		}
		if pub, ok := usableKey(k); ok {
			if _, dup := keys[k.KeyID]; !dup {
				keys[k.KeyID] = pub
			}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks: no usable ES256 keys")
	}
	return keys, nil
}

// replayCache remembers accepted jti values until they expire. It is bounded;
// when it is full of unexpired entries new tokens are refused (fail closed).
type replayCache struct {
	mu      sync.Mutex
	max     int
	entries map[string]time.Time
}

func newReplayCache(max int) *replayCache {
	return &replayCache{max: max, entries: make(map[string]time.Time)}
}

// add records jti until expires. It returns a failure reason or "".
func (c *replayCache) add(jti string, expires, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.entries[jti]; ok && now.Before(exp) {
		return "replayed_jti"
	}
	if len(c.entries) >= c.max {
		for k, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			return "replay_cache_full"
		}
	}
	c.entries[jti] = expires
	return ""
}
