// Package reqauth verifies the signed request token that the tenant auth
// Worker attaches to every directory bridge call.
//
// # Claim profile (Worker-side contract)
//
// The Worker sends `Authorization: Bearer <JWT>` on every request, including
// GET /v1/health. The JWT is a compact JWS signed with the tenant's existing
// token-signing key (the key published at <issuer>/.well-known/jwks.json).
//
// JOSE header:
//
//	alg  "ES256"               exactly; every other value is rejected
//	typ  "sigilen-bridge+jwt"  exactly
//	kid  required; selects the P-256 key from the issuer JWKS
//	     (no "jwk", "jku", "x5u" or "crit" headers; an "x5c" header is
//	     ignored and never used to select or trust a key)
//
// Claims:
//
//	iss          the tenant issuer, byte-for-byte equal to the bridge's
//	             configured issuer (never discovered from the token)
//	aud          string or array containing "urn:sigilen:connector:<connector_id>"
//	iat          required, NumericDate, not more than 30 s in the future
//	exp          required, NumericDate; now <= exp + 30 s; 0 < exp - iat <= 120 s
//	nbf          optional; if present, now >= nbf - 30 s
//	jti          required, unique per request, at most 256 characters; the
//	             bridge rejects a jti it has already accepted within its
//	             lifetime (in-memory cache; full cache fails closed)
//	htm          the HTTP method, e.g. "GET" or "POST"
//	htu_path     the request path exactly as sent, e.g. "/v1/search" (no query
//	             string; the bridge rejects requests that carry one)
//	body_sha256  base64url (no padding) SHA-256 of the exact request body
//	             bytes; for a request without a body, of the empty string:
//	             "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
//
// The Worker should mint a fresh token per request with exp - iat of about
// 60 s. The request body is capped at MaxBodyBytes.
package reqauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/egress"
)

// Profile constants.
const (
	TokenType           = "sigilen-bridge+jwt"
	AudiencePrefix      = "urn:sigilen:connector:"
	MaxLifetime         = 120 * time.Second
	ClockSkew           = 30 * time.Second
	MaxBodyBytes        = 1 << 20
	maxTokenBytes       = 8 << 10
	maxJTILength        = 256
	JWKSPath            = "/.well-known/jwks.json"
	DefaultJWKSCacheTTL = 10 * time.Minute
	defaultMinFetch     = 30 * time.Second
	defaultReplay       = 10000
)

// Error is a verification failure. Reason is a stable snake_case code for
// server logs; it must never be returned to the client.
type Error struct {
	Reason string
}

func (e *Error) Error() string { return "reqauth: " + e.Reason }

func fail(reason string) error { return &Error{Reason: reason} }

// Config configures a Verifier.
type Config struct {
	// Issuer is the pinned tenant issuer (https).
	Issuer string
	// ConnectorID determines the required audience.
	ConnectorID string
	// HTTPClient fetches the JWKS. Nil uses a client with a 5 s timeout
	// that never follows redirects. When set, redirects are still refused.
	HTTPClient *http.Client
	// Now overrides the clock (tests).
	Now func() time.Time
	// JWKSCacheTTL defaults to 10 minutes.
	JWKSCacheTTL time.Duration
	// JWKSMinRefreshInterval bounds JWKS fetches (default 30 s), so an
	// unknown kid cannot force unbounded fetches.
	JWKSMinRefreshInterval time.Duration
	// ReplayCacheSize bounds remembered jti values (default 10000).
	ReplayCacheSize int
	// OnJWKSFetch, when not nil, is called after every JWKS fetch attempt
	// with whether it succeeded and the key ids of the usable keys (sorted;
	// empty on failure). It runs with the key cache locked and must not
	// block.
	OnJWKSFetch func(ok bool, kids []string)
}

// Verifier checks request tokens.
type Verifier struct {
	issuer   string
	audience string
	now      func() time.Time
	jwks     *jwksCache
	replay   *replayCache
}

// Verified is the result of a successful verification.
type Verified struct {
	// Body is the request body, read once and size-capped. Handlers must use
	// it instead of reading r.Body.
	Body []byte
	// JTI identifies the request token (safe to log).
	JTI string
	// KeyID is the signing key id (safe to log).
	KeyID string
}

// New returns a Verifier.
func New(cfg Config) (*Verifier, error) {
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("reqauth: issuer must be an https URL")
	}
	if cfg.ConnectorID == "" {
		return nil, errors.New("reqauth: connector id is required")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	size := cfg.ReplayCacheSize
	if size <= 0 {
		size = defaultReplay
	}
	return &Verifier{
		issuer:   cfg.Issuer,
		audience: AudiencePrefix + cfg.ConnectorID,
		now:      now,
		jwks:     newJWKSCache(cfg.Issuer, cfg.HTTPClient, now, cfg.JWKSCacheTTL, cfg.JWKSMinRefreshInterval, cfg.OnJWKSFetch),
		replay:   newReplayCache(size),
	}, nil
}

// jwksClient returns the client for JWKS fetches: base (or a proxy-aware
// default) with a 5 s timeout when none is set, and redirects refused.
func jwksClient(base *http.Client) *http.Client {
	client := egress.Client(5 * time.Second)
	if base != nil {
		c := *base
		if c.Timeout == 0 {
			c.Timeout = 5 * time.Second
		}
		client = &c
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client
}

// FetchJWKS fetches the issuer's JWKS once, exactly as the verifier does
// (https issuer only, no redirects, size cap, P-256 signing keys only), and
// returns the number of usable keys. It is for diagnostics; it keeps no
// state. client may be nil.
func FetchJWKS(ctx context.Context, issuer string, client *http.Client) (int, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return 0, errors.New("reqauth: issuer must be an https URL")
	}
	return fetchJWKSOnce(ctx, issuer, client)
}

// FetchJWKSLoopbackHTTP is FetchJWKS for a caller whose own rule also allows
// an http issuer on a loopback address (network login's local trials). Any
// other http issuer is refused, as in FetchJWKS.
func FetchJWKSLoopbackHTTP(ctx context.Context, issuer string, client *http.Client) (int, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return 0, errors.New("reqauth: issuer must be an https URL")
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return 0, errors.New("reqauth: issuer must be an https URL")
		}
		return fetchJWKSOnce(ctx, issuer, client)
	}
	return FetchJWKS(ctx, issuer, client)
}

func fetchJWKSOnce(ctx context.Context, issuer string, client *http.Client) (int, error) {
	c := &jwksCache{url: strings.TrimSuffix(issuer, "/") + JWKSPath, client: jwksClient(client)}
	keys, err := c.fetch(ctx)
	if err != nil {
		return 0, err
	}
	return len(keys), nil
}

type bindingClaims struct {
	HTM        string `json:"htm"`
	HTUPath    string `json:"htu_path"`
	BodySHA256 string `json:"body_sha256"`
}

// Verify authenticates r. On success it returns the request body (read once,
// capped at MaxBodyBytes). Every failure is an *Error.
func (v *Verifier) Verify(ctx context.Context, r *http.Request) (*Verified, error) {
	token, err := bearer(r)
	if err != nil {
		return nil, err
	}
	var std jwt.Claims
	var bind bindingClaims
	kid, err := v.jwks.verify(ctx, token, TokenType, &std, &bind)
	if err != nil {
		return nil, err
	}

	now := v.now()
	if std.Issuer != v.issuer {
		return nil, fail("bad_iss")
	}
	if !std.Audience.Contains(v.audience) {
		return nil, fail("bad_aud")
	}
	if std.Expiry == nil || std.IssuedAt == nil {
		return nil, fail("missing_exp_or_iat")
	}
	exp, iat := std.Expiry.Time(), std.IssuedAt.Time()
	if now.After(exp.Add(ClockSkew)) {
		return nil, fail("expired")
	}
	if iat.After(now.Add(ClockSkew)) {
		return nil, fail("iat_in_future")
	}
	if life := exp.Sub(iat); life <= 0 || life > MaxLifetime {
		return nil, fail("lifetime_too_long")
	}
	if std.NotBefore != nil && now.Add(ClockSkew).Before(std.NotBefore.Time()) {
		return nil, fail("not_yet_valid")
	}
	if std.ID == "" || len(std.ID) > maxJTILength {
		return nil, fail("missing_jti")
	}

	if bind.HTM != r.Method {
		return nil, fail("htm_mismatch")
	}
	if r.URL.RawQuery != "" || bind.HTUPath != r.URL.EscapedPath() {
		return nil, fail("htu_mismatch")
	}
	body, err := readBody(r)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(want), []byte(bind.BodySHA256)) != 1 {
		return nil, fail("body_hash_mismatch")
	}

	// Record the jti last so that only fully valid tokens consume cache
	// space. The entry lives until the token can no longer be accepted.
	if reason := v.replay.add(std.ID, exp.Add(ClockSkew), now); reason != "" {
		return nil, fail(reason)
	}
	return &Verified{Body: body, JTI: std.ID, KeyID: kid}, nil
}

func bearer(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", fail("missing_authorization")
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
		return "", fail("malformed_authorization")
	}
	if len(token) > maxTokenBytes {
		return "", fail("token_too_large")
	}
	return token, nil
}

func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return []byte{}, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, fail("body_read_error")
	}
	if len(body) > MaxBodyBytes {
		return nil, fail("body_too_large")
	}
	return body, nil
}

// usableKey accepts only public P-256 signing keys usable with ES256.
func usableKey(k jose.JSONWebKey) (*ecdsa.PublicKey, bool) {
	if k.KeyID == "" || !k.IsPublic() {
		return nil, false
	}
	if k.Use != "" && k.Use != "sig" {
		return nil, false
	}
	if k.Algorithm != "" && k.Algorithm != string(jose.ES256) {
		return nil, false
	}
	pub, ok := k.Key.(*ecdsa.PublicKey)
	if !ok || pub.Curve == nil || pub.Curve.Params().Name != "P-256" {
		return nil, false
	}
	return pub, true
}
