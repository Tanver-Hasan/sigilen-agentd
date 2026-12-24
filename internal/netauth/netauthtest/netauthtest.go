// Package netauthtest is an in-process Sigilen tenant for tests of network
// login. It implements wire format 1.2 strictly: it refuses a request token
// or a body that breaks any rule, spends every jti once, and signs its
// answers with its own key, published at /.well-known/jwks.json. Its limits
// are literals on purpose: a changed constant in the agent must not change
// what the tenant accepts. No program imports it.
package netauthtest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
)

// Published example private keys (P-256) for worked vectors. They are public
// knowledge and must never sign anything real.
const (
	InterfaceScalar = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI" // RFC 7515 appendix A.3
	TenantScalar    = "ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE" // RFC 6979 appendix A.2.5
)

// FixedKey returns the key with the given base64url scalar.
func FixedKey(scalar string) *ecdsa.PrivateKey {
	raw, err := base64.RawURLEncoding.DecodeString(scalar)
	if err != nil {
		panic(err)
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		panic(err)
	}
	return key
}

// KID returns the RFC 7638 thumbprint of key.
func KID(key *ecdsa.PublicKey) string {
	tp, err := (&jose.JSONWebKey{Key: key}).Thumbprint(crypto.SHA256)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(tp)
}

// deterministic signs as RFC 6979 says (the standard library does when it
// gets no random source), so worked vectors do not change between runs.
type deterministic struct{ key *ecdsa.PrivateKey }

func (d deterministic) Public() crypto.PublicKey { return &d.key.PublicKey }

func (d deterministic) Sign(_ io.Reader, digest []byte, o crypto.SignerOpts) ([]byte, error) {
	return d.key.Sign(nil, digest, o)
}

// Sign returns a compact JWS over claims (a []byte is signed as it is).
func Sign(key *ecdsa.PrivateKey, typ string, claims any) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: cryptosigner.Opaque(deterministic{key})},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", KID(&key.PublicKey)))
	if err != nil {
		panic(err)
	}
	payload, ok := claims.([]byte)
	if !ok {
		if payload, err = json.Marshal(claims); err != nil {
			panic(err)
		}
	}
	obj, err := s.Sign(payload)
	if err != nil {
		panic(err)
	}
	out, err := obj.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return out
}

// Claims are the claims of a request token.
type Claims struct {
	Iss        string `json:"iss"`
	Aud        string `json:"aud"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
	Jti        string `json:"jti"`
	HTM        string `json:"htm"`
	HTUPath    string `json:"htu_path"`
	BodySHA256 string `json:"body_sha256"`
}

// VerifyRequest checks a request token as the tenant does, except for the
// reuse of its jti.
func VerifyRequest(token string, keys map[string]*ecdsa.PublicKey, issuer, connector, path string, body []byte, now time.Time) (*Claims, error) {
	obj, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, errors.New("malformed")
	}
	rawHeader, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	var header map[string]string
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return nil, errors.New("header is not three strings")
	}
	if len(header) != 3 || header["alg"] != "ES256" || header["typ"] != "sigilen-netauth+jwt" {
		return nil, errors.New("header")
	}
	key := keys[header["kid"]]
	if key == nil {
		return nil, errors.New("unknown kid")
	}
	payload, err := obj.Verify(key)
	if err != nil {
		return nil, errors.New("signature")
	}
	var c Claims
	if err := strict(payload, &c); err != nil {
		return nil, errors.New("claims")
	}
	sum := sha256.Sum256(body)
	switch at := now.Unix(); {
	case c.Iss != "urn:sigilen:connector:"+connector:
		return nil, errors.New("iss")
	case c.Aud != issuer:
		return nil, errors.New("aud")
	case c.Exp-c.Iat <= 0 || c.Exp-c.Iat > 120:
		return nil, errors.New("lifetime")
	case c.Iat > at+30 || c.Exp < at-30:
		return nil, errors.New("times")
	case c.Jti == "" || len(c.Jti) > 256:
		return nil, errors.New("jti")
	case c.HTM != "POST":
		return nil, errors.New("htm")
	case c.HTUPath != path:
		return nil, errors.New("htu_path")
	case c.BodySHA256 != base64.RawURLEncoding.EncodeToString(sum[:]):
		return nil, errors.New("body_sha256")
	}
	return &c, nil
}

// Body is the body of a decide request.
type Body struct {
	RequestID        string   `json:"request_id"`
	DeviceID         string   `json:"device_id"`
	Username         string   `json:"username"`
	Password         string   `json:"password"`
	State            *string  `json:"state"`
	CallingStationID *string  `json:"calling_station_id"`
	NASIdentifier    *string  `json:"nas_identifier"`
	Permits          *Permits `json:"permits"`
	Wire             string   `json:"wire"`
}

// Permits is what a request says the agent's host permits. Every member is
// required.
type Permits struct {
	VLAN        *bool   `json:"vlan"`
	ServiceType *bool   `json:"service_type"`
	VendorIDs   []int64 `json:"vendor_ids"`
}

func (p *Permits) valid() bool {
	if p == nil || p.VLAN == nil || p.ServiceType == nil || p.VendorIDs == nil || len(p.VendorIDs) > 16 {
		return false
	}
	last := int64(0)
	for _, id := range p.VendorIDs {
		if id <= last || id > 16777215 || id == 311 {
			return false
		}
		last = id
	}
	return true
}

// ConfigBody is the body of a config request.
type ConfigBody struct {
	Wire      string            `json:"wire"`
	Permits   *Permits          `json:"permits"`
	NotServed map[string]string `json:"not_served"`
}

func (c *ConfigBody) valid() bool {
	if c.Wire != "1.2" || !c.Permits.valid() || c.NotServed == nil || len(c.NotServed) > 200 {
		return false
	}
	for id, reason := range c.NotServed {
		if id == "" || !slices.Contains([]string{"disabled", "no_local_secret", "secret_unreadable", "fingerprint_mismatch"}, reason) {
			return false
		}
	}
	return true
}

func (b *Body) valid() bool {
	if b.Wire != "1.2" || !b.Permits.valid() || !uuid.MatchString(b.RequestID) || b.DeviceID == "" || b.Username == "" || len(b.Username) > 256 {
		return false
	}
	if b.State == nil && b.Password == "" || len(b.Password) > 128 {
		return false
	}
	return (b.State == nil || visible(*b.State)) && !tooLong(b.CallingStationID) && !tooLong(b.NASIdentifier)
}

// visible is 1 to 200 characters 0x21 to 0x7E.
func visible(s string) bool {
	return s != "" && len(s) <= 200 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// Device is one entry of the device list.
type Device struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	SecretFingerprint string   `json:"secret_fingerprint"`
	SourceAddresses   []string `json:"source_addresses"`
	MFAMode           string   `json:"mfa_mode"`
	Enabled           bool     `json:"enabled"`
}

// Behavior is what a test may change, through Tenant.Set.
type Behavior struct {
	// Off answers 404 to every route.
	Off bool
	// Down drops every connection without an answer.
	Down bool
	// Old makes it a tenant from before wire format 1.2: it answers 400 to
	// every body of that format, and 404 on the LDAP routes.
	Old bool
	// Status, when set, answers every route with this status.
	Status  int
	Devices []Device
	// Decide returns the claims that say what the decision is ("decision",
	// "attributes", ...). Nil denies.
	Decide func(Body) map[string]any
	// Edit changes the claims of an answer before it is signed.
	Edit func(map[string]any)
	// Typ replaces the answer's typ, Key its signing key.
	Typ string
	Key *ecdsa.PrivateKey
	// EditToken changes the signed answer.
	EditToken func(string) string
	// Hold, when not nil, blocks every decide until it is closed.
	Hold chan struct{}

	// LDAPApps is the list of applications: LDAPApp values, or anything
	// else for a faulty entry.
	LDAPApps []any
	// LDAPBind returns the claims that say what a bind's answer is. Nil
	// denies.
	LDAPBind func(LDAPBindBody) map[string]any
	// LDAPSearch answers one call of a search. Nil ends the session.
	LDAPSearch func(LDAPSearchBody) LDAPPage
	// LDAPStatus and LDAPDown are Status and Down for binds and searches
	// only. LDAPHold, when not nil, blocks them until it is closed.
	LDAPStatus int
	LDAPDown   bool
	LDAPHold   chan struct{}
	// EditEntries changes the entries text after it was signed.
	EditEntries func(string) string
}

// Tenant is the fake tenant.
type Tenant struct {
	// Issuer is the tenant's address (http on loopback).
	Issuer    string
	Connector string
	Key       *ecdsa.PrivateKey

	mu       sync.Mutex
	b        Behavior
	keys     map[string]*ecdsa.PublicKey
	seen     map[string]bool
	failures []string
	bodies   []Body
	configs  []ConfigBody
	ldap     ldapSeen
	wires    []string
	tokens   []string
}

// New starts a tenant with no device that denies everything.
func New(t testing.TB, connector string) *Tenant {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &Tenant{Connector: connector, Key: key, keys: map[string]*ecdsa.PublicKey{}, seen: map[string]bool{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.Issuer = srv.URL
	return f
}

// Trust registers an interface key of the connector.
func (f *Tenant) Trust(key *ecdsa.PublicKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[KID(key)] = key
}

// Set changes the behavior.
func (f *Tenant) Set(change func(*Behavior)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.b)
}

// Failures returns why requests were refused; the agent is never told.
func (f *Tenant) Failures() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.failures)
}

// Decides returns the body of every accepted decide request.
func (f *Tenant) Decides() []Body {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.bodies)
}

// Configs returns how often the device list was served.
func (f *Tenant) Configs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.configs)
}

// LastConfig returns the body of the last accepted config request.
func (f *Tenant) LastConfig() ConfigBody {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.configs) == 0 {
		return ConfigBody{}
	}
	return f.configs[len(f.configs)-1]
}

// Wires returns the wire member of every signed request, accepted or not.
func (f *Tenant) Wires() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.wires)
}

// Tokens returns every request token and answer seen, for a scan of logs.
func (f *Tenant) Tokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tokens)
}

func (f *Tenant) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/.well-known/jwks.json" {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			// Also a key the agent cannot use, as a real tenant may publish.
			map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": "AAAA"},
			jose.JSONWebKey{Key: &f.Key.PublicKey, KeyID: KID(&f.Key.PublicKey), Use: "sig", Algorithm: "ES256"},
		}})
		return
	}
	f.mu.Lock()
	b := f.b
	f.mu.Unlock()
	switch {
	case b.Down:
		panic(http.ErrAbortHandler)
	case b.Off:
		w.WriteHeader(http.StatusNotFound)
		return
	case b.Status != 0:
		w.WriteHeader(b.Status)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/netauth/v1/ldap/") {
		switch asks := r.URL.Path != "/netauth/v1/ldap/config"; {
		case asks && b.LDAPDown:
			panic(http.ErrAbortHandler)
		case b.Old:
			w.WriteHeader(http.StatusNotFound)
			return
		case asks && b.LDAPStatus != 0:
			w.WriteHeader(b.LDAPStatus)
			return
		}
	}
	a, err := f.answer(r, b)
	if err != nil {
		f.mu.Lock()
		f.failures = append(f.failures, err.Error())
		f.mu.Unlock()
		if errors.Is(err, errInvalid) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_request"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
		return
	}
	if b.Edit != nil {
		b.Edit(a.claims)
	}
	typ, key := a.typ, f.Key
	if b.Typ != "" {
		typ = b.Typ
	}
	if b.Key != nil {
		key = b.Key
	}
	token := Sign(key, typ, a.claims)
	if b.EditToken != nil {
		token = b.EditToken(token)
	}
	f.mu.Lock()
	f.tokens = append(f.tokens, token)
	f.mu.Unlock()
	out := map[string]string{a.member: token}
	if a.entries != nil {
		out["entries"] = *a.entries
		if b.EditEntries != nil {
			out["entries"] = b.EditEntries(*a.entries)
		}
	}
	_ = json.NewEncoder(w).Encode(out)
}

// errInvalid is a signed request with a body outside the format: 400.
var errInvalid = errors.New("invalid body")

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// answer is what the tenant signs and the member of the response that
// carries it. entries goes beside it, unsigned.
type answer struct {
	member, typ string
	claims      map[string]any
	entries     *string
}

const (
	typDecision = "sigilen-netauth-decision+jwt"
	typConfig   = "sigilen-netauth-config+jwt"
)

func (f *Tenant) answer(r *http.Request, b Behavior) (a *answer, err error) {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" {
		return nil, errors.New("method, query or content type")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
	if err != nil || len(body) > 16384 {
		return nil, errors.New("body size")
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "NetAuth ")
	if !ok {
		return nil, errors.New("authorization scheme")
	}
	now := time.Now()
	f.mu.Lock()
	keys := maps.Clone(f.keys)
	f.tokens = append(f.tokens, token)
	f.mu.Unlock()
	c, err := VerifyRequest(token, keys, f.Issuer, f.Connector, r.URL.Path, body, now)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	used := f.seen[c.Jti]
	f.seen[c.Jti] = true
	f.mu.Unlock()
	if used {
		return nil, errors.New("jti reused")
	}
	var version struct {
		Wire string `json:"wire"`
	}
	_ = json.Unmarshal(body, &version)
	f.mu.Lock()
	f.wires = append(f.wires, version.Wire)
	f.mu.Unlock()
	if b.Old {
		return nil, errInvalid // the agent has no older body to send
	}
	claims := map[string]any{"wire": "1.2", "iss": f.Issuer, "aud": c.Iss, "iat": now.Unix(), "exp": now.Unix() + 60, "jti": rand.Text(), "req_jti": c.Jti}
	switch r.URL.Path {
	case "/netauth/v1/config":
		var in ConfigBody
		if err := strict(body, &in); err != nil || !in.valid() {
			return nil, errInvalid
		}
		claims["devices"] = append([]Device{}, b.Devices...)
		f.mu.Lock()
		f.configs = append(f.configs, in)
		f.mu.Unlock()
		return &answer{"config", typConfig, claims, nil}, nil
	case "/netauth/v1/radius/decide":
		var in Body
		if err := strict(body, &in); err != nil || !in.valid() {
			return nil, errInvalid
		}
		f.mu.Lock()
		f.bodies = append(f.bodies, in)
		f.mu.Unlock()
		if b.Hold != nil {
			<-b.Hold
		}
		claims["request_id"], claims["device_id"] = in.RequestID, in.DeviceID
		what := map[string]any{"decision": "deny", "reply": "denied"}
		if b.Decide != nil {
			what = b.Decide(in)
		}
		maps.Copy(claims, what)
		return &answer{"decision", typDecision, claims, nil}, nil
	}
	return f.answerLDAP(r.URL.Path, body, claims, b)
}

func tooLong(s *string) bool { return s != nil && (*s == "" || utf8.RuneCountInString(*s) > 64) }

func strict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}
