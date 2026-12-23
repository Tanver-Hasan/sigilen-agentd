// Package devicetest is an in-process tenant for tests of the computer login
// client. It implements wire format v1.1 strictly: it verifies every proof
// with prooftest, refuses unknown request members and query strings, spends
// each nonce once, refuses what only 1.0 allowed (a user key without proof of
// possession, an offline assertion without aud, more than 100 entries in one
// upload), and signs offline policies with its own key, published at
// /.well-known/jwks.json. Nothing in a released program imports it.
package devicetest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/offline"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof/prooftest"
)

// Limits of the wire format, written out here so that a changed constant in
// the client does not change what the tenant accepts.
const (
	maxBody    = 65536
	maxEntries = 100
)

// Test credentials.
const (
	Code   = "FAKE-ENROLLMENT-CODE-0001"
	Pass   = "FAKE-ACCESS-PASS-0001"
	Login  = "person@tenant.example"
	UserID = "usr_1"
)

// PolicyClaims are the claims of an offline policy.
type PolicyClaims struct {
	Iss   string               `json:"iss"`
	Sub   string               `json:"sub"`
	Iat   int64                `json:"iat"`
	Exp   int64                `json:"exp"`
	Max   int                  `json:"max_offline_logins"`
	Users []offline.PolicyUser `json:"users"`
}

// Behavior is what a test may change. Change it through Tenant.Set.
type Behavior struct {
	Off         bool
	DeviceState client.DeviceState
	Decision    client.Decision
	SignOut     []string
	Revoke      []string
	// AcceptOnly, when set, is the most entries of an offline log upload
	// that are accepted.
	AcceptOnly int
	PolicyMax  int
	PolicyTTL  time.Duration
	// EditPolicy changes the signed policy before it is sent.
	EditPolicy func(string) string
	// Down drops every connection without an answer.
	Down bool
	// Status, when set, is a 429 or 503 answer to every request whose path
	// starts with StatusPath, with RetryAfter as its Retry-After.
	Status     int
	StatusPath string
	RetryAfter string
	// FixedNonce, when set, is handed out every time but works once.
	FixedNonce string
}

// Tenant is the fake tenant.
type Tenant struct {
	// Issuer is the tenant's address (http on loopback).
	Issuer string
	// Key signs offline policies.
	Key *ecdsa.PrivateKey

	verifier *prooftest.Verifier
	mu       sync.Mutex
	b        Behavior
	codeUsed bool
	devices  map[string]*ecdsa.PublicKey
	users    map[string]user
	nonces   map[string]string // nonce to device id
	spent    map[string]bool
	lastSeq  int64
	lastIat  int64
	requests []string
	secrets  []string
	failures []string
	n        int
	posture  json.RawMessage
}

type user struct {
	device string
	key    *ecdsa.PublicKey
}

// New starts a tenant that allows everything until told otherwise.
func New(t testing.TB) *Tenant {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &Tenant{Key: key, devices: map[string]*ecdsa.PublicKey{}, users: map[string]user{}, nonces: map[string]string{}, spent: map[string]bool{},
		b: Behavior{DeviceState: client.StateActive, Decision: client.Allow, PolicyMax: 3, PolicyTTL: time.Hour}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	f.Issuer = srv.URL
	f.verifier = &prooftest.Verifier{Issuer: srv.URL}
	return f
}

// Set changes the behavior.
func (f *Tenant) Set(change func(*Behavior)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.b)
}

// Requests returns "METHOD path status" of every request so far.
func (f *Tenant) Requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// Failures returns why requests were refused; the client is never told.
func (f *Tenant) Failures() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.failures)
}

// Secrets returns every signed object, nonce and code seen, for a scan of
// what the client printed or logged.
func (f *Tenant) Secrets() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{Code, Pass}, f.secrets...)
}

// Posture returns the posture of the last heartbeat.
func (f *Tenant) Posture() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.posture)
}

// Policy returns a signed policy for a device, as the policy route does.
func (f *Tenant) Policy(deviceID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.policy(deviceID)
}

type refusal struct {
	status int
	key    string
	why    string
}

func (f *Tenant) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.b.Down {
		f.requests = append(f.requests, fmt.Sprintf("%s %s 0", r.Method, r.URL.Path))
		panic(http.ErrAbortHandler)
	}
	if f.b.Status != 0 && strings.HasPrefix(r.URL.Path, f.b.StatusPath) {
		f.requests = append(f.requests, fmt.Sprintf("%s %s %d", r.Method, r.URL.Path, f.b.Status))
		if f.b.RetryAfter != "" {
			w.Header().Set("Retry-After", f.b.RetryAfter)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.b.Status)
		_, _ = io.WriteString(w, map[int]string{429: `{"error":"rate_limited"}`, 503: `{"error":"temporarily_unavailable"}`}[f.b.Status])
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	status, out, ref := f.route(r, body)
	if ref != nil {
		status, out = ref.status, map[string]string{"error": ref.key}
		f.failures = append(f.failures, ref.why)
	}
	f.requests = append(f.requests, fmt.Sprintf("%s %s %d", r.Method, r.URL.Path, status))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

func invalid(why string) *refusal { return &refusal{400, "invalid_request", why} }

func (f *Tenant) route(r *http.Request, body []byte) (int, any, *refusal) {
	path := r.URL.Path
	if path == client.PathJWKS && r.Method == http.MethodGet {
		// Also a key this client cannot use, as a real tenant may publish.
		return 200, map[string]any{"keys": []any{
			map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": "AAAA"},
			jose.JSONWebKey{Key: &f.Key.PublicKey, KeyID: prooftest.KID(&f.Key.PublicKey), Use: "sig", Algorithm: "ES256"},
		}}, nil
	}
	if f.b.Off {
		return 0, nil, &refusal{404, "not_found", "off"}
	}
	if len(body) > maxBody || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return 0, nil, invalid("body too large or query string")
	}
	if len(body) > 0 && r.Header.Get("Content-Type") != "application/json" {
		return 0, nil, invalid("content type")
	}
	if r.Method+path == "POST"+client.PathEnroll {
		return f.enroll(body)
	}
	c, err := f.verifier.Device(r.Header.Get("Authorization"), r.Method, path, body, func(id string) *ecdsa.PublicKey { return f.devices[id] })
	if err != nil {
		return 0, nil, &refusal{401, "invalid_device_proof", err.Error()}
	}
	f.secrets = append(f.secrets, r.Header.Get("Authorization")[len(proof.Scheme)+1:])
	// The heartbeat route answers with the state, so a blocked computer
	// learns it there; every other route refuses.
	if f.b.DeviceState != client.StateActive && path != client.PathHeartbeat {
		return 0, nil, &refusal{403, "device_blocked", "state"}
	}
	switch r.Method + path {
	case "POST" + client.PathNonce:
		if len(body) != 0 {
			return 0, nil, invalid("nonce with a body")
		}
		nonce := f.b.FixedNonce
		if nonce == "" {
			nonce = rand.Text()
		}
		f.nonces[nonce] = c.Iss
		f.secrets = append(f.secrets, nonce)
		return 200, map[string]any{"nonce": nonce, "expires_in": 120}, nil
	case "POST" + client.PathUserKeys:
		return f.userKeys(c.Iss, body)
	case "POST" + client.PathLogin:
		return f.login(c.Iss, body)
	case "GET" + client.PathPolicy:
		return 200, map[string]string{"offline_policy": f.policy(c.Iss)}, nil
	case "POST" + client.PathHeartbeat:
		var in struct {
			ClientVersion string                     `json:"client_version"`
			Posture       map[string]json.RawMessage `json:"posture"`
		}
		if err := strict(body, &in); err != nil || in.ClientVersion == "" || len(in.Posture) != 4 {
			return 0, nil, invalid("heartbeat body")
		}
		signOut := append([]string{}, f.b.SignOut...)
		if f.b.DeviceState == client.StateActive {
			f.posture, _ = json.Marshal(in.Posture)
		} else {
			signOut = signOut[:0]
			for id, u := range f.users {
				if u.device == c.Iss {
					signOut = append(signOut, id)
				}
			}
			slices.Sort(signOut)
		}
		return 200, map[string]any{"state": f.b.DeviceState, "sign_out": signOut, "heartbeat_seconds": 900}, nil
	case "POST" + client.PathOfflineLog:
		return f.offlineLog(c.Iss, body)
	}
	return 0, nil, &refusal{404, "not_found", "no such route"}
}

func (f *Tenant) enroll(body []byte) (int, any, *refusal) {
	var in struct {
		Enrollment string `json:"enrollment"`
	}
	if err := strict(body, &in); err != nil {
		return 0, nil, invalid("enroll body")
	}
	f.secrets = append(f.secrets, in.Enrollment)
	c, key, err := f.verifier.Enrollment(in.Enrollment)
	if err != nil {
		return 0, nil, invalid(err.Error())
	}
	if c.Code != Code || f.codeUsed {
		return 0, nil, &refusal{403, "enrollment_refused", "code"}
	}
	f.codeUsed = true
	f.n++
	id := fmt.Sprintf("dev_%d", f.n)
	f.devices[id] = key
	return 201, map[string]any{"device_id": id, "issuer": f.Issuer, "binding": c.Binding, "heartbeat_seconds": 600}, nil
}

func (f *Tenant) userKeys(device string, body []byte) (int, any, *refusal) {
	var in struct {
		Login      string          `json:"login"`
		UserJWK    json.RawMessage `json:"user_jwk"`
		Binding    string          `json:"binding"`
		Possession string          `json:"possession"`
		Bootstrap  struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"bootstrap"`
	}
	if err := strict(body, &in); err != nil || in.Binding == "" {
		return 0, nil, invalid("user-keys body")
	}
	key, err := prooftest.PublicJWK(in.UserJWK)
	if err != nil {
		return 0, nil, invalid(err.Error())
	}
	f.secrets = append(f.secrets, in.Possession)
	// Before the bootstrap is looked at: a bad proof never costs a pass.
	no := func(why string) (int, any, *refusal) { return 0, nil, &refusal{403, "bootstrap_refused", why} }
	c, err := f.verifier.UserKey(in.Possession, key)
	if err != nil {
		return no("possession: " + err.Error())
	}
	if c.DeviceID != device || c.Login != in.Login {
		return no("possession: for another request")
	}
	if !f.spend(device, c.Nonce) {
		return no("possession: nonce unknown or used")
	}
	if in.Bootstrap.Type != "access_pass" {
		return 0, nil, &refusal{400, "unsupported_bootstrap", "bootstrap type"}
	}
	if in.Login != Login || in.Bootstrap.Code != Pass {
		return no("login or access pass")
	}
	f.n++
	id := fmt.Sprintf("uk_%d", f.n)
	f.users[id] = user{device: device, key: key}
	return 201, map[string]string{"user_key_id": id, "user_id": UserID}, nil
}

// spend uses up a nonce. It is good once, for the device that asked for it.
func (f *Tenant) spend(device, nonce string) bool {
	if nonce == "" || f.nonces[nonce] != device || f.spent[nonce] {
		return false
	}
	f.spent[nonce] = true
	return true
}

func (f *Tenant) login(device string, body []byte) (int, any, *refusal) {
	var in struct {
		UserKeyID string      `json:"user_key_id"`
		Event     proof.Event `json:"event"`
		Nonce     string      `json:"nonce"`
		Offline   *bool       `json:"offline"`
		Assertion string      `json:"assertion"`
	}
	if err := strict(body, &in); err != nil || in.Offline == nil || *in.Offline {
		return 0, nil, invalid("login body")
	}
	f.secrets = append(f.secrets, in.Assertion)
	no := func(why string) (int, any, *refusal) { return 0, nil, &refusal{403, "login_refused", why} }
	if !f.spend(device, in.Nonce) {
		return no("nonce unknown or used")
	}
	u, ok := f.users[in.UserKeyID]
	if !ok || u.device != device {
		return no("unknown user key")
	}
	c, err := f.verifier.UserLogin(in.Assertion, u.key)
	if err != nil {
		return no(err.Error())
	}
	if c.Iss != in.UserKeyID || c.DeviceID != device || c.Nonce != in.Nonce || c.Event != in.Event {
		return no("assertion for another login")
	}
	person := map[string]string{"id": UserID, "login": Login, "display_name": "A Person"}
	if f.b.Decision != client.Allow {
		return 200, map[string]any{"decision": f.b.Decision, "reason": "test_rule", "user": person}, nil
	}
	return 200, map[string]any{"decision": "allow", "reason": "no_matching_rule", "user": person,
		"rights": map[string]any{"administrator": false, "groups": []string{"staff"}}, "offline_policy": f.policy(device)}, nil
}

func (f *Tenant) policy(device string) string {
	users := []offline.PolicyUser{}
	for id, u := range f.users {
		if u.device == device {
			users = append(users, offline.PolicyUser{UserKeyID: id, UserID: UserID, Login: Login, Groups: []string{"staff"}})
		}
	}
	// Every issued policy is newer than the last, also within one second.
	now := time.Now()
	iat := max(now.Unix()-20, f.lastIat+1)
	f.lastIat = iat
	jws := prooftest.SignPolicy(f.Key, "", "", PolicyClaims{Iss: f.Issuer, Sub: device, Iat: iat, Exp: now.Add(f.b.PolicyTTL).Unix(),
		Max: f.b.PolicyMax, Users: users})
	if f.b.EditPolicy != nil {
		jws = f.b.EditPolicy(jws)
	}
	f.secrets = append(f.secrets, jws)
	return jws
}

func (f *Tenant) offlineLog(device string, body []byte) (int, any, *refusal) {
	var in struct {
		Entries []client.OfflineEntry `json:"entries"`
	}
	if err := strict(body, &in); err != nil || len(in.Entries) == 0 || len(in.Entries) > maxEntries {
		return 0, nil, invalid("offline-log body")
	}
	accepted := len(in.Entries)
	if f.b.AcceptOnly > 0 {
		accepted = min(accepted, f.b.AcceptOnly)
	}
	for i, e := range in.Entries {
		f.secrets = append(f.secrets, e.Assertion)
		u, ok := f.users[e.UserKeyID]
		if !ok || u.device != device {
			return 0, nil, invalid("unknown user key")
		}
		c, err := f.verifier.UserOffline(e.Assertion, u.key)
		if err != nil {
			return 0, nil, invalid(err.Error())
		}
		if c.DeviceID != device || c.Seq != e.Seq || c.Event != e.Event || c.At != e.At {
			return 0, nil, invalid("assertion for another entry")
		}
		if i >= accepted {
			continue
		}
		if e.Seq != f.lastSeq+1 {
			f.failures = append(f.failures, "gap in seq")
		}
		f.lastSeq = e.Seq
	}
	return 200, map[string]any{"accepted": accepted, "revoke": append([]string{}, f.b.Revoke...)}, nil
}

func strict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
