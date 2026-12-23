// Package prooftest checks the signed objects of package proof the way a
// strict tenant does, and signs offline policies like one. It is for tests
// only: nothing in a released program imports it.
package prooftest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
)

// Leeway is the clock leeway of the wire format.
const Leeway = 30 * time.Second

// Published example private keys (P-256), for worked vectors. They are
// public knowledge and must never sign anything real.
const (
	DeviceScalar = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI" // RFC 7515 appendix A.3
	UserScalar   = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE" // RFC 7517 appendix A.2
	TenantScalar = "ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE" // RFC 6979 appendix A.2.5
)

// Signer is a crypto.Signer whose signatures are deterministic (RFC 6979:
// the standard library does that when it gets no random source), so worked
// vectors can be compared byte for byte. Product keys sign with fresh
// randomness.
type Signer struct{ Private *ecdsa.PrivateKey }

// Public returns the public key.
func (s Signer) Public() crypto.PublicKey { return &s.Private.PublicKey }

// Sign ignores the random source.
func (s Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.Private.Sign(nil, digest, opts)
}

// FixedKey returns the key with the given base64url scalar.
func FixedKey(scalar string) Signer {
	raw, err := base64.RawURLEncoding.DecodeString(scalar)
	if err != nil {
		panic(err)
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		panic(err)
	}
	return Signer{Private: priv}
}

// KID returns the RFC 7638 thumbprint of key.
func KID(key crypto.PublicKey) string {
	tp, err := (&jose.JSONWebKey{Key: key}).Thumbprint(crypto.SHA256)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(tp)
}

// SignPolicy signs claims as a tenant signs its offline policy. typ "" means
// the right one; kid "" is the key's thumbprint.
func SignPolicy(key crypto.Signer, kid, typ string, claims any) string {
	if typ == "" {
		typ = proof.TypeOfflinePolicy
	}
	return Sign(key, kid, typ, claims)
}

// Sign signs any claims with any kid and typ, also wrong ones. kid "" is the
// key's thumbprint.
func Sign(key crypto.Signer, kid, typ string, claims any) string {
	if kid == "" {
		kid = KID(key.Public())
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: cryptosigner.Opaque(key)},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", kid))
	if err != nil {
		panic(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		panic(err)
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

// Verifier checks proofs for one tenant and remembers every jti.
type Verifier struct {
	Issuer string
	Now    func() time.Time

	mu   sync.Mutex
	seen map[string]bool
}

// DeviceClaims are the claims of a device proof.
type DeviceClaims struct {
	Iss        string `json:"iss"`
	Aud        string `json:"aud"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
	Jti        string `json:"jti"`
	HTM        string `json:"htm"`
	HTUPath    string `json:"htu_path"`
	BodySHA256 string `json:"body_sha256"`
}

// EnrollmentClaims are the claims of an enrollment.
type EnrollmentClaims struct {
	Aud           string             `json:"aud"`
	Iat           int64              `json:"iat"`
	Exp           int64              `json:"exp"`
	Jti           string             `json:"jti"`
	Code          string             `json:"enrollment_code"`
	DeviceJWK     json.RawMessage    `json:"device_jwk"`
	Binding       string             `json:"binding"`
	Platform      string             `json:"platform"`
	DisplayName   string             `json:"display_name"`
	SerialNumber  string             `json:"serial_number"`
	HardwareID    string             `json:"hardware_id"`
	ClientVersion string             `json:"client_version"`
	Attestation   *proof.Attestation `json:"attestation"`
}

// LoginClaims are the claims of a login assertion.
type LoginClaims struct {
	Iss      string      `json:"iss"`
	Aud      string      `json:"aud"`
	DeviceID string      `json:"device_id"`
	Nonce    string      `json:"nonce"`
	Event    proof.Event `json:"event"`
	Iat      int64       `json:"iat"`
	Exp      int64       `json:"exp"`
}

// UserKeyClaims are the claims of a proof of possession of a new user key.
type UserKeyClaims struct {
	Aud      string `json:"aud"`
	DeviceID string `json:"device_id"`
	Login    string `json:"login"`
	Nonce    string `json:"nonce"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

// OfflineClaims are the claims of an offline log assertion.
type OfflineClaims struct {
	Aud      string      `json:"aud"`
	DeviceID string      `json:"device_id"`
	Seq      int64       `json:"seq"`
	Event    proof.Event `json:"event"`
	At       int64       `json:"at"`
}

// Device checks an Authorization header value against one request.
// deviceKey returns the enrolled key of a device id, or nil.
func (v *Verifier) Device(authorization, method, path string, body []byte, deviceKey func(id string) *ecdsa.PublicKey) (*DeviceClaims, error) {
	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || scheme != proof.Scheme {
		return nil, errors.New("not a device proof")
	}
	var unsafe, c DeviceClaims
	if err := peek(token, &unsafe); err != nil {
		return nil, err
	}
	key := deviceKey(unsafe.Iss)
	if key == nil {
		return nil, errors.New("unknown device")
	}
	if err := verify(token, proof.TypeDevice, key, &c); err != nil {
		return nil, err
	}
	if c.Aud != v.Issuer {
		return nil, errors.New("wrong aud")
	}
	if c.HTM != method || c.HTUPath != path || c.BodySHA256 != proof.BodySHA256(body) {
		return nil, errors.New("bound to another request")
	}
	if err := v.times(c.Iat, c.Exp); err != nil {
		return nil, err
	}
	return &c, v.once(c.Jti)
}

// Enrollment checks an enrollment JWS with the key it carries.
func (v *Verifier) Enrollment(token string) (*EnrollmentClaims, *ecdsa.PublicKey, error) {
	var unsafe, c EnrollmentClaims
	if err := peek(token, &unsafe); err != nil {
		return nil, nil, err
	}
	pub, err := PublicJWK(unsafe.DeviceJWK)
	if err != nil {
		return nil, nil, err
	}
	if err := verify(token, proof.TypeEnrollment, pub, &c); err != nil {
		return nil, nil, err
	}
	if c.Aud != v.Issuer {
		return nil, nil, errors.New("wrong aud")
	}
	if c.Code == "" || c.DisplayName == "" ||
		!slices.Contains([]string{"windows", "macos", "linux"}, c.Platform) ||
		!slices.Contains([]string{"tpm", "secure_enclave", "software"}, c.Binding) {
		return nil, nil, errors.New("missing or unknown value")
	}
	if err := v.times(c.Iat, c.Exp); err != nil {
		return nil, nil, err
	}
	return &c, pub, v.once(c.Jti)
}

// UserLogin checks a login assertion.
func (v *Verifier) UserLogin(token string, key *ecdsa.PublicKey) (*LoginClaims, error) {
	var c LoginClaims
	if err := verify(token, proof.TypeUserLogin, key, &c); err != nil {
		return nil, err
	}
	if c.Aud != v.Issuer {
		return nil, errors.New("wrong aud")
	}
	if !c.Event.Valid() {
		return nil, errors.New("invalid claims")
	}
	return &c, v.times(c.Iat, c.Exp)
}

// UserKey checks the proof of possession of a new user key. The caller
// compares device id, login and nonce with the request.
func (v *Verifier) UserKey(token string, key *ecdsa.PublicKey) (*UserKeyClaims, error) {
	var c UserKeyClaims
	if err := verify(token, proof.TypeUserKey, key, &c); err != nil {
		return nil, err
	}
	if c.Aud != v.Issuer {
		return nil, errors.New("wrong aud")
	}
	return &c, v.times(c.Iat, c.Exp)
}

// UserOffline checks an offline log assertion. It has no lifetime: it may be
// uploaded long after it was signed.
func (v *Verifier) UserOffline(token string, key *ecdsa.PublicKey) (*OfflineClaims, error) {
	var c OfflineClaims
	if err := verify(token, proof.TypeUserOffline, key, &c); err != nil {
		return nil, err
	}
	if c.Aud != v.Issuer {
		return nil, errors.New("wrong aud")
	}
	if !c.Event.Valid() || c.Seq < 1 || c.At <= 0 {
		return nil, errors.New("invalid claims")
	}
	return &c, nil
}

// PublicJWK parses a public JWK that has exactly kty, crv, x and y.
func PublicJWK(raw json.RawMessage) (*ecdsa.PublicKey, error) {
	var members map[string]string
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, errors.New("jwk: not an object of strings")
	}
	if len(members) != 4 || members["kty"] != "EC" || members["crv"] != "P-256" || members["x"] == "" || members["y"] == "" {
		return nil, errors.New("jwk: wrong members")
	}
	var k jose.JSONWebKey
	if err := k.UnmarshalJSON(raw); err != nil {
		return nil, err
	}
	pub, ok := k.Key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("jwk: not a public EC key")
	}
	return pub, nil
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) times(iat, exp int64) error {
	now, i, e := v.now(), time.Unix(iat, 0), time.Unix(exp, 0)
	if life := e.Sub(i); life <= 0 || life > proof.MaxLifetime {
		return errors.New("wrong lifetime")
	}
	if i.After(now.Add(Leeway)) || !now.Before(e.Add(Leeway)) {
		return errors.New("outside its lifetime")
	}
	return nil
}

func (v *Verifier) once(jti string) error {
	// 128 bits are 22 base64url characters.
	if len(jti) < 22 {
		return errors.New("jti too short")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seen[jti] {
		return errors.New("jti used before")
	}
	if v.seen == nil {
		v.seen = map[string]bool{}
	}
	v.seen[jti] = true
	return nil
}

func peek(token string, claims any) error {
	obj, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return errors.New("not an ES256 JWS")
	}
	return strict(obj.UnsafePayloadWithoutVerification(), claims)
}

func verify(token, typ string, key *ecdsa.PublicKey, claims any) error {
	obj, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return errors.New("not an ES256 JWS")
	}
	h := obj.Signatures[0].Protected
	if got, _ := h.ExtraHeaders[jose.HeaderType].(string); got != typ {
		return errors.New("wrong typ")
	}
	if len(h.ExtraHeaders) != 1 || h.JSONWebKey != nil {
		return errors.New("unexpected header")
	}
	if h.KeyID != KID(key) {
		return errors.New("wrong kid")
	}
	payload, err := obj.Verify(key)
	if err != nil {
		return errors.New("wrong signature")
	}
	return strict(payload, claims)
}

func strict(payload []byte, claims any) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	return dec.Decode(claims)
}
