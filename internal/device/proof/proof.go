// Package proof builds the signed objects a computer sends to its Sigilen
// tenant for computer login (wire format v1.1). All are compact JWS signed
// with ES256 by go-jose; the header holds alg, kid (the signing key's RFC
// 7638 thumbprint) and typ.
//
//	typ                         signed by   claims
//	sigilen-device+jwt          device key  iss (device id), aud (issuer), iat, exp, jti,
//	                                        htm, htu_path, body_sha256
//	sigilen-device-enroll+jwt   device key  aud, iat, exp, jti, enrollment_code, device_jwk,
//	                                        binding, platform, display_name, and optionally
//	                                        serial_number, hardware_id, client_version,
//	                                        attestation {format, statement}
//	sigilen-user-login+jwt      user key    iss (user key id), aud (issuer), device_id, nonce,
//	                                        event, iat, exp
//	sigilen-user-key+jwt        user key    aud (issuer), device_id, login, nonce, iat, exp
//	sigilen-user-offline+jwt    user key    aud (issuer), device_id, seq, event, at
//
// body_sha256 is lowercase hex SHA-256 of the exact body (of the empty
// string without one). iat, exp and at are whole seconds since the epoch.
// A lifetime is at most MaxLifetime. seq starts at 1 for each device.
//
// testdata/vectors.json holds a worked example of each (fixed public test
// keys, time and jti) and of a tenant-signed offline policy, and for each
// some that a verifier must refuse, with the reason.
package proof

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
)

// JWS header types.
const (
	TypeDevice        = "sigilen-device+jwt"
	TypeEnrollment    = "sigilen-device-enroll+jwt"
	TypeUserLogin     = "sigilen-user-login+jwt"
	TypeUserKey       = "sigilen-user-key+jwt"
	TypeUserOffline   = "sigilen-user-offline+jwt"
	TypeOfflinePolicy = "sigilen-offline-policy+jwt" // signed by the tenant
)

// Limits of the wire format.
const (
	// Scheme is the Authorization scheme that carries a device proof.
	Scheme = "DeviceProof"
	// MaxLifetime is the longest exp - iat a tenant accepts.
	MaxLifetime = 120 * time.Second
	// deviceLifetime is shorter: a device proof is used at once.
	deviceLifetime = 60 * time.Second
	// MaxBodyBytes is the largest request body a tenant accepts.
	MaxBodyBytes = 64 << 10
	// MaxOfflineEntries is the most entries one offline log upload holds.
	MaxOfflineEntries = 100
	jtiBytes          = 16
)

// Event is what a person is doing at the computer.
type Event string

// Events.
const (
	EventLogin     Event = "login"
	EventUnlock    Event = "unlock"
	EventElevation Event = "elevation"
	EventRemote    Event = "remote"
	EventSSH       Event = "ssh"
)

// Valid reports whether e is an event of the wire format.
func (e Event) Valid() bool {
	switch e {
	case EventLogin, EventUnlock, EventElevation, EventRemote, EventSSH:
		return true
	}
	return false
}

// Builder signs proofs. The zero value uses the real clock and random jti
// values; tests set both.
type Builder struct {
	Now    func() time.Time
	NewJTI func() (string, error)
}

func (b Builder) times(life time.Duration) (iat, exp int64) {
	now := time.Now()
	if b.Now != nil {
		now = b.Now()
	}
	return now.Unix(), now.Add(life).Unix()
}

func (b Builder) jti() (string, error) {
	if b.NewJTI != nil {
		return b.NewJTI()
	}
	raw := make([]byte, jtiBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// BodySHA256 is the body_sha256 claim for body (nil for no body).
func BodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

type deviceClaims struct {
	Iss        string `json:"iss"`
	Aud        string `json:"aud"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
	Jti        string `json:"jti"`
	HTM        string `json:"htm"`
	HTUPath    string `json:"htu_path"`
	BodySHA256 string `json:"body_sha256"`
}

// Device returns the device proof for one request.
func (b Builder) Device(key crypto.Signer, issuer, deviceID, method, path string, body []byte) (string, error) {
	if issuer == "" || deviceID == "" || method == "" || path == "" {
		return "", errIncomplete
	}
	jti, err := b.jti()
	if err != nil {
		return "", err
	}
	iat, exp := b.times(deviceLifetime)
	return sign(key, TypeDevice, deviceClaims{Iss: deviceID, Aud: issuer, Iat: iat, Exp: exp, Jti: jti,
		HTM: method, HTUPath: path, BodySHA256: BodySHA256(body)})
}

// Attestation is reserved: v1 knows only the format "none", which is the
// same as leaving it out.
type Attestation struct {
	Format    string `json:"format"`
	Statement string `json:"statement,omitempty"`
}

// Enrollment is what a computer says about itself when it enrolls.
type Enrollment struct {
	Code          string
	Binding       string
	Platform      string
	DisplayName   string
	SerialNumber  string
	HardwareID    string
	ClientVersion string
	Attestation   *Attestation
}

type enrollmentClaims struct {
	Aud           string          `json:"aud"`
	Iat           int64           `json:"iat"`
	Exp           int64           `json:"exp"`
	Jti           string          `json:"jti"`
	Code          string          `json:"enrollment_code"`
	DeviceJWK     jose.JSONWebKey `json:"device_jwk"`
	Binding       string          `json:"binding"`
	Platform      string          `json:"platform"`
	DisplayName   string          `json:"display_name"`
	SerialNumber  string          `json:"serial_number,omitempty"`
	HardwareID    string          `json:"hardware_id,omitempty"`
	ClientVersion string          `json:"client_version,omitempty"`
	Attestation   *Attestation    `json:"attestation,omitempty"`
}

// Enrollment returns the enrollment JWS, signed by the new device key. It
// contains the enrollment code: treat it as a secret.
func (b Builder) Enrollment(key crypto.Signer, issuer string, e Enrollment) (string, error) {
	if issuer == "" || e.Code == "" || e.Binding == "" || e.Platform == "" || e.DisplayName == "" {
		return "", errIncomplete
	}
	pub, err := publicP256(key)
	if err != nil {
		return "", err
	}
	jti, err := b.jti()
	if err != nil {
		return "", err
	}
	iat, exp := b.times(MaxLifetime)
	return sign(key, TypeEnrollment, enrollmentClaims{Aud: issuer, Iat: iat, Exp: exp, Jti: jti,
		Code: e.Code, DeviceJWK: jose.JSONWebKey{Key: pub}, Binding: e.Binding, Platform: e.Platform,
		DisplayName: e.DisplayName, SerialNumber: e.SerialNumber, HardwareID: e.HardwareID,
		ClientVersion: e.ClientVersion, Attestation: e.Attestation})
}

type loginClaims struct {
	Iss      string `json:"iss"`
	Aud      string `json:"aud"`
	DeviceID string `json:"device_id"`
	Nonce    string `json:"nonce"`
	Event    Event  `json:"event"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

// UserLogin returns a person's login assertion over the tenant's nonce.
func (b Builder) UserLogin(key crypto.Signer, issuer, userKeyID, deviceID, nonce string, event Event) (string, error) {
	if issuer == "" || userKeyID == "" || deviceID == "" || nonce == "" {
		return "", errIncomplete
	}
	if !event.Valid() {
		return "", errEvent
	}
	iat, exp := b.times(MaxLifetime)
	return sign(key, TypeUserLogin, loginClaims{Iss: userKeyID, Aud: issuer, DeviceID: deviceID,
		Nonce: nonce, Event: event, Iat: iat, Exp: exp})
}

type userKeyClaims struct {
	Aud      string `json:"aud"`
	DeviceID string `json:"device_id"`
	Login    string `json:"login"`
	Nonce    string `json:"nonce"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

// UserKey returns the proof that this computer holds a person's new key,
// signed by that key over the tenant's nonce.
func (b Builder) UserKey(key crypto.Signer, issuer, deviceID, login, nonce string) (string, error) {
	if issuer == "" || deviceID == "" || login == "" || nonce == "" {
		return "", errIncomplete
	}
	iat, exp := b.times(MaxLifetime)
	return sign(key, TypeUserKey, userKeyClaims{Aud: issuer, DeviceID: deviceID, Login: login, Nonce: nonce, Iat: iat, Exp: exp})
}

type offlineClaims struct {
	Aud      string `json:"aud"`
	DeviceID string `json:"device_id"`
	Seq      int64  `json:"seq"`
	Event    Event  `json:"event"`
	At       int64  `json:"at"`
}

// UserOffline returns a person's assertion for one offline log entry.
func UserOffline(key crypto.Signer, issuer, deviceID string, seq int64, event Event, at time.Time) (string, error) {
	if issuer == "" || deviceID == "" || seq < 1 || at.Unix() <= 0 {
		return "", errIncomplete
	}
	if !event.Valid() {
		return "", errEvent
	}
	return sign(key, TypeUserOffline, offlineClaims{Aud: issuer, DeviceID: deviceID, Seq: seq, Event: event, At: at.Unix()})
}

var (
	errIncomplete = errors.New("proof: a required value is missing")
	errEvent      = errors.New("proof: unknown event")
	errKey        = errors.New("proof: the signing key is not a P-256 key")
)

func publicP256(key crypto.Signer) (*ecdsa.PublicKey, error) {
	if key == nil {
		return nil, errKey
	}
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok || pub == nil || pub.Curve != elliptic.P256() {
		return nil, errKey
	}
	return pub, nil
}

func sign(key crypto.Signer, typ string, claims any) (string, error) {
	pub, err := publicP256(key)
	if err != nil {
		return "", err
	}
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: cryptosigner.Opaque(key)},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", base64.RawURLEncoding.EncodeToString(tp)))
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", errors.New("proof: signing failed")
	}
	return obj.CompactSerialize()
}
