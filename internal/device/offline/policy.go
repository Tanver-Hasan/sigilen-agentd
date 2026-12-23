// Package offline decides logins while the tenant cannot be reached, and
// records them for later.
//
// # Policy
//
// The tenant signs an offline policy for one computer: a compact JWS, ES256
// only, typ sigilen-offline-policy+jwt, with iss (the tenant issuer, exact),
// sub (this device id, exact), iat, exp, max_offline_logins and users. Verify
// checks it with go-jose against the tenant's published keys. Anything
// missing or wrong is refused.
//
// Store keeps the last policy that verified, together with the public key
// that verified it, because the key set cannot be fetched offline. Decide
// verifies the stored policy again every time. A policy that does not verify
// never replaces the stored one.
//
// # Decide
//
// Decide denies unless the policy verifies, has not expired, names the
// person's key, the key was not revoked since, the clock has not moved back,
// and fewer than max_offline_logins logins of that key were allowed since its
// last successful online login. Each user key has its own count, and every
// event counts. The count is written before the answer is allow: if it cannot
// be written, the answer is deny. Only OnlineLogin starts a count again: a
// newer policy, or Clear, does not.
//
// The caller must then have the person's key sign the log entry (Log.Append)
// and let the person in only if that worked: the signature is what proves
// that the person is present.
//
// # Limits
//
// The file is owner-only, not sealed to hardware. Someone who can write the
// owner's files can put an older copy of it back and so reset the count or
// undo a revocation until the policy expires.
package offline

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
)

// clockLeeway is the wire format's leeway for a policy issued "in the
// future" and for small clock corrections. The expiry has none.
const clockLeeway = 30 * time.Second

// Errors of verification. Reason is a stable code that is safe to log.
type VerifyError struct{ Reason string }

func (e *VerifyError) Error() string {
	return "the offline policy was refused (" + e.Reason + ")"
}

func refuse(reason string) error { return &VerifyError{Reason: reason} }

// ErrOlder means that the stored policy is newer than the one offered.
var ErrOlder = errors.New("the offline policy is older than the stored one")

// PolicyUser is a person who may log in offline.
type PolicyUser struct {
	UserKeyID     string   `json:"user_key_id"`
	UserID        string   `json:"user_id"`
	Login         string   `json:"login"`
	Administrator bool     `json:"administrator"`
	Groups        []string `json:"groups"`
}

// Policy is a verified offline policy.
type Policy struct {
	IssuedAt         time.Time
	ExpiresAt        time.Time
	MaxOfflineLogins int
	Users            []PolicyUser
	// KeyID is the tenant key that signed it.
	KeyID string
}

func (p *Policy) user(userKeyID string) *PolicyUser {
	for i := range p.Users {
		if p.Users[i].UserKeyID == userKeyID {
			return &p.Users[i]
		}
	}
	return nil
}

// Source is where a policy and the tenant's keys come from; *client.Device
// is one.
type Source interface {
	Policy(ctx context.Context) (string, error)
	JWKS(ctx context.Context) ([]byte, error)
}

// ParseJWKS returns the P-256 signing keys of a key set by key id. Keys of
// another type are skipped: a tenant may publish some.
func ParseJWKS(raw []byte) (map[string]*ecdsa.PublicKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, refuse("jwks_invalid")
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, rk := range set.Keys {
		var k jose.JSONWebKey
		if k.UnmarshalJSON(rk) != nil || k.KeyID == "" || !k.IsPublic() ||
			(k.Use != "" && k.Use != "sig") || (k.Algorithm != "" && k.Algorithm != string(jose.ES256)) {
			continue
		}
		pub, ok := k.Key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			continue
		}
		if _, dup := keys[k.KeyID]; !dup {
			keys[k.KeyID] = pub
		}
	}
	if len(keys) == 0 {
		return nil, refuse("jwks_no_usable_key")
	}
	return keys, nil
}

// verifySignature returns the policy and the key that verified it, with
// every check but the time.
func verifySignature(jws string, keys map[string]*ecdsa.PublicKey, issuer, deviceID string) (*Policy, crypto.PublicKey, error) {
	obj, err := jose.ParseSignedCompact(jws, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(obj.Signatures) != 1 {
		return nil, nil, refuse("malformed_or_disallowed_alg")
	}
	h := obj.Signatures[0].Protected
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != proof.TypeOfflinePolicy {
		return nil, nil, refuse("bad_typ")
	}
	if h.JSONWebKey != nil {
		return nil, nil, refuse("embedded_key")
	}
	for _, name := range []jose.HeaderKey{"crit", "jku", "x5u"} {
		if _, ok := h.ExtraHeaders[name]; ok {
			return nil, nil, refuse("disallowed_header")
		}
	}
	key := keys[h.KeyID]
	if h.KeyID == "" || key == nil {
		return nil, nil, refuse("unknown_kid")
	}
	payload, err := obj.Verify(key)
	if err != nil {
		return nil, nil, refuse("bad_signature")
	}
	// Pointers tell a missing claim from a zero one.
	var c struct {
		Iss   string        `json:"iss"`
		Sub   string        `json:"sub"`
		Iat   *int64        `json:"iat"`
		Exp   *int64        `json:"exp"`
		Max   *int          `json:"max_offline_logins"`
		Users *[]PolicyUser `json:"users"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, nil, refuse("bad_claims")
	}
	if issuer == "" || c.Iss != issuer {
		return nil, nil, refuse("bad_iss")
	}
	if deviceID == "" || c.Sub != deviceID {
		return nil, nil, refuse("bad_sub")
	}
	if c.Iat == nil || c.Exp == nil || c.Max == nil || c.Users == nil || *c.Iat <= 0 || *c.Exp <= *c.Iat || *c.Max < 0 {
		return nil, nil, refuse("bad_claims")
	}
	seen := map[string]bool{}
	for _, u := range *c.Users {
		if u.UserKeyID == "" || u.UserID == "" || seen[u.UserKeyID] {
			return nil, nil, refuse("bad_users")
		}
		seen[u.UserKeyID] = true
	}
	return &Policy{IssuedAt: time.Unix(*c.Iat, 0).UTC(), ExpiresAt: time.Unix(*c.Exp, 0).UTC(),
		MaxOfflineLogins: *c.Max, Users: *c.Users, KeyID: h.KeyID}, key, nil
}

func (p *Policy) checkTime(now time.Time) error {
	if !now.Before(p.ExpiresAt) {
		return refuse("expired")
	}
	if p.IssuedAt.After(now.Add(clockLeeway)) {
		return refuse("iat_in_future")
	}
	return nil
}

// Verify checks jws for one tenant and computer at time now.
func Verify(jws string, keys map[string]*ecdsa.PublicKey, issuer, deviceID string, now time.Time) (*Policy, error) {
	p, _, err := verifySignature(jws, keys, issuer, deviceID)
	if err != nil {
		return nil, err
	}
	return p, p.checkTime(now)
}

var _ Source = (*client.Device)(nil)
