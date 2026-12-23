package offline_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/offline"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof/prooftest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

const (
	issuer = "https://tenant.example"
	device = "dev_1"
	userA  = "uk_a"
)

var (
	now    = time.Unix(1766448000, 0)
	tenant = prooftest.FixedKey(prooftest.TenantScalar)
)

type claims map[string]any

func good() claims {
	return claims{"iss": issuer, "sub": device, "iat": now.Unix(), "exp": now.Add(24 * time.Hour).Unix(), "max_offline_logins": 2,
		"users": []claims{{"user_key_id": userA, "user_id": "u1", "login": "a@example", "administrator": true, "groups": []string{"g"}}}}
}

func (c claims) with(k string, v any) claims {
	if v == nil {
		delete(c, k)
	} else {
		c[k] = v
	}
	return c
}

func jwks(pub *ecdsa.PublicKey) []byte {
	raw, err := json.Marshal(map[string]any{"keys": []any{jose.JSONWebKey{Key: pub, KeyID: prooftest.KID(pub), Use: "sig", Algorithm: "ES256"}}})
	if err != nil {
		panic(err)
	}
	return raw
}

type source struct {
	jws string
	err error
}

func (s source) Policy(context.Context) (string, error) { return s.jws, s.err }
func (s source) JWKS(context.Context) ([]byte, error) {
	return jwks(&tenant.Private.PublicKey), nil
}

func sign(c claims) string { return prooftest.SignPolicy(tenant, "", "", c) }

func stored(t *testing.T, c claims) (*offline.Store, string) {
	t.Helper()
	dir := t.TempDir()
	s := offline.NewStore(dir, issuer, device)
	if _, err := s.Refresh(context.Background(), source{jws: sign(c)}, now); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestVerifyVector(t *testing.T) {
	raw, err := os.ReadFile("../proof/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Now     int64
		Vectors []struct{ Name, JWS string }
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	keys, err := offline.ParseJWKS(jwks(&tenant.Private.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range f.Vectors {
		p, err := offline.Verify(v.JWS, keys, issuer, "dev_01EXAMPLE", time.Unix(f.Now, 0))
		if v.Name != "offline_policy" {
			if err == nil {
				t.Errorf("%s passed as a policy", v.Name)
			}
			continue
		}
		if err != nil || p.MaxOfflineLogins != 20 || len(p.Users) != 1 || p.Users[0].UserKeyID != "uk_01EXAMPLE" {
			t.Fatalf("%+v %v", p, err)
		}
	}
}

func TestVerifyRefuses(t *testing.T) {
	keys, err := offline.ParseJWKS(jwks(&tenant.Private.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	other := prooftest.FixedKey(prooftest.UserScalar)
	hs, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: make([]byte, 32)},
		(&jose.SignerOptions{}).WithType(proof.TypeOfflinePolicy).WithHeader("kid", prooftest.KID(tenant.Public())))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(good())
	obj, _ := hs.Sign(payload)
	hmac, _ := obj.CompactSerialize()
	valid := strings.Split(sign(good()), ".")
	more, _ := json.Marshal(good().with("max_offline_logins", 1000))
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"sigilen-offline-policy+jwt"}`))
	user := good()["users"].([]claims)[0]

	for name, tc := range map[string]struct{ jws, reason string }{
		"empty":         {"", "malformed_or_disallowed_alg"},
		"hmac":          {hmac, "malformed_or_disallowed_alg"},
		"alg none":      {none + "." + valid[1] + ".", "malformed_or_disallowed_alg"},
		"payload":       {valid[0] + "." + base64.RawURLEncoding.EncodeToString(more) + "." + valid[2], "bad_signature"},
		"other key":     {prooftest.SignPolicy(other, prooftest.KID(tenant.Public()), "", good()), "bad_signature"},
		"unknown kid":   {prooftest.SignPolicy(tenant, "nope", "", good()), "unknown_kid"},
		"typ":           {prooftest.SignPolicy(tenant, "", "JWT", good()), "bad_typ"},
		"iss":           {sign(good().with("iss", issuer+"/")), "bad_iss"},
		"no iss":        {sign(good().with("iss", nil)), "bad_iss"},
		"sub":           {sign(good().with("sub", "dev_2")), "bad_sub"},
		"no exp":        {sign(good().with("exp", nil)), "bad_claims"},
		"no iat":        {sign(good().with("iat", nil)), "bad_claims"},
		"no max":        {sign(good().with("max_offline_logins", nil)), "bad_claims"},
		"negative max":  {sign(good().with("max_offline_logins", -1)), "bad_claims"},
		"no users":      {sign(good().with("users", nil)), "bad_claims"},
		"duplicate":     {sign(good().with("users", []claims{user, user})), "bad_users"},
		"expired":       {sign(good().with("iat", now.Unix()-10).with("exp", now.Unix())), "expired"},
		"from tomorrow": {sign(good().with("iat", now.Unix()+31)), "iat_in_future"},
	} {
		_, err := offline.Verify(tc.jws, keys, issuer, device, now)
		var ve *offline.VerifyError
		if !errors.As(err, &ve) || ve.Reason != tc.reason {
			t.Errorf("%s: %v, want %s", name, err, tc.reason)
		}
	}
	if _, err := offline.Verify(sign(good()), keys, issuer, device, now); err != nil {
		t.Fatal(err)
	}
}

func TestParseJWKS(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	enc, _ := json.Marshal(map[string]any{"keys": []any{
		jose.JSONWebKey{Key: &tenant.Private.PublicKey, KeyID: "enc", Use: "enc"},
		jose.JSONWebKey{Key: &p384.PublicKey, KeyID: "p384"},
		jose.JSONWebKey{Key: tenant.Private, KeyID: "private"},
		jose.JSONWebKey{Key: &tenant.Private.PublicKey},
	}})
	for _, raw := range []string{"", "{}", "x", string(enc)} {
		if keys, err := offline.ParseJWKS([]byte(raw)); err == nil {
			t.Errorf("%.30q gave %d keys", raw, len(keys))
		}
	}
}

func TestDecide(t *testing.T) {
	s, dir := stored(t, good())
	if d := s.Decide("uk_b", now); d.Allow || d.Reason != offline.ReasonUnknownUser {
		t.Fatalf("%+v", d)
	}
	if d := s.Decide("", now); d.Allow {
		t.Fatalf("%+v", d)
	}
	d := s.Decide(userA, now)
	if !d.Allow || d.User.UserID != "u1" || !d.User.Administrator {
		t.Fatalf("%+v", d)
	}
	// The count survives a restart.
	s = offline.NewStore(dir, issuer, device)
	if d := s.Decide(userA, now.Add(time.Minute)); !d.Allow {
		t.Fatalf("%+v", d)
	}
	if d := s.Decide(userA, now.Add(time.Minute)); d.Allow || d.Reason != offline.ReasonLimit || d.User.UserID != "" {
		t.Fatalf("%+v", d)
	}
	if st, err := s.Status(now); err != nil || st.Used != 2 {
		t.Fatalf("%+v %v", st, err)
	}
	// Storing the same policy again does not reset the count; a newer one does.
	ctx := context.Background()
	if _, err := s.Refresh(ctx, source{jws: sign(good())}, now); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(userA, now.Add(time.Minute)); d.Reason != offline.ReasonLimit {
		t.Fatalf("%+v", d)
	}
	if _, err := s.Refresh(ctx, source{jws: sign(good().with("iat", now.Unix()+5))}, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(userA, now.Add(time.Minute)); !d.Allow {
		t.Fatalf("%+v", d)
	}
	if _, err := s.Refresh(ctx, source{jws: sign(good())}, now); !errors.Is(err, offline.ErrOlder) {
		t.Fatalf("an older policy = %v", err)
	}
	if err := localfile.CheckOwnerOnly(filepath.Join(dir, "offline-policy.json")); err != nil {
		t.Fatal(err)
	}
}

func TestDecideConcurrentlyNeverExceedsTheLimit(t *testing.T) {
	s, _ := stored(t, good().with("max_offline_logins", 5))
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if s.Decide(userA, now).Allow {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 5 {
		t.Fatalf("allowed %d", allowed.Load())
	}
}

func TestDecideWithoutPolicyDenies(t *testing.T) {
	s := offline.NewStore(t.TempDir(), issuer, device)
	if d := s.Decide(userA, now); d.Allow || d.Reason != offline.ReasonNoPolicy {
		t.Fatalf("%+v", d)
	}
	s, _ = stored(t, good().with("max_offline_logins", 0))
	if d := s.Decide(userA, now); d.Allow || d.Reason != offline.ReasonLimit {
		t.Fatalf("%+v", d)
	}
}

func TestExpiryAndClock(t *testing.T) {
	s, _ := stored(t, good())
	if d := s.Decide(userA, now.Add(-time.Hour)); d.Allow || d.Reason != offline.ReasonClock {
		t.Fatalf("clock before the policy: %+v", d)
	}
	if d := s.Decide(userA, now.Add(24*time.Hour)); d.Allow || d.Reason != offline.ReasonExpired {
		t.Fatalf("at exp: %+v", d)
	}
	// Setting the clock back after the expiry was seen does not help, not
	// even within the leeway.
	for _, back := range []time.Duration{time.Second, time.Hour} {
		if d := s.Decide(userA, now.Add(24*time.Hour-back)); d.Allow {
			t.Fatalf("clock set back %s: %+v", back, d)
		}
	}
}

func TestRevokeAndClear(t *testing.T) {
	s, dir := stored(t, good())
	if err := s.Revoke([]string{userA}); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(userA, now); d.Allow || d.Reason != offline.ReasonRevoked {
		t.Fatalf("%+v", d)
	}
	// A newer policy that still names the person ends the revocation.
	if _, err := s.Refresh(context.Background(), source{jws: sign(good().with("iat", now.Unix()+1))}, now); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(userA, now); !d.Allow {
		t.Fatalf("%+v", d)
	}
	// The tenant blocked the computer.
	if _, err := s.Refresh(context.Background(), source{err: client.ErrDeviceBlocked}, now); !errors.Is(err, client.ErrDeviceBlocked) {
		t.Fatal(err)
	}
	if d := s.Decide(userA, now); d.Allow || d.Reason != offline.ReasonNoPolicy {
		t.Fatalf("%+v", d)
	}
	if err := offline.NewStore(dir, issuer, device).Revoke([]string{userA}); err != nil {
		t.Fatal(err)
	}
}

func TestRefusedPolicyKeepsTheStoredOne(t *testing.T) {
	s, _ := stored(t, good())
	bad := sign(good().with("sub", "dev_2").with("iat", now.Unix()+1))
	if _, err := s.Refresh(context.Background(), source{jws: bad}, now); err == nil {
		t.Fatal("accepted another computer's policy")
	}
	if d := s.Decide(userA, now); !d.Allow {
		t.Fatalf("%+v", d)
	}
}

func TestStoredFileChangesAreDenied(t *testing.T) {
	s, dir := stored(t, good())
	path := filepath.Join(dir, "offline-policy.json")
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(orig, &rec); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(rec["policy"].(string), ".")
	more, _ := json.Marshal(good().with("max_offline_logins", 1000))
	rec["policy"] = parts[0] + "." + base64.RawURLEncoding.EncodeToString(more) + "." + parts[2]
	tampered, _ := json.Marshal(rec)
	for name, content := range map[string][]byte{"tampered": tampered, "garbage": []byte("x"), "empty": nil, "object": []byte("{}")} {
		if err := localfile.WriteOwnerOnly(path, content); err != nil {
			t.Fatal(err)
		}
		if d := s.Decide(userA, now); d.Allow || d.Reason != offline.ReasonInvalid {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if err := localfile.WriteOwnerOnly(path, orig); err != nil {
		t.Fatal(err)
	}
	// The policy of an earlier enrollment, or of another tenant.
	if d := offline.NewStore(dir, issuer, "dev_2").Decide(userA, now); d.Allow {
		t.Fatalf("%+v", d)
	}
	if d := offline.NewStore(dir, "https://other.example", device).Decide(userA, now); d.Allow {
		t.Fatalf("%+v", d)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if d := s.Decide(userA, now); d.Allow || d.Reason != offline.ReasonInvalid {
			t.Fatalf("world-readable: %+v", d)
		}
	}
}

// A count that cannot be written is a denial.
func TestDecideDeniesWhenTheCountCannotBeSaved(t *testing.T) {
	s, dir := stored(t, good())
	// WriteOwnerOnly's temporary file name is taken by a folder that is not empty.
	if err := os.MkdirAll(filepath.Join(dir, "offline-policy.json.tmp", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(userA, now); d.Allow || d.Reason != offline.ReasonNotPersisted {
		t.Fatalf("%+v", d)
	}
}

func TestLog(t *testing.T) {
	dir := t.TempDir()
	key := prooftest.FixedKey(prooftest.UserScalar)
	pub := key.Public().(*ecdsa.PublicKey)
	l := offline.NewLog(dir, device)
	if b, err := l.Batch(); err != nil || len(b) != 0 {
		t.Fatalf("%v %v", b, err)
	}
	if _, err := l.Append(key, userA, "logout", now); err == nil {
		t.Fatal("unknown event accepted")
	}
	for i := int64(1); i <= 3; i++ {
		if seq, err := l.Append(key, userA, proof.EventUnlock, now); err != nil || seq != i {
			t.Fatalf("%d %v", seq, err)
		}
	}
	b, err := l.Batch()
	if err != nil || len(b) != 3 {
		t.Fatalf("%d %v", len(b), err)
	}
	for i, e := range b {
		c, err := prooftest.UserOffline(e.Assertion, pub)
		if err != nil || c.Seq != int64(i+1) || c.Seq != e.Seq || c.DeviceID != device || c.At != e.At || c.Event != e.Event {
			t.Fatalf("%+v %v", c, err)
		}
	}
	if err := l.Accepted(b, 4); err == nil {
		t.Fatal("more accepted than sent")
	}
	if err := l.Accepted(b, 2); err != nil {
		t.Fatal(err)
	}
	if err := l.Accepted(b, 2); err != nil { // the same answer twice
		t.Fatal(err)
	}
	if b, _ := l.Batch(); len(b) != 1 || b[0].Seq != 3 {
		t.Fatalf("%+v", b)
	}
	if err := l.Accepted(b, 3); err != nil {
		t.Fatal(err)
	}
	// Numbers go on after everything was uploaded, and after a restart.
	if seq, err := offline.NewLog(dir, device).Append(key, userA, proof.EventLogin, now); err != nil || seq != 4 {
		t.Fatalf("%d %v", seq, err)
	}
	if err := localfile.CheckOwnerOnly(filepath.Join(dir, "offline-log.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := offline.NewLog(dir, "dev_2").Append(key, userA, proof.EventLogin, now); err == nil {
		t.Fatal("another computer's log was continued")
	}
	if err := offline.Reset(dir); err != nil {
		t.Fatal(err)
	}
	if seq, err := offline.NewLog(dir, "dev_2").Append(key, userA, proof.EventLogin, now); err != nil || seq != 1 {
		t.Fatalf("%d %v", seq, err)
	}
}

// 200 entries do not fit in a 64 KiB body, so a batch is also cut by size.
func TestBatchFitsInARequest(t *testing.T) {
	key := prooftest.FixedKey(prooftest.UserScalar)
	l := offline.NewLog(t.TempDir(), "dev_"+strings.Repeat("d", 36))
	for range 210 {
		if _, err := l.Append(key, "uk_"+strings.Repeat("u", 36), proof.EventElevation, now); err != nil {
			t.Fatal(err)
		}
	}
	total := 0
	for {
		b, err := l.Batch()
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 0 {
			break
		}
		body, err := client.OfflineLogBody(b)
		if err != nil || len(body) > proof.MaxBodyBytes || len(b) > proof.MaxOfflineEntries {
			t.Fatalf("%d entries, %d bytes, %v", len(b), len(body), err)
		}
		if b[0].Seq != int64(total+1) {
			t.Fatalf("starts at %d", b[0].Seq)
		}
		if total == 0 {
			t.Logf("first batch: %d entries, %d bytes", len(b), len(body))
		}
		total += len(b)
		if err := l.Accepted(b, len(b)); err != nil {
			t.Fatal(err)
		}
	}
	if total != 210 {
		t.Fatalf("%d entries", total)
	}
}
