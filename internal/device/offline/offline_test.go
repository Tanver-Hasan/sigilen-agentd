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
		Vectors []struct{ Name, JWS, Expected, Reason string }
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	keys, err := offline.ParseJWKS(jwks(&tenant.Private.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{"wrong_iss": "bad_iss", "wrong_sub": "bad_sub", "wrong_typ": "bad_typ", "expired": "expired", "wrong_key": "bad_signature"}
	policies := 0
	for _, v := range f.Vectors {
		p, err := offline.Verify(v.JWS, keys, issuer, "dev_01EXAMPLE", time.Unix(f.Now, 0))
		if !strings.HasPrefix(v.Name, "offline_policy") {
			if err == nil {
				t.Errorf("%s passed as a policy", v.Name)
			}
			continue
		}
		policies++
		if v.Expected == "valid" {
			if err != nil || p.MaxOfflineLogins != 20 || len(p.Users) != 1 || p.Users[0].UserKeyID != "uk_01EXAMPLE" {
				t.Fatalf("%+v %v", p, err)
			}
			continue
		}
		var ve *offline.VerifyError
		if !errors.As(err, &ve) || reasons[v.Reason] == "" || ve.Reason != reasons[v.Reason] {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
	if policies != 1+len(reasons) {
		t.Fatalf("%d policy vectors", policies)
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
	if st, err := s.Status(now); err != nil || st.Used[userA] != 2 {
		t.Fatalf("%+v %v", st, err)
	}
	// Neither the same policy, a newer one, nor being blocked for a while
	// starts the count again. An online login does.
	ctx := context.Background()
	limited := func(what string) {
		t.Helper()
		if d := s.Decide(userA, now.Add(time.Minute)); d.Allow || d.Reason != offline.ReasonLimit {
			t.Fatalf("%s: %+v", what, d)
		}
	}
	if _, err := s.Refresh(ctx, source{jws: sign(good())}, now); err != nil {
		t.Fatal(err)
	}
	limited("same policy")
	newer := source{jws: sign(good().with("iat", now.Unix()+5))}
	if _, err := s.Refresh(ctx, newer, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	limited("newer policy")
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(userA, now.Add(time.Minute)); d.Allow || d.Reason != offline.ReasonNoPolicy {
		t.Fatalf("cleared: %+v", d)
	}
	if _, err := s.Refresh(ctx, newer, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	limited("policy after being blocked")
	if err := s.OnlineLogin(userA); err != nil {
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
	l := offline.NewLog(dir, issuer, device)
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
	ver := &prooftest.Verifier{Issuer: issuer}
	for i, e := range b {
		c, err := ver.UserOffline(e.Assertion, pub)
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
	if seq, err := offline.NewLog(dir, issuer, device).Append(key, userA, proof.EventLogin, now); err != nil || seq != 4 {
		t.Fatalf("%d %v", seq, err)
	}
	if err := localfile.CheckOwnerOnly(filepath.Join(dir, "offline-log.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := offline.NewLog(dir, issuer, "dev_2").Append(key, userA, proof.EventLogin, now); err == nil {
		t.Fatal("another computer's log was continued")
	}
	if err := offline.Reset(dir); err != nil {
		t.Fatal(err)
	}
	if seq, err := offline.NewLog(dir, issuer, "dev_2").Append(key, userA, proof.EventLogin, now); err != nil || seq != 1 {
		t.Fatalf("%d %v", seq, err)
	}
}

// An upload holds at most 100 entries, and fewer when they would not fit in
// a 64 KiB body.
func TestBatchFitsInARequest(t *testing.T) {
	key := prooftest.FixedKey(prooftest.UserScalar)
	for name, tc := range map[string]struct {
		issuer string
		first  int // 0: fewer than 100
	}{
		"by count": {issuer, 100},
		"by size":  {"https://" + strings.Repeat("tenant.", 30) + "example", 0},
	} {
		t.Run(name, func(t *testing.T) {
			l := offline.NewLog(t.TempDir(), tc.issuer, "dev_1")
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
				if err != nil || len(body) > 65536 || len(b) > 100 {
					t.Fatalf("%d entries, %d bytes, %v", len(b), len(body), err)
				}
				if total == 0 && ((tc.first > 0 && len(b) != tc.first) || (tc.first == 0 && len(b) >= 100)) {
					t.Fatalf("first batch: %d entries, %d bytes", len(b), len(body))
				}
				if b[0].Seq != int64(total+1) {
					t.Fatalf("starts at %d", b[0].Seq)
				}
				total += len(b)
				if err := l.Accepted(b, len(b)); err != nil {
					t.Fatal(err)
				}
			}
			if total != 210 {
				t.Fatalf("%d entries", total)
			}
		})
	}
}

func twoUsers() claims {
	return good().with("users", []claims{
		{"user_key_id": userA, "user_id": "u1", "login": "a@example", "administrator": false, "groups": []string{}},
		{"user_key_id": "uk_b", "user_id": "u2", "login": "b@example", "administrator": false, "groups": []string{}}})
}

func TestLimitIsForEachUserKey(t *testing.T) {
	s, _ := stored(t, twoUsers())
	use := func(id string, want ...bool) {
		t.Helper()
		for i, w := range want {
			if d := s.Decide(id, now); d.Allow != w || (!w && d.Reason != offline.ReasonLimit) {
				t.Fatalf("%s, login %d: %+v", id, i+1, d)
			}
		}
	}
	use(userA, true, true, false)
	use("uk_b", true, true, false) // not used up by the other person
	if err := s.OnlineLogin("uk_b"); err != nil {
		t.Fatal(err)
	}
	use(userA, false) // another person's online login does not help
	use("uk_b", true, true, false)
	if err := s.OnlineLogin("uk_unknown"); err != nil {
		t.Fatal(err)
	}
	if err := offline.NewStore(t.TempDir(), issuer, device).OnlineLogin(userA); err != nil {
		t.Fatalf("without a file: %v", err)
	}
}

// A file of wire format 1.0 has one count for the computer.
func TestVersion1FileIsRead(t *testing.T) {
	v1 := func(used int, jws string) []byte {
		raw, err := json.Marshal(map[string]any{"version": 1, "policy": jws,
			"key":  jose.JSONWebKey{Key: &tenant.Private.PublicKey, KeyID: prooftest.KID(tenant.Public())},
			"used": used, "last_seen": now.Unix(), "revoked": []string{"uk_b"}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	open := func(raw []byte) *offline.Store {
		dir := t.TempDir()
		if err := localfile.WriteOwnerOnly(filepath.Join(dir, "offline-policy.json"), raw); err != nil {
			t.Fatal(err)
		}
		return offline.NewStore(dir, issuer, device)
	}
	s := open(v1(1, sign(twoUsers())))
	if st, err := s.Status(now); err != nil || st.Used[userA] != 1 || st.Used["uk_b"] != 1 {
		t.Fatalf("%+v %v", st, err)
	}
	if d := s.Decide("uk_b", now); d.Allow || d.Reason != offline.ReasonRevoked {
		t.Fatalf("%+v", d)
	}
	for i, want := range []bool{true, false} { // one of two was used before
		if d := s.Decide(userA, now); d.Allow != want {
			t.Fatalf("login %d: %+v", i+1, d)
		}
	}
	// The old count also survives a newer policy.
	s = open(v1(2, sign(twoUsers())))
	if _, err := s.Refresh(context.Background(), source{jws: sign(twoUsers().with("iat", now.Unix()+1))}, now); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(userA, now); d.Allow || d.Reason != offline.ReasonLimit {
		t.Fatalf("%+v", d)
	}
	for name, raw := range map[string][]byte{
		"negative count":  v1(-1, sign(twoUsers())),
		"other computer":  v1(0, sign(twoUsers().with("sub", "dev_2"))),
		"unknown version": []byte(strings.Replace(string(v1(0, sign(twoUsers()))), `"version":1`, `"version":3`, 1)),
	} {
		if d := open(raw).Decide(userA, now); d.Allow || d.Reason != offline.ReasonInvalid {
			t.Errorf("%s: %+v", name, d)
		}
	}
}
