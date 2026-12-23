package proof_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof/prooftest"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

const (
	vecIssuer   = "https://tenant.example"
	vecDevice   = "dev_01EXAMPLE"
	vecUserKey  = "uk_01EXAMPLE"
	vecJTI      = "AAECAwQFBgcICQoLDA0ODw"
	vecNonce    = "bm9uY2UtZXhhbXBsZS0wMDAx"
	vecLogin    = "person@tenant.example"
	vecTime     = int64(1766448000)
	vecBody     = `{"client_version":"1.0.0","posture":{"disk_encrypted":null,"screen_lock":null,"firewall":null,"os_version":"Example OS 1"}}`
	vectorsPath = "testdata/vectors.json"
)

type vector struct {
	Name string `json:"name"`
	// SignedBy is the key that made the signature; PublicJWK is the key a
	// verifier must use. They differ only in a wrong_key vector.
	SignedBy string          `json:"signed_by"`
	Typ      string          `json:"typ"`
	Issuer   string          `json:"issuer"`
	Public   json.RawMessage `json:"public_jwk"`
	VerifyAt int64           `json:"verify_at"`
	Expected string          `json:"expected"` // valid or invalid
	Reason   string          `json:"reason"`
	Context  *vectorContext  `json:"context,omitempty"`
	Method   string          `json:"method,omitempty"`
	Path     string          `json:"path,omitempty"`
	Body     *string         `json:"body,omitempty"`
	Header   json.RawMessage `json:"header"`
	Claims   json.RawMessage `json:"claims"`
	JWS      string          `json:"jws"`
}

// vectorContext is what the rest of the request says: the claims of the same
// name must be equal to it.
type vectorContext struct {
	DeviceID  string      `json:"device_id"`
	UserKeyID string      `json:"user_key_id,omitempty"`
	Login     string      `json:"login,omitempty"`
	Nonce     string      `json:"nonce,omitempty"`
	Event     proof.Event `json:"event,omitempty"`
	Seq       int64       `json:"seq,omitempty"`
	At        int64       `json:"at,omitempty"`
}

type vectorKey struct {
	Note string          `json:"note"`
	KID  string          `json:"kid"`
	JWK  json.RawMessage `json:"private_jwk"`
}

type vectorFile struct {
	Description string               `json:"description"`
	Issuer      string               `json:"issuer"`
	Now         int64                `json:"now"`
	Keys        map[string]vectorKey `json:"keys"`
	Vectors     []vector             `json:"vectors"`
}

func builder() proof.Builder {
	return proof.Builder{
		Now:    func() time.Time { return time.Unix(vecTime, 0) },
		NewJTI: func() (string, error) { return vecJTI, nil },
	}
}

func publicJWK(t *testing.T, s prooftest.Signer) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKey{Key: s.Public()})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func decode(t *testing.T, jws string) (header, claims json.RawMessage) {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatal("not a compact JWS")
	}
	h, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	c, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	return h, c
}

func buildVectors(t *testing.T) []byte {
	t.Helper()
	b := builder()
	device, user, tenant := prooftest.FixedKey(prooftest.DeviceScalar), prooftest.FixedKey(prooftest.UserScalar), prooftest.FixedKey(prooftest.TenantScalar)
	key := func(note string, s prooftest.Signer) vectorKey {
		raw, err := json.Marshal(jose.JSONWebKey{Key: s.Private})
		if err != nil {
			t.Fatal(err)
		}
		return vectorKey{Note: note, KID: prooftest.KID(s.Public()), JWK: raw}
	}
	f := vectorFile{
		Description: "Worked examples of wire format v1.1. Each vector has what a verifier needs: the key it holds (public_jwk), the expected typ and issuer, the time to verify at (Unix seconds, 30 s leeway), the rest of the request (method, path, body, context) and the expected result with a reason. An invalid vector has exactly one fault. A repeated jti across vectors is no fault. The keys are published RFC examples: never use them. ES256 signatures are not unique; these are RFC 6979 deterministic ones, so check another implementation by verifying, and by comparing header and claims.",
		Issuer:      vecIssuer, Now: vecTime,
		Keys: map[string]vectorKey{
			"device": key("RFC 7515 appendix A.3", device),
			"user":   key("RFC 7517 appendix A.2", user),
			"tenant": key("RFC 6979 appendix A.2.5", tenant),
		},
	}
	keys := map[string]prooftest.Signer{"device": device, "user": user, "tenant": tenant}
	add := func(v vector, jws string, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if v.Issuer, v.VerifyAt = vecIssuer, vecTime; v.Reason == "" {
			v.Expected, v.Reason = "valid", "ok"
		} else {
			v.Expected = "invalid"
		}
		if v.Public == nil {
			v.Public = publicJWK(t, keys[v.SignedBy])
		}
		v.Header, v.Claims = decode(t, jws)
		v.JWS = jws
		f.Vectors = append(f.Vectors, v)
	}
	// family adds one signed object: valid, and with each fault that is
	// common to all. mk signs with the given clock and issuer.
	type maker func(b proof.Builder, issuer string) (string, error)
	family := func(v vector, otherKey, otherTyp string, expires bool, mk maker) {
		t.Helper()
		good, err := mk(b, vecIssuer)
		add(v, good, err)
		_, claims := decode(t, good)
		bad := func(reason string) vector {
			w := v
			w.Name, w.Reason = v.Name+"_"+reason, reason
			return w
		}
		issuerFault := "wrong_aud"
		if v.Typ == proof.TypeOfflinePolicy {
			issuerFault = "wrong_iss"
		}
		jws, err := mk(b, "https://other.example")
		add(bad(issuerFault), jws, err)
		add(bad("wrong_typ"), prooftest.Sign(keys[v.SignedBy], "", otherTyp, claims), nil)
		w := bad("wrong_key")
		w.Public, w.SignedBy = publicJWK(t, keys[v.SignedBy]), otherKey
		add(w, prooftest.Sign(keys[otherKey], prooftest.KID(keys[v.SignedBy].Public()), v.Typ, claims), nil)
		if expires {
			old := b
			old.Now = func() time.Time { return time.Unix(vecTime-151, 0) }
			jws, err := mk(old, vecIssuer)
			add(bad("expired"), jws, err)
		}
	}

	family(vector{Name: "enrollment", SignedBy: "device", Typ: proof.TypeEnrollment}, "user", proof.TypeDevice, true,
		func(b proof.Builder, issuer string) (string, error) {
			return b.Enrollment(device, issuer, proof.Enrollment{Code: "EXAMPLE-ENROLLMENT-CODE", Binding: "software",
				Platform: "linux", DisplayName: "example-computer", ClientVersion: "1.0.0"})
		})
	empty, body, otherBody := "", vecBody, strings.Replace(vecBody, "null", "true", 1)
	inDevice := &vectorContext{DeviceID: vecDevice}
	jws, err := b.Device(device, vecIssuer, vecDevice, "POST", "/device/v1/nonce", nil)
	add(vector{Name: "device_proof_without_body", SignedBy: "device", Typ: proof.TypeDevice, Context: inDevice,
		Method: "POST", Path: "/device/v1/nonce", Body: &empty}, jws, err)
	proofVector := vector{Name: "device_proof_with_body", SignedBy: "device", Typ: proof.TypeDevice, Context: inDevice,
		Method: "POST", Path: "/device/v1/heartbeat", Body: &body}
	proofMaker := func(b proof.Builder, issuer string) (string, error) {
		return b.Device(device, issuer, vecDevice, "POST", "/device/v1/heartbeat", []byte(vecBody))
	}
	family(proofVector, "user", proof.TypeEnrollment, true, proofMaker)
	proofVector.Name, proofVector.Reason, proofVector.Body = "device_proof_with_body_body_hash_mismatch", "body_hash_mismatch", &otherBody
	jws, err = proofMaker(b, vecIssuer)
	add(proofVector, jws, err)

	possession := vector{Name: "user_key_possession", SignedBy: "user", Typ: proof.TypeUserKey,
		Context: &vectorContext{DeviceID: vecDevice, Login: vecLogin, Nonce: vecNonce}}
	possess := func(b proof.Builder, issuer, device, login, nonce string) (string, error) {
		return b.UserKey(user, issuer, device, login, nonce)
	}
	family(possession, "device", proof.TypeUserLogin, true, func(b proof.Builder, issuer string) (string, error) {
		return possess(b, issuer, vecDevice, vecLogin, vecNonce)
	})
	for _, c := range [][4]string{{"wrong_device_id", "dev_02EXAMPLE", vecLogin, vecNonce}, {"wrong_login", vecDevice, "other@tenant.example", vecNonce},
		{"wrong_nonce", vecDevice, vecLogin, "b3RoZXItbm9uY2UtMDAwMDAx"}} {
		w := possession
		w.Name, w.Reason = w.Name+"_"+c[0], c[0]
		jws, err := possess(b, vecIssuer, c[1], c[2], c[3])
		add(w, jws, err)
	}

	family(vector{Name: "user_login", SignedBy: "user", Typ: proof.TypeUserLogin,
		Context: &vectorContext{DeviceID: vecDevice, UserKeyID: vecUserKey, Nonce: vecNonce, Event: proof.EventLogin}},
		"device", proof.TypeUserKey, true, func(b proof.Builder, issuer string) (string, error) {
			return b.UserLogin(user, issuer, vecUserKey, vecDevice, vecNonce, proof.EventLogin)
		})

	// An offline assertion has no exp, so no expired vector.
	entry := vector{Name: "user_offline", SignedBy: "user", Typ: proof.TypeUserOffline,
		Context: &vectorContext{DeviceID: vecDevice, UserKeyID: vecUserKey, Event: proof.EventUnlock, Seq: 1, At: vecTime}}
	family(entry, "device", proof.TypeUserLogin, false, func(_ proof.Builder, issuer string) (string, error) {
		return proof.UserOffline(user, issuer, vecDevice, 1, proof.EventUnlock, time.Unix(vecTime, 0))
	})
	missing := entry
	missing.Name, missing.Reason = "user_offline_missing_aud", "missing_aud"
	add(missing, prooftest.Sign(user, "", proof.TypeUserOffline, struct {
		DeviceID string      `json:"device_id"`
		Seq      int64       `json:"seq"`
		Event    proof.Event `json:"event"`
		At       int64       `json:"at"`
	}{vecDevice, 1, proof.EventUnlock, vecTime}), nil)
	for _, c := range []struct {
		reason, device string
		seq            int64
	}{{"wrong_device_id", "dev_02EXAMPLE", 1}, {"wrong_seq", vecDevice, 2}} {
		w := entry
		w.Name, w.Reason = w.Name+"_"+c.reason, c.reason
		jws, err := proof.UserOffline(user, vecIssuer, c.device, c.seq, proof.EventUnlock, time.Unix(vecTime, 0))
		add(w, jws, err)
	}

	policyFor := func(b proof.Builder, issuer, sub string) (string, error) {
		iat := b.Now().Unix()
		exp := vecTime + 7*86400
		if iat != vecTime {
			exp = vecTime - 31
		}
		return prooftest.SignPolicy(tenant, "", "", struct {
			Iss   string `json:"iss"`
			Sub   string `json:"sub"`
			Iat   int64  `json:"iat"`
			Exp   int64  `json:"exp"`
			Max   int    `json:"max_offline_logins"`
			Users []any  `json:"users"`
		}{issuer, sub, iat, exp, 20, []any{struct {
			UserKeyID     string   `json:"user_key_id"`
			UserID        string   `json:"user_id"`
			Login         string   `json:"login"`
			Administrator bool     `json:"administrator"`
			Groups        []string `json:"groups"`
		}{vecUserKey, "usr_01EXAMPLE", vecLogin, false, []string{"staff"}}}}), nil
	}
	policy := vector{Name: "offline_policy", SignedBy: "tenant", Typ: proof.TypeOfflinePolicy, Context: inDevice}
	family(policy, "device", "JWT", true, func(b proof.Builder, issuer string) (string, error) { return policyFor(b, issuer, vecDevice) })
	policy.Name, policy.Reason = "offline_policy_wrong_sub", "wrong_sub"
	jws, err = policyFor(b, vecIssuer, "dev_02EXAMPLE")
	add(policy, jws, err)

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// The worked vectors are the contract with the tenant: a change here is a
// change of the wire format.
func TestVectors(t *testing.T) {
	got := buildVectors(t)
	if *update {
		if err := os.WriteFile(vectorsPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))) {
		t.Fatalf("vectors changed; got:\n%s", got)
	}
}

// Every vector is checked with nothing but what it carries, and an invalid
// one must fail for its stated reason.
func TestVectorsVerify(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{"wrong_aud": "wrong aud", "missing_aud": "wrong aud", "wrong_typ": "wrong typ", "wrong_key": "wrong signature",
		"expired": "outside its lifetime", "body_hash_mismatch": "bound to another request",
		"wrong_device_id": "wrong context", "wrong_login": "wrong context", "wrong_nonce": "wrong context", "wrong_seq": "wrong context"}
	same := func(ok bool, err error) error {
		if err == nil && !ok {
			return errors.New("wrong context")
		}
		return err
	}
	seen := map[string]map[string]bool{}
	for _, v := range f.Vectors {
		if v.Typ == proof.TypeOfflinePolicy {
			continue // checked in package offline
		}
		key, err := prooftest.PublicJWK(v.Public)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		// The fixed jti repeats across vectors: one verifier for each.
		ver := &prooftest.Verifier{Issuer: v.Issuer, Now: func() time.Time { return time.Unix(v.VerifyAt, 0) }}
		switch v.Typ {
		case proof.TypeEnrollment:
			_, _, err = ver.Enrollment(v.JWS)
		case proof.TypeDevice:
			_, err = ver.Device(proof.Scheme+" "+v.JWS, v.Method, v.Path, []byte(*v.Body), func(id string) *ecdsa.PublicKey {
				if id != v.Context.DeviceID {
					return nil
				}
				return key
			})
		case proof.TypeUserKey:
			var c *prooftest.UserKeyClaims
			c, err = ver.UserKey(v.JWS, key)
			err = same(err != nil || (c.DeviceID == v.Context.DeviceID && c.Login == v.Context.Login && c.Nonce == v.Context.Nonce), err)
		case proof.TypeUserLogin:
			var c *prooftest.LoginClaims
			c, err = ver.UserLogin(v.JWS, key)
			err = same(err != nil || (c.Iss == v.Context.UserKeyID && c.DeviceID == v.Context.DeviceID && c.Nonce == v.Context.Nonce && c.Event == v.Context.Event), err)
		case proof.TypeUserOffline:
			var c *prooftest.OfflineClaims
			c, err = ver.UserOffline(v.JWS, key)
			err = same(err != nil || (c.DeviceID == v.Context.DeviceID && c.Seq == v.Context.Seq && c.Event == v.Context.Event && c.At == v.Context.At), err)
		default:
			t.Fatalf("%s: typ %q", v.Name, v.Typ)
		}
		switch v.Expected {
		case "valid":
			if err != nil || v.Reason != "ok" {
				t.Errorf("%s: %v", v.Name, err)
			}
		case "invalid":
			if want := reasons[v.Reason]; want == "" || err == nil || err.Error() != want {
				t.Errorf("%s: %v, want %q", v.Name, err, want)
			}
		default:
			t.Errorf("%s: expected %q", v.Name, v.Expected)
		}
		if seen[v.Typ] == nil {
			seen[v.Typ] = map[string]bool{}
		}
		seen[v.Typ][v.Reason] = true
	}
	for typ, want := range map[string][]string{
		proof.TypeEnrollment:  {"ok", "wrong_aud", "wrong_typ", "wrong_key", "expired"},
		proof.TypeDevice:      {"ok", "wrong_aud", "wrong_typ", "wrong_key", "expired", "body_hash_mismatch"},
		proof.TypeUserKey:     {"ok", "wrong_aud", "wrong_typ", "wrong_key", "expired", "wrong_device_id", "wrong_login", "wrong_nonce"},
		proof.TypeUserLogin:   {"ok", "wrong_aud", "wrong_typ", "wrong_key", "expired"},
		proof.TypeUserOffline: {"ok", "wrong_aud", "missing_aud", "wrong_typ", "wrong_key", "wrong_device_id", "wrong_seq"},
	} {
		for _, reason := range want {
			if !seen[typ][reason] {
				t.Errorf("no %s vector for %s", reason, typ)
			}
		}
	}
}

func TestBodySHA256(t *testing.T) {
	// FIPS 180-4 examples: the empty string and "abc".
	if got := proof.BodySHA256(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal(got)
	}
	if got := proof.BodySHA256([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(got)
	}
}

// The verifier used by every other test must itself refuse what a tenant
// refuses, or those tests prove nothing.
func TestVerifierRefuses(t *testing.T) {
	key, other := prooftest.FixedKey(prooftest.DeviceScalar), prooftest.FixedKey(prooftest.UserScalar)
	pub := key.Public().(*ecdsa.PublicKey)
	lookup := func(id string) *ecdsa.PublicKey {
		if id == vecDevice {
			return pub
		}
		return nil
	}
	at := time.Unix(vecTime, 0)
	mk := func(s prooftest.Signer, issuer, id string) string {
		jws, err := builder().Device(s, issuer, id, "POST", "/p", []byte("b"))
		if err != nil {
			t.Fatal(err)
		}
		return proof.Scheme + " " + jws
	}
	good := mk(key, vecIssuer, vecDevice)
	login, _ := builder().UserLogin(key, vecIssuer, vecUserKey, vecDevice, "n", proof.EventLogin)
	for name, tc := range map[string]struct {
		auth, method, path, body string
		now                      time.Time
	}{
		"other key":      {mk(other, vecIssuer, vecDevice), "POST", "/p", "b", at},
		"other issuer":   {mk(key, vecIssuer+"/", vecDevice), "POST", "/p", "b", at},
		"unknown device": {mk(key, vecIssuer, "dev_x"), "POST", "/p", "b", at},
		"other method":   {good, "GET", "/p", "b", at},
		"other path":     {good, "POST", "/q", "b", at},
		"other body":     {good, "POST", "/p", "c", at},
		"expired":        {good, "POST", "/p", "b", at.Add(91 * time.Second)},
		"from ahead":     {good, "POST", "/p", "b", at.Add(-31 * time.Second)},
		"scheme":         {strings.Replace(good, proof.Scheme, "Bearer", 1), "POST", "/p", "b", at},
		"other typ":      {proof.Scheme + " " + login, "POST", "/p", "b", at},
	} {
		v := &prooftest.Verifier{Issuer: vecIssuer, Now: func() time.Time { return tc.now }}
		if _, err := v.Device(tc.auth, tc.method, tc.path, []byte(tc.body), lookup); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	v := &prooftest.Verifier{Issuer: vecIssuer, Now: func() time.Time { return at }}
	if _, err := v.Device(good, "POST", "/p", []byte("b"), lookup); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Device(good, "POST", "/p", []byte("b"), lookup); err == nil {
		t.Fatal("a repeated jti was accepted")
	}
}

func TestRandomJTIAndLifetimes(t *testing.T) {
	key := prooftest.FixedKey(prooftest.DeviceScalar)
	v := &prooftest.Verifier{Issuer: vecIssuer}
	seen := map[string]bool{}
	for range 50 {
		jws, err := proof.Builder{}.Device(key, vecIssuer, vecDevice, "GET", "/p", nil)
		if err != nil {
			t.Fatal(err)
		}
		c, err := v.Device(proof.Scheme+" "+jws, "GET", "/p", nil, func(string) *ecdsa.PublicKey { return key.Public().(*ecdsa.PublicKey) })
		if err != nil {
			t.Fatal(err)
		}
		if raw, err := base64.RawURLEncoding.DecodeString(c.Jti); err != nil || len(raw) < 16 || seen[c.Jti] {
			t.Fatalf("jti %q", c.Jti)
		}
		seen[c.Jti] = true
	}
}

func TestBuilderRefusesIncompleteInput(t *testing.T) {
	key := prooftest.FixedKey(prooftest.DeviceScalar)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := builder()
	errs := map[string]error{}
	_, errs["no device"] = b.Device(key, vecIssuer, "", "GET", "/", nil)
	_, errs["no issuer"] = b.Device(key, "", vecDevice, "GET", "/", nil)
	_, errs["nil key"] = b.Device(nil, vecIssuer, vecDevice, "GET", "/", nil)
	_, errs["P-384"] = b.Device(p384, vecIssuer, vecDevice, "GET", "/", nil)
	_, errs["no code"] = b.Enrollment(key, vecIssuer, proof.Enrollment{Binding: "software", Platform: "linux", DisplayName: "x"})
	_, errs["no nonce"] = b.UserLogin(key, vecIssuer, vecUserKey, vecDevice, "", proof.EventLogin)
	_, errs["bad event"] = b.UserLogin(key, vecIssuer, vecUserKey, vecDevice, "n", "logout")
	_, errs["possession without issuer"] = b.UserKey(key, "", vecDevice, vecLogin, "n")
	_, errs["possession without device"] = b.UserKey(key, vecIssuer, "", vecLogin, "n")
	_, errs["possession without login"] = b.UserKey(key, vecIssuer, vecDevice, "", "n")
	_, errs["possession without nonce"] = b.UserKey(key, vecIssuer, vecDevice, vecLogin, "")
	_, errs["offline without issuer"] = proof.UserOffline(key, "", vecDevice, 1, proof.EventLogin, time.Unix(vecTime, 0))
	_, errs["seq 0"] = proof.UserOffline(key, vecIssuer, vecDevice, 0, proof.EventLogin, time.Unix(vecTime, 0))
	_, errs["offline event"] = proof.UserOffline(key, vecIssuer, vecDevice, 1, "", time.Unix(vecTime, 0))
	b.NewJTI = func() (string, error) { return "", errors.New("no randomness") }
	_, errs["no jti"] = b.Device(key, vecIssuer, vecDevice, "GET", "/", nil)
	for name, err := range errs {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
