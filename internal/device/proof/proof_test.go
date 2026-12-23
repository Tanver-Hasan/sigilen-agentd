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
	vecTime     = int64(1766448000)
	vecBody     = `{"client_version":"1.0.0","posture":{"disk_encrypted":null,"screen_lock":null,"firewall":null,"os_version":"Example OS 1"}}`
	vectorsPath = "testdata/vectors.json"
)

type vector struct {
	Name     string          `json:"name"`
	SignedBy string          `json:"signed_by"`
	Method   string          `json:"method,omitempty"`
	Path     string          `json:"path,omitempty"`
	Body     *string         `json:"body,omitempty"`
	Header   json.RawMessage `json:"header"`
	Claims   json.RawMessage `json:"claims"`
	JWS      string          `json:"jws"`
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
		Description: "Worked examples of wire format v1. The keys are published RFC examples: never use them. ES256 signatures are not unique; these are RFC 6979 deterministic ones, so check another implementation by verifying, and by comparing header and claims.",
		Issuer:      vecIssuer, Now: vecTime,
		Keys: map[string]vectorKey{
			"device": key("RFC 7515 appendix A.3", device),
			"user":   key("RFC 7517 appendix A.2", user),
			"tenant": key("RFC 6979 appendix A.2.5", tenant),
		},
	}
	add := func(v vector, jws string, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(jws, ".")
		if len(parts) != 3 {
			t.Fatalf("%s: not a compact JWS", v.Name)
		}
		h, err1 := base64.RawURLEncoding.DecodeString(parts[0])
		c, err2 := base64.RawURLEncoding.DecodeString(parts[1])
		if err := errors.Join(err1, err2); err != nil {
			t.Fatal(err)
		}
		v.Header, v.Claims, v.JWS = h, c, jws
		f.Vectors = append(f.Vectors, v)
	}
	jws, err := b.Enrollment(device, vecIssuer, proof.Enrollment{Code: "EXAMPLE-ENROLLMENT-CODE", Binding: "software",
		Platform: "linux", DisplayName: "example-computer", ClientVersion: "1.0.0"})
	add(vector{Name: "enrollment", SignedBy: "device"}, jws, err)
	empty, body := "", vecBody
	jws, err = b.Device(device, vecIssuer, vecDevice, "POST", "/device/v1/nonce", nil)
	add(vector{Name: "device_proof_without_body", SignedBy: "device", Method: "POST", Path: "/device/v1/nonce", Body: &empty}, jws, err)
	jws, err = b.Device(device, vecIssuer, vecDevice, "POST", "/device/v1/heartbeat", []byte(vecBody))
	add(vector{Name: "device_proof_with_body", SignedBy: "device", Method: "POST", Path: "/device/v1/heartbeat", Body: &body}, jws, err)
	jws, err = b.UserLogin(user, vecIssuer, vecUserKey, vecDevice, vecNonce, proof.EventLogin)
	add(vector{Name: "user_login", SignedBy: "user"}, jws, err)
	jws, err = proof.UserOffline(user, vecDevice, 1, proof.EventUnlock, time.Unix(vecTime, 0))
	add(vector{Name: "user_offline", SignedBy: "user"}, jws, err)
	add(vector{Name: "offline_policy", SignedBy: "tenant"}, prooftest.SignPolicy(tenant, "", "", struct {
		Iss   string `json:"iss"`
		Sub   string `json:"sub"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
		Max   int    `json:"max_offline_logins"`
		Users []any  `json:"users"`
	}{vecIssuer, vecDevice, vecTime, vecTime + 7*86400, 20, []any{struct {
		UserKeyID     string   `json:"user_key_id"`
		UserID        string   `json:"user_id"`
		Login         string   `json:"login"`
		Administrator bool     `json:"administrator"`
		Groups        []string `json:"groups"`
	}{vecUserKey, "usr_01EXAMPLE", "person@tenant.example", false, []string{"staff"}}}}), nil)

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

func TestVectorsVerify(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	device := prooftest.FixedKey(prooftest.DeviceScalar).Public().(*ecdsa.PublicKey)
	user := prooftest.FixedKey(prooftest.UserScalar).Public().(*ecdsa.PublicKey)
	checked := 0
	for _, v := range f.Vectors {
		// The fixed jti repeats across vectors: one verifier for each.
		ver := &prooftest.Verifier{Issuer: vecIssuer, Now: func() time.Time { return time.Unix(f.Now, 0) }}
		var err error
		switch v.Name {
		case "enrollment":
			_, _, err = ver.Enrollment(v.JWS)
		case "device_proof_without_body", "device_proof_with_body":
			_, err = ver.Device(proof.Scheme+" "+v.JWS, v.Method, v.Path, []byte(*v.Body), func(string) *ecdsa.PublicKey { return device })
		case "user_login":
			_, err = ver.UserLogin(v.JWS, user)
		case "user_offline":
			_, err = prooftest.UserOffline(v.JWS, user)
		default:
			continue // offline_policy: checked in package offline
		}
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
		}
		checked++
	}
	if checked != 5 {
		t.Fatalf("checked %d vectors", checked)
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
	_, errs["seq 0"] = proof.UserOffline(key, vecDevice, 0, proof.EventLogin, time.Unix(vecTime, 0))
	_, errs["offline event"] = proof.UserOffline(key, vecDevice, 1, "", time.Unix(vecTime, 0))
	b.NewJTI = func() (string, error) { return "", errors.New("no randomness") }
	_, errs["no jti"] = b.Device(key, vecIssuer, vecDevice, "GET", "/", nil)
	for name, err := range errs {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
