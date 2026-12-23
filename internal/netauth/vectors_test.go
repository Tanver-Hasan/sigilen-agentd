package netauth_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

const (
	vecIssuer    = "https://tenant.example"
	vecConnector = "con_01EXAMPLE"
	vecTime      = int64(1766448000)
	vecReqJTI    = "AAECAwQFBgcICQoLDA0ODw"
	vecRequestID = "3f2a1c44-5b6d-4e7f-8a9b-0c1d2e3f4a5b"
	vecDevice    = "nd_01EXAMPLE"
	vecBody      = `{"request_id":"` + vecRequestID + `","device_id":"` + vecDevice + `","username":"person@tenant.example","nas_identifier":"vpn-1","wire":"1.0","password":"EXAMPLE-password \"1\""}`
	vectorsPath  = "testdata/vectors.json"
)

type vectorKey struct {
	Note string          `json:"note"`
	KID  string          `json:"kid"`
	JWK  json.RawMessage `json:"private_jwk"`
}

type requestVector struct {
	Name         string          `json:"name"`
	Expected     string          `json:"expected"`
	Reason       string          `json:"reason"`
	VerifyAt     int64           `json:"verify_at"`
	Method       string          `json:"method"`
	Path         string          `json:"path"`
	Body         string          `json:"body"`
	BodySHA256   string          `json:"body_sha256"`
	Header       json.RawMessage `json:"header"`
	Claims       json.RawMessage `json:"claims"`
	SigningInput string          `json:"signing_input"`
	JWS          string          `json:"jws"`
}

type answerVector struct {
	Name     string `json:"name"`
	Typ      string `json:"typ"`
	Expected string `json:"expected"`
	// Result is the decision a verifier gets from a valid decision.
	Result   string          `json:"result,omitempty"`
	Reason   string          `json:"reason"`
	VerifyAt int64           `json:"verify_at"`
	Header   json.RawMessage `json:"header"`
	Claims   json.RawMessage `json:"claims"`
	JWS      string          `json:"jws"`
}

type vectorFile struct {
	Description string               `json:"description"`
	Wire        string               `json:"wire"`
	Issuer      string               `json:"issuer"`
	ConnectorID string               `json:"connector_id"`
	Asked       map[string]string    `json:"asked"`
	Keys        map[string]vectorKey `json:"keys"`
	Requests    []requestVector      `json:"requests"`
	Decisions   []answerVector       `json:"decisions"`
	Configs     []answerVector       `json:"configs"`
}

func split(t *testing.T, jws string) (header, claims json.RawMessage, signingInput string) {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatal("not a compact JWS")
	}
	h, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	c, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return h, c, parts[0] + "." + parts[1]
}

type fixedSigner struct{ key *ecdsa.PrivateKey }

func (s fixedSigner) Sign(claims []byte) (string, error) {
	return netauthtest.Sign(s.key, "sigilen-netauth+jwt", claims), nil
}

// jwksOnly serves the vector tenant's keys and nothing else, and keeps the
// last request.
type jwksOnly struct {
	key  *ecdsa.PublicKey
	last *http.Request
	body []byte
}

func (j *jwksOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	res := &http.Response{StatusCode: http.StatusTeapot, Header: http.Header{}, Body: http.NoBody, Request: r}
	if r.URL.String() == vecIssuer+"/.well-known/jwks.json" {
		raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: j.key, KeyID: netauthtest.KID(j.key), Use: "sig", Algorithm: "ES256"}}})
		if err != nil {
			return nil, err
		}
		res.StatusCode, res.Body = http.StatusOK, io.NopCloser(strings.NewReader(string(raw)))
		return res, nil
	}
	j.last = r
	j.body, _ = io.ReadAll(r.Body)
	return res, r.Body.Close()
}

func vectorClient(t *testing.T, at int64) (*netauth.Client, *jwksOnly) {
	t.Helper()
	rt := &jwksOnly{key: &netauthtest.FixedKey(netauthtest.TenantScalar).PublicKey}
	c, err := netauth.New(netauth.Config{Issuer: vecIssuer, ConnectorID: vecConnector,
		Signer:     fixedSigner{netauthtest.FixedKey(netauthtest.InterfaceScalar)},
		HTTPClient: &http.Client{Transport: rt},
		Now:        func() time.Time { return time.Unix(at, 0) },
		NewID:      func() string { return vecReqJTI }})
	if err != nil {
		t.Fatal(err)
	}
	return c, rt
}

func buildVectors(t *testing.T) []byte {
	t.Helper()
	agent, tenant := netauthtest.FixedKey(netauthtest.InterfaceScalar), netauthtest.FixedKey(netauthtest.TenantScalar)
	key := func(note string, k *ecdsa.PrivateKey) vectorKey {
		raw, err := json.Marshal(jose.JSONWebKey{Key: k})
		if err != nil {
			t.Fatal(err)
		}
		return vectorKey{note, netauthtest.KID(&k.PublicKey), raw}
	}
	f := vectorFile{
		Description: "Worked examples of network login wire format 1.0. requests: what the agent sends (verify with the interface key); decisions and configs: what the tenant sends (verify with the tenant key), as the answer to the call in \"asked\". verify_at is the verifier's clock in Unix seconds (30 s skew allowed). An invalid vector has exactly one fault, named by reason; the reasons are the names used here, not part of the wire format. A repeated jti across vectors is no fault. The keys are published RFC examples: never use them. ES256 signatures are not unique (these are RFC 6979 deterministic): compare another signer by its signing_input, or by header and claims, and by verifying, not by the signature.",
		Wire:        netauth.Wire, Issuer: vecIssuer, ConnectorID: vecConnector,
		Asked: map[string]string{"request_id": vecRequestID, "device_id": vecDevice, "req_jti": vecReqJTI},
		Keys: map[string]vectorKey{
			"interface": key("RFC 7515 appendix A.3", agent),
			"tenant":    key("RFC 6979 appendix A.2.5", tenant),
		},
	}
	type claims = map[string]any
	expected := func(reason string) string {
		if reason == "ok" {
			return "valid"
		}
		return "invalid"
	}

	connector := "urn:sigilen:connector:" + vecConnector
	request := func(name, reason, path, body string, edit func(*netauthtest.Claims)) {
		c := netauthtest.Claims{Iss: connector, Aud: vecIssuer, Iat: vecTime, Exp: vecTime + 60, Jti: vecReqJTI,
			HTM: "POST", HTUPath: path, BodySHA256: netauth.BodySHA256([]byte(body))}
		if edit != nil {
			edit(&c)
		}
		jws := netauthtest.Sign(agent, "sigilen-netauth+jwt", c)
		h, cl, in := split(t, jws)
		f.Requests = append(f.Requests, requestVector{Name: name, Expected: expected(reason), Reason: reason, VerifyAt: vecTime,
			Method: "POST", Path: path, Body: body, BodySHA256: netauth.BodySHA256([]byte(body)), Header: h, Claims: cl, SigningInput: in, JWS: jws})
	}
	request("decide_request", "ok", netauth.PathDecide, vecBody, nil)
	request("config_request", "ok", netauth.PathConfig, `{"wire":"1.0"}`, nil)
	request("decide_request_other_path", "htu_path", netauth.PathDecide, vecBody, func(c *netauthtest.Claims) { c.HTUPath = netauth.PathConfig })
	request("decide_request_other_body", "body_sha256", netauth.PathDecide, vecBody, func(c *netauthtest.Claims) { c.BodySHA256 = netauth.BodySHA256(nil) })
	request("decide_request_wrong_aud", "aud", netauth.PathDecide, vecBody, func(c *netauthtest.Claims) { c.Aud = "https://other.example" })
	request("decide_request_too_long", "lifetime", netauth.PathDecide, vecBody, func(c *netauthtest.Claims) { c.Exp = c.Iat + 121 })

	common := func() claims {
		return claims{"iss": vecIssuer, "aud": connector, "iat": vecTime, "exp": vecTime + 60, "jti": "EXAMPLE-answer-0001", "req_jti": vecReqJTI}
	}
	answer := func(name, typ, reason, result string, c claims) answerVector {
		jws := netauthtest.Sign(tenant, typ, c)
		h, cl, _ := split(t, jws)
		want := netauth.TypeDecision
		if strings.HasPrefix(name, "config") {
			want = netauth.TypeConfig
		}
		return answerVector{Name: name, Typ: want, Expected: expected(reason), Result: result, Reason: reason, VerifyAt: vecTime, Header: h, Claims: cl, JWS: jws}
	}
	decision := func(name, reason, result string, edit func(claims)) {
		c := common()
		c["request_id"], c["device_id"], c["decision"] = vecRequestID, vecDevice, "allow"
		c["attributes"] = claims{"class": "nl_EXAMPLE", "filter_id": []string{"staff", "vpn-users"}, "session_timeout": 3600}
		if edit != nil {
			edit(c)
		}
		typ := netauth.TypeDecision
		if reason == "bad_typ" {
			typ = netauth.TypeConfig
		}
		f.Decisions = append(f.Decisions, answer(name, typ, reason, result, c))
	}
	set := func(k string, v any) func(claims) { return func(c claims) { c[k] = v } }
	decision("allow", "ok", "allow", nil)
	decision("allow_without_attributes", "ok", "allow", func(c claims) { delete(c, "attributes") })
	decision("deny", "ok", "deny", func(c claims) {
		delete(c, "attributes")
		c["decision"], c["reply"] = "deny", "denied"
	})
	decision("challenge", "ok", "challenge", func(c claims) {
		delete(c, "attributes")
		c["decision"], c["challenge"] = "challenge", claims{"state": "EXAMPLE-state-0001", "prompt": "totp_code"}
	})
	decision("allow_wrong_typ", "bad_typ", "", nil)
	decision("allow_wrong_iss", "bad_iss", "", set("iss", "https://other.example"))
	decision("allow_wrong_aud", "bad_aud", "", set("aud", "urn:sigilen:connector:con_02EXAMPLE"))
	decision("allow_wrong_request_id", "request_id_mismatch", "", set("request_id", "00000000-0000-4000-8000-000000000000"))
	decision("allow_wrong_device_id", "device_id_mismatch", "", set("device_id", "nd_02EXAMPLE"))
	decision("allow_wrong_req_jti", "req_jti_mismatch", "", set("req_jti", "AAAAAAAAAAAAAAAAAAAAAA"))
	decision("allow_expired", "expired", "", func(c claims) { c["iat"], c["exp"] = vecTime-91, vecTime-31 })
	decision("allow_lifetime_too_long", "lifetime_too_long", "", set("exp", vecTime+61))
	decision("allow_capital_letter", "bad_decision", "", set("decision", "Allow"))
	decision("challenge_unknown_prompt", "bad_challenge", "", func(c claims) {
		delete(c, "attributes")
		c["decision"], c["challenge"] = "challenge", claims{"state": "EXAMPLE-state-0001", "prompt": "free text"}
	})

	config := func(name, reason string, edit func(claims)) {
		c := common()
		c["devices"] = []netauthtest.Device{{ID: vecDevice, Name: "Office VPN", SecretFingerprint: netauth.BodySHA256(make([]byte, 32)),
			SourceAddresses: []string{"192.0.2.10", "2001:db8::/64"}, MFAMode: "challenge_totp", Enabled: true}}
		if edit != nil {
			edit(c)
		}
		typ := netauth.TypeConfig
		if reason == "bad_typ" {
			typ = netauth.TypeDecision
		}
		f.Configs = append(f.Configs, answer(name, typ, reason, "", c))
	}
	config("config", "ok", nil)
	config("config_no_devices", "ok", set("devices", []any{}))
	config("config_wrong_typ", "bad_typ", nil)
	config("config_wrong_req_jti", "req_jti_mismatch", set("req_jti", "AAAAAAAAAAAAAAAAAAAAAA"))
	config("config_without_devices", "bad_device_list", func(c claims) { delete(c, "devices") })

	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

func TestVectors(t *testing.T) {
	want := buildVectors(t)
	if *update {
		if err := os.WriteFile(vectorsPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(raw), "\r\n", "\n") != string(want) {
		t.Fatal("testdata/vectors.json changed: that is a change of the contract with the service")
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	keys := map[string]*ecdsa.PublicKey{}
	pub := &netauthtest.FixedKey(netauthtest.InterfaceScalar).PublicKey
	keys[netauthtest.KID(pub)] = pub
	for _, v := range f.Requests {
		_, err := netauthtest.VerifyRequest(v.JWS, keys, f.Issuer, f.ConnectorID, v.Path, []byte(v.Body), time.Unix(v.VerifyAt, 0))
		if got := errText(err); got != v.Reason {
			t.Errorf("%s: %s, want %s", v.Name, got, v.Reason)
		}
	}
	asked := netauth.Asked{RequestID: f.Asked["request_id"], DeviceID: f.Asked["device_id"], JTI: f.Asked["req_jti"]}
	reason := func(err error) string {
		if err == nil {
			return "ok"
		}
		return netauth.Reason(err)
	}
	for _, v := range f.Decisions {
		c, _ := vectorClient(t, v.VerifyAt)
		d, err := c.VerifyDecision(context.Background(), v.JWS, asked)
		if reason(err) != v.Reason || (err == nil) != (v.Expected == "valid") {
			t.Errorf("%s: %s, want %s", v.Name, reason(err), v.Reason)
		} else if err == nil && string(d.Result) != v.Result {
			t.Errorf("%s: result %s", v.Name, d.Result)
		}
	}
	for _, v := range f.Configs {
		c, _ := vectorClient(t, v.VerifyAt)
		if _, invalid, err := c.VerifyConfig(context.Background(), v.JWS, asked.JTI); reason(err) != v.Reason || invalid != 0 {
			t.Errorf("%s: %s, want %s", v.Name, reason(err), v.Reason)
		}
	}
	if len(f.Requests) < 2 || len(f.Decisions) < 10 || len(f.Configs) < 3 {
		t.Fatal("vectors are missing")
	}
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// The client itself produces the config request vector, byte for byte.
func TestClientMakesTheRequestVector(t *testing.T) {
	c, rt := vectorClient(t, vecTime)
	if _, _, err := c.Devices(context.Background()); netauth.Reason(err) != "unexpected_status" {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(buildVectors(t), &f); err != nil {
		t.Fatal(err)
	}
	v := f.Requests[1]
	if rt.last.Method != v.Method || rt.last.URL.String() != vecIssuer+v.Path || string(rt.body) != v.Body ||
		rt.last.Header.Get("Authorization") != "NetAuth "+v.JWS {
		t.Fatalf("%s %s %s %s", rt.last.Method, rt.last.URL, rt.last.Header.Get("Authorization"), rt.body)
	}
}
