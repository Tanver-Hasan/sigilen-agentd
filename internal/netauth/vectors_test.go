package netauth_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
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
	vecNumber    = "482913"

	vecPermits  = `"permits":{"vlan":true,"service_type":true,"vendor_ids":[9,12356]}`
	vecBody11   = `{"request_id":"` + vecRequestID + `","device_id":"` + vecDevice + `","username":"person@tenant.example","nas_identifier":"vpn-1",` + vecPermits + `,"wire":"1.1","password":"EXAMPLE-password \"1\""}`
	vecStep11   = `{"request_id":"` + vecRequestID + `","device_id":"` + vecDevice + `","username":"person@tenant.example","state":"EXAMPLE-state-0001","nas_identifier":"vpn-1",` + vecPermits + `,"wire":"1.1","password":""}`
	vecConfig11 = `{"wire":"1.1",` + vecPermits + `,"not_served":{"nd_02EXAMPLE":"no_local_secret","nd_03EXAMPLE":"fingerprint_mismatch"}}`
)

type vectorKey struct {
	Note string          `json:"note"`
	KID  string          `json:"kid"`
	JWK  json.RawMessage `json:"private_jwk"`
}

type requestVector struct {
	Name         string          `json:"name"`
	Wire         string          `json:"wire"`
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
	Wire     string `json:"wire"`
	Typ      string `json:"typ"`
	Expected string `json:"expected"`
	// Result is the decision a verifier gets from a valid decision.
	Result string `json:"result,omitempty"`
	// Permits is what the request asked with; Text what the person then sees;
	// InvalidEntries how many devices of a valid config the agent leaves out.
	Permits *netauth.Permits `json:"permits,omitempty"`
	// Kind is the kind a bind asked for, Body the response to a search.
	Kind           string `json:"kind,omitempty"`
	Body           string `json:"body,omitempty"`
	Text           string `json:"text,omitempty"`
	InvalidEntries int    `json:"invalid_entries,omitempty"`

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

	AskedLDAP    map[string]any `json:"asked_ldap"`
	LDAPConfigs  []answerVector `json:"ldap_configs"`
	LDAPBinds    []answerVector `json:"ldap_binds"`
	LDAPSearches []answerVector `json:"ldap_searches"`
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
		Permits:    netauth.Permits{VLAN: true, ServiceType: true, VendorIDs: []uint32{12356, 9}},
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
		Description: "Worked examples of network login wire format 1.2 and, for a tenant that still answers older agents, of 1.1 and 1.0: \"wire\" says which format an example is of. A 1.2 agent refuses every older answer. requests: what the agent sends (verify with the interface key); decisions, configs, ldap_configs, ldap_binds and ldap_searches: what the tenant sends (verify with the tenant key), as the answer to the call in \"asked\", which permitted what \"permits\" says. The LDAP calls are in \"asked_ldap\"; a bind asked for the kind in \"kind\", a search has the whole response body in \"body\". verify_at is the verifier's clock in Unix seconds (30 s skew allowed). An invalid vector has exactly one fault, named by reason; the reasons are the names used here, not part of the wire format. A repeated jti across vectors is no fault. The keys are published RFC examples: never use them. ES256 signatures are not unique (these are RFC 6979 deterministic): compare another signer by its signing_input, or by header and claims, and by verifying, not by the signature.",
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
	wire := "1.0"
	request := func(name, reason, path, body string, edit func(*netauthtest.Claims)) {
		c := netauthtest.Claims{Iss: connector, Aud: vecIssuer, Iat: vecTime, Exp: vecTime + 60, Jti: vecReqJTI,
			HTM: "POST", HTUPath: path, BodySHA256: netauth.BodySHA256([]byte(body))}
		if edit != nil {
			edit(&c)
		}
		jws := netauthtest.Sign(agent, "sigilen-netauth+jwt", c)
		h, cl, in := split(t, jws)
		f.Requests = append(f.Requests, requestVector{Name: name, Wire: wire, Expected: expected(reason), Reason: reason, VerifyAt: vecTime,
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
		return answerVector{Name: name, Wire: wire, Typ: want, Expected: expected(reason), Result: result, Reason: reason, VerifyAt: vecTime, Header: h, Claims: cl, JWS: jws}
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

	// Format 1.1.
	wire = "1.1"
	request("decide_request_1_1", "ok", netauth.PathDecide, vecBody11, nil)
	request("decide_step_empty_password", "ok", netauth.PathDecide, vecStep11, nil)
	request("config_request_1_1", "ok", netauth.PathConfig, vecConfig11, nil)

	all := netauth.Permits{VLAN: true, ServiceType: true, VendorIDs: []uint32{9, 12356}}
	decision11 := func(name, reason, result, text string, permits netauth.Permits, edit func(claims)) {
		decision(name, reason, result, func(c claims) {
			c["wire"] = "1.1"
			edit(c)
		})
		v := &f.Decisions[len(f.Decisions)-1]
		v.Permits, v.Text = &permits, text
	}
	challenge := func(prompt string, number any) func(claims) {
		return func(c claims) {
			delete(c, "attributes")
			ch := claims{"state": "EXAMPLE-state-0001", "prompt": prompt}
			if number != nil {
				ch["number"] = number
			}
			c["decision"], c["challenge"] = "challenge", ch
		}
	}
	deny := func(reply string) func(claims) {
		return func(c claims) {
			delete(c, "attributes")
			c["decision"], c["reply"] = "deny", reply
		}
	}
	attributes := func(a claims) func(claims) { return set("attributes", a) }
	vsa := func(vendor int, value string) []any {
		return []any{claims{"vendor": vendor, "type": 1, "format": "string", "value": value}}
	}
	decision11("challenge_push_number", "ok", "challenge", "Open the Sigilen app on your phone and enter 482913 there. Then type ok here.", all, challenge("push_number", vecNumber))
	decision11("challenge_push_waiting", "ok", "challenge", "Not approved yet. Enter 482913 in the Sigilen app, then type ok here.", all, challenge("push_waiting", vecNumber))
	decision11("challenge_push_without_number", "bad_challenge", "", "", all, challenge("push_number", nil))
	decision11("challenge_push_number_five_digits", "bad_challenge", "", "", all, challenge("push_number", "48291"))
	decision11("challenge_totp_with_number", "bad_challenge", "", "", all, challenge("totp_code", vecNumber))
	decision11("allow_all_attributes", "ok", "allow", "", all, attributes(claims{
		"class": "nle_3f2a1c44-5b6d-4e7f-8a9b-0c1d2e3f4a5b", "class_extra": []string{"OU=Staff;"}, "filter_id": []string{"staff"},
		"session_timeout": 3600, "idle_timeout": 600, "service_type": "framed", "vlan": "120",
		"vsa": []any{claims{"vendor": 12356, "type": 1, "format": "string", "value": "vpn-staff"},
			claims{"vendor": 9, "type": 1, "format": "integer", "value": 3}}}))
	decision11("allow_unknown_attribute", "bad_attributes", "", "", all, attributes(claims{"class": "nl_EXAMPLE", "tunnel_password": "EXAMPLE"}))
	decision11("allow_vlan_not_permitted", "attribute_not_permitted", "", "", netauth.Permits{ServiceType: true, VendorIDs: []uint32{9, 12356}}, attributes(claims{"vlan": "120"}))
	decision11("allow_vsa_vendor_not_permitted", "attribute_not_permitted", "", "", netauth.Permits{VLAN: true, ServiceType: true, VendorIDs: []uint32{9}}, attributes(claims{"vsa": vsa(12356, "vpn-staff")}))
	decision11("allow_vsa_vendor_311", "bad_attributes", "", "", all, attributes(claims{"vsa": vsa(311, "EXAMPLE")}))
	decision11("allow_vsa_string_too_long", "bad_attributes", "", "", all, attributes(claims{"vsa": vsa(12356, strings.Repeat("x", 248))}))
	decision11("allow_vlan_with_space", "bad_attributes", "", "", all, attributes(claims{"vlan": "guest net"}))
	decision11("allow_wire_1_0_claim", "wire_mismatch", "", "", all, set("wire", "1.0"))
	decision11("allow_without_wire", "wire_mismatch", "", "", all, func(c claims) { delete(c, "wire") })
	decision11("deny_try_later", "ok", "deny", "Sign-in is not possible right now. Try again in a minute.", all, deny("try_later"))
	decision11("deny_unknown_reply", "bad_reply", "", "", all, deny("free text"))

	device := func(id, mode string) netauthtest.Device {
		return netauthtest.Device{ID: id, Name: "Office VPN", SecretFingerprint: netauth.BodySHA256(make([]byte, 32)),
			SourceAddresses: []string{"192.0.2.10"}, MFAMode: mode, Enabled: true}
	}
	var modes []netauthtest.Device
	for i, m := range []string{"challenge_totp", "appended_totp", "password_only", "challenge_push", "challenge_push_or_totp", "armed_code", "armed"} {
		modes = append(modes, device(fmt.Sprintf("nd_%02dEXAMPLE", i+1), m))
	}
	config("config_1_1_all_modes", "ok", func(c claims) { c["wire"], c["devices"] = "1.1", modes })
	config("config_unknown_mode", "ok", func(c claims) {
		c["wire"], c["devices"] = "1.1", []netauthtest.Device{device("nd_01EXAMPLE", "challenge_push"), device("nd_02EXAMPLE", "wait_for_phone")}
	})
	f.Configs[len(f.Configs)-1].InvalidEntries = 1

	// Format 1.2 has the fields and the meaning of 1.1 on the RADIUS routes.
	in12 := func(body string) string { return strings.Replace(body, `"wire":"1.1"`, `"wire":"1.2"`, 1) }
	wire = "1.2"
	request("radius_decide_request_1_2", "ok", netauth.PathDecide, in12(vecBody11), nil)
	request("radius_decide_step_1_2", "ok", netauth.PathDecide, in12(vecStep11), nil)
	request("config_request_1_2", "ok", netauth.PathConfig, in12(vecConfig11), nil)
	again := func(list []answerVector) (out []answerVector) {
		for _, v := range list {
			var c claims
			if v.Wire != "1.1" || v.Reason == "wire_mismatch" {
				continue
			}
			if err := json.Unmarshal(v.Claims, &c); err != nil {
				t.Fatal(err)
			}
			c["wire"] = "1.2"
			n := answer(strings.Replace(v.Name, "_1_1", "", 1)+"_1_2", v.Typ, v.Reason, v.Result, c)
			n.Typ, n.Permits, n.Text, n.InvalidEntries = v.Typ, v.Permits, v.Text, v.InvalidEntries
			out = append(out, n)
		}
		return out
	}
	f.Decisions = append(f.Decisions, again(f.Decisions)...)
	f.Configs = append(f.Configs, again(f.Configs)...)
	ldapVectors(t, &f, request, func(name, typ, reason string, c map[string]any) answerVector { return answer(name, typ, reason, "", c) })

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
	// This agent takes no answer of an older format: one without another
	// fault that it finds first is refused for its format.
	wantNow := func(wire, reason string) string {
		late := []string{"ok", "bad_decision", "bad_challenge", "bad_device_list", "bad_attributes", "attribute_not_permitted", "bad_reply"}
		if wire != netauth.Wire && slices.Contains(late, reason) {
			return "wire_mismatch"
		}
		return reason
	}
	reason := func(err error) string {
		if err == nil {
			return "ok"
		}
		return netauth.Reason(err)
	}
	for _, v := range f.Decisions {
		c, _ := vectorClient(t, v.VerifyAt)
		asked := asked
		if v.Permits != nil {
			asked.Permits = *v.Permits
		}
		d, err := c.VerifyDecision(context.Background(), v.JWS, asked)
		if want := wantNow(v.Wire, v.Reason); reason(err) != want || (err == nil) != (want == "ok") || (v.Expected == "valid") != (v.Reason == "ok") {
			t.Errorf("%s: %s, want %s", v.Name, reason(err), want)
		} else if err == nil && (string(d.Result) != v.Result || d.Text != v.Text) {
			t.Errorf("%s: result %s, text %q", v.Name, d.Result, d.Text)
		}
		if v.Name == "allow_all_attributes_1_2" && err == nil && !reflect.DeepEqual(d.Attributes, netauth.Attributes{
			Class: "nle_3f2a1c44-5b6d-4e7f-8a9b-0c1d2e3f4a5b", ClassExtra: []string{"OU=Staff;"}, FilterIDs: []string{"staff"},
			SessionTimeout: 3600, IdleTimeout: 600, ServiceType: "framed", VLAN: "120",
			Vendor: []netauth.VendorAttribute{{Vendor: 12356, Type: 1, Text: "vpn-staff"}, {Vendor: 9, Type: 1, Integer: true, Number: 3}}}) {
			t.Errorf("%s: %+v", v.Name, d.Attributes)
		}
	}
	for _, v := range f.Configs {
		c, _ := vectorClient(t, v.VerifyAt)
		if _, invalid, err := c.VerifyConfig(context.Background(), v.JWS, asked.JTI); reason(err) != wantNow(v.Wire, v.Reason) || v.Wire == netauth.Wire && invalid != v.InvalidEntries {
			t.Errorf("%s: %s, %d invalid", v.Name, reason(err), invalid)
		}
	}
	if len(f.Requests) < 17 || len(f.Decisions) < 43 || len(f.Configs) < 9 {
		t.Fatal("vectors are missing")
	}
	checkLDAPVectors(t, &f)
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// The client itself produces the 1.2 request vectors: the config request byte
// for byte, the decide requests with another (random) request_id.
func TestClientMakesTheRequestVectors(t *testing.T) {
	var f vectorFile
	if err := json.Unmarshal(buildVectors(t), &f); err != nil {
		t.Fatal(err)
	}
	vector := func(name string) requestVector {
		i := slices.IndexFunc(f.Requests, func(v requestVector) bool { return v.Name == name })
		if i < 0 {
			t.Fatalf("no vector %s", name)
		}
		return f.Requests[i]
	}
	c, rt := vectorClient(t, vecTime)
	notServed := map[string]string{"nd_03EXAMPLE": "fingerprint_mismatch", "nd_02EXAMPLE": "no_local_secret"}
	if _, _, err := c.Devices(context.Background(), notServed); netauth.Reason(err) != "unexpected_status" {
		t.Fatal(err)
	}
	v := vector("config_request_1_2")
	if rt.last.Method != v.Method || rt.last.URL.String() != vecIssuer+v.Path || string(rt.body) != v.Body ||
		rt.last.Header.Get("Authorization") != "NetAuth "+v.JWS {
		t.Fatalf("%s %s %s %s", rt.last.Method, rt.last.URL, rt.last.Header.Get("Authorization"), rt.body)
	}
	for name, r := range map[string]netauth.Request{
		"radius_decide_request_1_2": {Password: []byte(`EXAMPLE-password "1"`)},
		"radius_decide_step_1_2":    {State: "EXAMPLE-state-0001"},
	} {
		r.DeviceID, r.Username, r.NASIdentifier = vecDevice, "person@tenant.example", "vpn-1"
		if _, err := c.Decide(context.Background(), r); netauth.Reason(err) != "unexpected_status" {
			t.Fatal(err)
		}
		var sent struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(rt.body, &sent); err != nil || sent.RequestID == "" {
			t.Fatal(err)
		}
		if got := strings.Replace(string(rt.body), sent.RequestID, vecRequestID, 1); got != vector(name).Body {
			t.Errorf("%s: %s", name, got)
		}
	}
}
