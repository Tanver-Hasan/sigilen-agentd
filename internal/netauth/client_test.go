package netauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/ifkey"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
)

func start(t *testing.T) (*netauthtest.Tenant, *netauth.Client) {
	t.Helper()
	tenant := netauthtest.New(t, "con_1")
	ring, err := ifkey.LoadOrCreate(filepath.Join(t.TempDir(), ifkey.FileName), ifkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ring.Current().ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	tenant.Trust(pub)
	c, err := netauth.New(netauth.Config{Issuer: tenant.Issuer, ConnectorID: "con_1", Signer: ring})
	if err != nil {
		t.Fatal(err)
	}
	return tenant, c
}

func ask(password string) netauth.Request {
	return netauth.Request{DeviceID: "nd_1", Username: "person@tenant.example", Password: []byte(password)}
}

func TestDecideSendsWhatTheDeviceSaid(t *testing.T) {
	tenant, c := start(t)
	tenant.Set(func(b *netauthtest.Behavior) {
		b.Decide = func(netauthtest.Body) map[string]any {
			return map[string]any{"decision": "allow", "attributes": map[string]any{"class": "c1", "filter_id": []string{"a", "b"}, "session_timeout": 60}}
		}
	})
	for _, password := range []string{"plain", `quote " backslash \ slash /`, "tab\tnull\x00esc\x1bdel\x7f", "pässwörd,123456", strings.Repeat("\x01", 128)} {
		r := ask(password)
		r.State, r.CallingStationID, r.NASIdentifier = "s1", "10.0.0.9", strings.Repeat("x", 65)
		d, err := c.Decide(context.Background(), r)
		if err != nil {
			t.Fatalf("%q: %v (%v)", password, err, tenant.Failures())
		}
		if d.Result != netauth.Allow || d.Attributes.Class != "c1" || !slices.Equal(d.Attributes.FilterIDs, []string{"a", "b"}) || d.Attributes.SessionTimeout != 60 {
			t.Fatalf("decision %+v", d)
		}
		all := tenant.Decides()
		got := all[len(all)-1]
		if got.Password != password || got.Username != r.Username || got.DeviceID != "nd_1" || *got.State != "s1" || *got.CallingStationID != "10.0.0.9" || got.NASIdentifier != nil {
			t.Fatalf("tenant saw %+v", got)
		}
		if string(r.Password) != password {
			t.Fatal("Decide changed the caller's password")
		}
	}
}

func TestRequestsThatCannotBeSent(t *testing.T) {
	tenant, c := start(t)
	for want, edit := range map[string]func(*netauth.Request){
		"missing_user_name": func(r *netauth.Request) { r.Username = "" },
		"invalid_user_name": func(r *netauth.Request) { r.Username = "a\xff" },
		"missing_password":  func(r *netauth.Request) { r.Password = nil },
		"invalid_password":  func(r *netauth.Request) { r.Password = []byte("a\xff") },
		"invalid_state":     func(r *netauth.Request) { r.State = "a b" },
	} {
		r := ask("pw")
		edit(&r)
		if _, err := c.Decide(context.Background(), r); netauth.Reason(err) != want {
			t.Errorf("%s: %v", want, err)
		}
	}
	r := ask(strings.Repeat("x", 129))
	if r.Check() != "invalid_password" {
		t.Error("long password")
	}
	r = ask("pw")
	r.State = strings.Repeat("s", 201)
	if r.Check() != "invalid_state" {
		t.Error("long state")
	}
	if len(tenant.Decides()) != 0 {
		t.Error("a request was sent")
	}
}

func TestDecisionsThatDoNotCount(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(k string, v any) func(*netauthtest.Behavior) {
		return func(b *netauthtest.Behavior) { b.Edit = func(c map[string]any) { c[k] = v } }
	}
	attr := func(v map[string]any) func(*netauthtest.Behavior) { return edit("attributes", v) }
	for name, c := range map[string]struct {
		change func(*netauthtest.Behavior)
		want   string
	}{
		"off":    {func(b *netauthtest.Behavior) { b.Off = true }, "not_enabled"},
		"down":   {func(b *netauthtest.Behavior) { b.Down = true }, "network"},
		"400":    {func(b *netauthtest.Behavior) { b.Status = 400 }, "bad_request"},
		"500":    {func(b *netauthtest.Behavior) { b.Status = 500 }, "tenant_error"},
		"429":    {func(b *netauthtest.Behavior) { b.Status = 429 }, "tenant_busy"},
		"204":    {func(b *netauthtest.Behavior) { b.Status = 204 }, "unexpected_status"},
		"302":    {func(b *netauthtest.Behavior) { b.Status = 302 }, "unexpected_status"},
		"forged": {func(b *netauthtest.Behavior) { b.Key = other }, "unknown_kid"},
		"no signature": {func(b *netauthtest.Behavior) {
			b.EditToken = func(s string) string { return s[:strings.LastIndex(s, ".")+1] }
		}, "bad_signature"},
		"empty":              {func(b *netauthtest.Behavior) { b.EditToken = func(string) string { return "" } }, "malformed_or_disallowed_alg"},
		"alg none":           {func(b *netauthtest.Behavior) { b.EditToken = func(string) string { return "eyJhbGciOiJub25lIn0.e30." } }, "malformed_or_disallowed_alg"},
		"wrong typ":          {func(b *netauthtest.Behavior) { b.Typ = "at+jwt" }, "bad_typ"},
		"other request":      {edit("request_id", "x"), "request_id_mismatch"},
		"other device":       {edit("device_id", "nd_2"), "device_id_mismatch"},
		"other call":         {edit("req_jti", "x"), "req_jti_mismatch"},
		"other connector":    {edit("aud", "urn:sigilen:connector:con_2"), "bad_aud"},
		"two audiences":      {edit("aud", []string{"urn:sigilen:connector:con_1", "x"}), "bad_aud"},
		"other issuer":       {edit("iss", "https://other.example"), "bad_iss"},
		"expired":            {func(b *netauthtest.Behavior) { b.Edit = shift(-2 * time.Minute) }, "expired"},
		"from the future":    {func(b *netauthtest.Behavior) { b.Edit = shift(2 * time.Minute) }, "iat_in_future"},
		"no exp":             {edit("exp", nil), "missing_exp_or_iat"},
		"no jti":             {edit("jti", ""), "missing_jti"},
		"Allow":              {edit("decision", "Allow"), "bad_decision"},
		"allow with a space": {edit("decision", "allow "), "bad_decision"},
		"true":               {edit("decision", true), "bad_signature"},
		"no decision":        {edit("decision", nil), "bad_decision"},
		"only a Decision": {func(b *netauthtest.Behavior) {
			b.Edit = func(c map[string]any) { delete(c, "decision"); c["Decision"] = "allow" }
		}, "bad_decision"},
		"allow and challenge": {edit("challenge", map[string]any{"state": "s", "prompt": "totp_code"}), "bad_decision"},
		"challenge, no state": {func(b *netauthtest.Behavior) {
			b.Edit = func(c map[string]any) {
				c["decision"], c["challenge"] = "challenge", map[string]any{"prompt": "totp_code"}
			}
		}, "bad_challenge"},
		"five filters":    {attr(map[string]any{"filter_id": []string{"a", "b", "c", "d", "e"}}), "bad_attributes"},
		"long filter":     {attr(map[string]any{"filter_id": []string{strings.Repeat("a", 65)}}), "bad_attributes"},
		"filter not list": {attr(map[string]any{"filter_id": "a"}), "bad_attributes"},
		"long class":      {attr(map[string]any{"class": strings.Repeat("a", 129)}), "bad_attributes"},
		"zero timeout":    {attr(map[string]any{"session_timeout": 0}), "bad_attributes"},
		"an older tenant": {func(b *netauthtest.Behavior) { b.Old = true }, "bad_request"},
		"wire 1.0":        {edit("wire", "1.0"), "wire_mismatch"},
		"wire 1.1":        {edit("wire", "1.1"), "wire_mismatch"},
		"wire 1.3":        {edit("wire", "1.3"), "wire_mismatch"},
		"no wire":         {edit("wire", nil), "wire_mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			tenant, client := start(t)
			tenant.Set(func(b *netauthtest.Behavior) {
				b.Decide = func(netauthtest.Body) map[string]any { return map[string]any{"decision": "allow"} }
				c.change(b)
			})
			d, err := client.Decide(context.Background(), ask("pw"))
			if d != nil || netauth.Reason(err) != c.want {
				t.Fatalf("%+v, %v, want %s", d, err, c.want)
			}
		})
	}
}

func shift(d time.Duration) func(map[string]any) {
	return func(c map[string]any) {
		c["iat"], c["exp"] = c["iat"].(int64)+int64(d/time.Second), c["exp"].(int64)+int64(d/time.Second)
	}
}

// An answer to an earlier call is no answer to this one.
func TestReplayedDecision(t *testing.T) {
	tenant, c := start(t)
	var first atomic.Value
	tenant.Set(func(b *netauthtest.Behavior) {
		b.Decide = func(netauthtest.Body) map[string]any { return map[string]any{"decision": "allow"} }
		b.EditToken = func(s string) string {
			first.CompareAndSwap(nil, s)
			return first.Load().(string)
		}
	})
	if _, err := c.Decide(context.Background(), ask("pw")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Decide(context.Background(), ask("pw")); netauth.Reason(err) != "req_jti_mismatch" {
		t.Fatalf("replay: %v", err)
	}
}

func TestUntrustedInterfaceKeyIsRefused(t *testing.T) {
	tenant := netauthtest.New(t, "con_1")
	ring, err := ifkey.LoadOrCreate(filepath.Join(t.TempDir(), ifkey.FileName), ifkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := netauth.New(netauth.Config{Issuer: tenant.Issuer, ConnectorID: "con_1", Signer: ring})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Decide(context.Background(), ask("pw")); netauth.Reason(err) != "unauthorized" {
		t.Fatal(err)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var hits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer elsewhere.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	ring, _ := ifkey.LoadOrCreate(filepath.Join(t.TempDir(), ifkey.FileName), ifkey.Options{})
	c, err := netauth.New(netauth.Config{Issuer: redirect.URL, ConnectorID: "con_1", Signer: ring})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Decide(context.Background(), ask("pw")); netauth.Reason(err) != "unexpected_status" || hits.Load() != 0 {
		t.Fatalf("%v, %d", err, hits.Load())
	}
}

func TestDevices(t *testing.T) {
	tenant, c := start(t)
	fp := netauth.BodySHA256([]byte("x"))
	good := netauthtest.Device{ID: "nd_1", SecretFingerprint: fp, SourceAddresses: []string{"192.0.2.7", "198.51.100.9/24", "::ffff:203.0.113.5", "2001:db8::1"}, MFAMode: "challenge_totp", Enabled: true}
	bad := func(edit func(*netauthtest.Device)) netauthtest.Device {
		d := good
		d.ID = "nd_" + rand.Text()
		edit(&d)
		return d
	}
	tenant.Set(func(b *netauthtest.Behavior) {
		b.Devices = []netauthtest.Device{good,
			bad(func(d *netauthtest.Device) { d.ID = "../x" }),
			bad(func(d *netauthtest.Device) { d.ID = "" }),
			bad(func(d *netauthtest.Device) { d.SecretFingerprint = "short" }),
			bad(func(d *netauthtest.Device) { d.SourceAddresses = []string{"host.example"} }),
			bad(func(d *netauthtest.Device) { d.SourceAddresses = []string{"::ffff:10.0.0.0/104"} }),
			bad(func(d *netauthtest.Device) { d.MFAMode = "none" }),
		}
	})
	devices, invalid, err := c.Devices(context.Background(), nil)
	if err != nil || invalid != 6 || len(devices) != 1 || devices[0].ID != "nd_1" || !devices[0].Enabled || devices[0].MFAMode != netauth.MFAChallenge {
		t.Fatalf("%+v %d %v", devices, invalid, err)
	}
	for addr, want := range map[string]bool{"192.0.2.7": true, "192.0.2.8": false, "198.51.100.200": true, "::ffff:192.0.2.7": true,
		"203.0.113.5": true, "2001:db8::1": true, "2001:db8::2": false, "::1": false} {
		if devices[0].Matches(netip.MustParseAddr(addr)) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
	many := make([]netauthtest.Device, 201)
	for i := range many {
		many[i] = bad(func(*netauthtest.Device) {})
	}
	for name, list := range map[string][]netauthtest.Device{"201 devices": many, "one id twice": {good, good}} {
		tenant.Set(func(b *netauthtest.Behavior) { b.Devices = list })
		if _, _, err := c.Devices(context.Background(), nil); netauth.Reason(err) != "bad_device_list" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The largest list the contract allows fits.
	tenant.Set(func(b *netauthtest.Behavior) { b.Devices = many[:200] })
	if devices, _, err := c.Devices(context.Background(), nil); err != nil || len(devices) != 200 {
		t.Errorf("200 devices: %d, %v", len(devices), err)
	}
}

func TestIssuerRules(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://tenant.example": true, "https://tenant.example/": true, "http://127.0.0.1:8080": true, "http://localhost:1": true,
		"http://tenant.example": false, "tenant.example": false, "": false, "https://u:p@tenant.example": false,
		"https://tenant.example?x=1": false, "https://tenant.example#x": false, "ftp://127.0.0.1": false, "https://": false,
	} {
		if (netauth.CheckIssuer(issuer) == nil) != ok {
			t.Errorf("%q: want %v", issuer, ok)
		}
	}
	for id, ok := range map[string]bool{"nd_1": true, "A.b-c": true, "": false, ".x": false, "a/b": false, `a\b`: false, "a b": false, "é": false, strings.Repeat("a", 129): false} {
		if netauth.ValidDeviceID(id) != ok {
			t.Errorf("device id %q: want %v", id, ok)
		}
	}
}
