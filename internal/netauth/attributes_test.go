package netauth_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
)

// raw is JSON that Go's encoder would not write as it stands.
type raw string

func (r raw) MarshalJSON() ([]byte, error) { return []byte(r), nil }

// verify signs a decision with the vector keys and returns what the client
// makes of it.
func verify(t *testing.T, permits netauth.Permits, claims map[string]any) (*netauth.Decision, string) {
	t.Helper()
	all := map[string]any{"iss": vecIssuer, "aud": "urn:sigilen:connector:" + vecConnector, "iat": vecTime, "exp": vecTime + 60, "jti": "j",
		"req_jti": vecReqJTI, "request_id": vecRequestID, "device_id": vecDevice, "wire": "1.1"}
	maps.Copy(all, claims)
	c, _ := vectorClient(t, vecTime)
	d, err := c.VerifyDecision(context.Background(), netauthtest.Sign(netauthtest.FixedKey(netauthtest.TenantScalar), netauth.TypeDecision, all),
		netauth.Asked{RequestID: vecRequestID, DeviceID: vecDevice, JTI: vecReqJTI, Permits: permits})
	if err != nil {
		if d != nil {
			t.Fatal("a decision beside an error")
		}
		return nil, netauth.Reason(err)
	}
	return d, "ok"
}

func TestAttributesAreStrict(t *testing.T) {
	everything := netauth.Permits{VLAN: true, ServiceType: true, VendorIDs: []uint32{9, 12356}}
	vsa := func(s string) string { return `{"vsa":[` + s + `]}` }
	const oneVSA = `{"vendor":9,"type":1,"format":"string","value":"x"}`
	for _, c := range []struct{ attributes, want string }{
		{`{}`, "ok"},
		{`{"class":"a b","class_extra":["x","y"],"filter_id":[],"session_timeout":4294967295,"idle_timeout":1}`, "ok"},
		{`{"vlan":"1"}`, "ok"},
		{`{"vlan":"4094"}`, "ok"},
		{`{"vlan":"` + strings.Repeat("v", 32) + `"}`, "ok"},
		{`{"service_type":"login"}`, "ok"},
		{`{"service_type":"administrative"}`, "ok"},
		{`{"service_type":"nas_prompt"}`, "ok"},
		{vsa(strings.TrimSuffix(strings.Repeat(oneVSA+",", 8), ",")), "ok"},
		{vsa(`{"vendor":9,"type":255,"format":"integer","value":4294967295}`), "ok"},
		{vsa(`{"vendor":9,"type":1,"format":"integer","value":0}`), "ok"},
		{vsa(`{"vendor":9,"type":1,"format":"string","value":"` + strings.Repeat("x", 247) + `"}`), "ok"},

		{`null`, "bad_attributes"},
		{`[]`, "bad_attributes"},
		{`"x"`, "bad_attributes"},
		{`{"Class":"x"}`, "bad_attributes"}, // names are case-sensitive
		{`{"VLAN":"1"}`, "bad_attributes"},
		{`{"tunnel_password":"x"}`, "bad_attributes"},
		{`{"mppe_send_key":"x"}`, "bad_attributes"},
		{`{"framed_ip_address":"192.0.2.1"}`, "bad_attributes"},
		{`{"reply_message":"x"}`, "bad_attributes"},
		{`{"other":null}`, "bad_attributes"},
		{`{"class":"a","class":"b"}`, "bad_attributes"},
		{`{"class":null}`, "bad_attributes"},
		{`{"class":""}`, "bad_attributes"},
		{`{"class":"é"}`, "bad_attributes"},
		{`{"class":7}`, "bad_attributes"},
		{`{"class_extra":["a","b","c"]}`, "bad_attributes"},
		{`{"class_extra":"a"}`, "bad_attributes"},
		{`{"class_extra":[""]}`, "bad_attributes"},
		{`{"class_extra":["` + strings.Repeat("a", 129) + `"]}`, "bad_attributes"},
		{`{"filter_id":null}`, "bad_attributes"},
		{`{"filter_id":[null]}`, "bad_attributes"},
		{`{"filter_id":["a\nb"]}`, "bad_attributes"},
		{`{"session_timeout":4294967296}`, "bad_attributes"},
		{`{"session_timeout":"60"}`, "bad_attributes"},
		{`{"idle_timeout":0}`, "bad_attributes"},
		{`{"idle_timeout":-1}`, "bad_attributes"},
		{`{"idle_timeout":1.5}`, "bad_attributes"},
		{`{"idle_timeout":null}`, "bad_attributes"},
		{`{"service_type":"Administrative"}`, "bad_attributes"},
		{`{"service_type":"outbound"}`, "bad_attributes"},
		{`{"service_type":6}`, "bad_attributes"},
		{`{"service_type":null}`, "bad_attributes"},
		{`{"vlan":null}`, "bad_attributes"},
		{`{"vlan":120}`, "bad_attributes"},
		{`{"vlan":""}`, "bad_attributes"},
		{`{"vlan":"0"}`, "bad_attributes"},
		{`{"vlan":"4095"}`, "bad_attributes"},
		{`{"vlan":"99999999999999999999"}`, "bad_attributes"},
		{`{"vlan":"a\u0001"}`, "bad_attributes"},
		{`{"vlan":"` + strings.Repeat("v", 33) + `"}`, "bad_attributes"},
		{`{"vsa":null}`, "bad_attributes"},
		{`{"vsa":{}}`, "bad_attributes"},
		{vsa(`null`), "bad_attributes"},
		{vsa(strings.TrimSuffix(strings.Repeat(oneVSA+",", 9), ",")), "bad_attributes"},
		{vsa(`{"vendor":311,"type":16,"format":"string","value":"x"}`), "bad_attributes"},
		{vsa(`{"vendor":0,"type":1,"format":"string","value":"x"}`), "bad_attributes"},
		{vsa(`{"vendor":16777216,"type":1,"format":"string","value":"x"}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":0,"format":"string","value":"x"}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":256,"format":"string","value":"x"}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":1,"format":"octets","value":"x"}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":1,"format":"string","value":""}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":1,"format":"string","value":3}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":1,"format":"integer","value":"3"}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":1,"format":"integer","value":4294967296}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":1,"format":"integer","value":-1}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":1,"format":"string"}`), "bad_attributes"},
		{vsa(`{"vendor":9,"type":1,"format":"string","value":"x","encrypted":true}`), "bad_attributes"},
		// Unusable comes before not permitted, whatever the order.
		{vsa(oneVSA + `,{"vendor":10,"type":1,"format":"string","value":""}`), "bad_attributes"},
	} {
		if _, got := verify(t, everything, map[string]any{"decision": "allow", "attributes": raw(c.attributes)}); got != c.want {
			t.Errorf("%.120s: %s, want %s", c.attributes, got, c.want)
		}
	}

	// What needs the host's consent, and what does not.
	for _, c := range []struct {
		permits    netauth.Permits
		attributes string
		want       string
	}{
		{netauth.Permits{}, `{"class":"c","class_extra":["e"],"filter_id":["f"],"session_timeout":1,"idle_timeout":1,"vsa":[]}`, "ok"},
		{netauth.Permits{ServiceType: true, VendorIDs: []uint32{9}}, `{"vlan":"120"}`, "attribute_not_permitted"},
		{netauth.Permits{VLAN: true, VendorIDs: []uint32{9}}, `{"service_type":"login"}`, "attribute_not_permitted"},
		{netauth.Permits{VLAN: true, ServiceType: true}, vsa(oneVSA), "attribute_not_permitted"},
		{netauth.Permits{VendorIDs: []uint32{9}}, vsa(oneVSA), "ok"},
		{netauth.Permits{VendorIDs: []uint32{9}}, vsa(oneVSA + `,{"vendor":10,"type":1,"format":"string","value":"x"}`), "attribute_not_permitted"},
	} {
		if _, got := verify(t, c.permits, map[string]any{"decision": "allow", "attributes": raw(c.attributes)}); got != c.want {
			t.Errorf("%+v %s: %s, want %s", c.permits, c.attributes, got, c.want)
		}
	}
}

func TestPromptsAndReplies(t *testing.T) {
	const s = `"state":"s1"`
	for _, c := range []struct{ challenge, text string }{
		{`{` + s + `,"prompt":"totp_code"}`, "Enter the code from your authenticator app"},
		{`{` + s + `,"prompt":"push_number","number":"000000"}`, "Open the Sigilen app on your phone and enter 000000 there. Then type ok here."},
		{`{` + s + `,"prompt":"push_waiting","number":"999999"}`, "Not approved yet. Enter 999999 in the Sigilen app, then type ok here."},
		{`{"state":"` + strings.Repeat("~", 200) + `","prompt":"totp_code"}`, "Enter the code from your authenticator app"},
		{`{` + s + `,"prompt":"push_waiting"}`, ""},
		{`{` + s + `,"prompt":"push_number","number":null}`, ""},
		{`{` + s + `,"prompt":"push_number","number":482913}`, ""},
		{`{` + s + `,"prompt":"push_number","number":"4829131"}`, ""},
		{`{` + s + `,"prompt":"push_number","number":"48291a"}`, ""},
		{`{` + s + `,"prompt":"push_number","number":" 48291"}`, ""},
		{`{` + s + `,"prompt":"push_number","number":"٤٨٢٩١٣"}`, ""},
		{`{` + s + `,"prompt":"push_number","Number":"482913"}`, ""},
		{`{` + s + `,"prompt":"totp_code","number":null}`, ""},
		{`{` + s + `,"prompt":"Totp_code"}`, ""},
		{`{` + s + `}`, ""},
		{`{"state":"a b","prompt":"totp_code"}`, ""},
		{`{"state":"","prompt":"totp_code"}`, ""},
		{`{"state":"` + strings.Repeat("s", 201) + `","prompt":"totp_code"}`, ""},
		{`null`, ""},
		{`"x"`, ""},
	} {
		d, got := verify(t, netauth.Permits{}, map[string]any{"decision": "challenge", "challenge": raw(c.challenge)})
		switch {
		case c.text == "" && got != "bad_challenge", c.text != "" && (got != "ok" || d.Text != c.text):
			t.Errorf("%.100s: %s %+v", c.challenge, got, d)
		case d != nil && len(d.Text) > 253:
			t.Errorf("%q does not fit one Reply-Message", d.Text)
		}
	}
	for reply, text := range map[raw]string{`"denied"`: netauth.RefusedText, `"try_later"`: netauth.TryLaterText,
		`null`: "", `""`: "", `"Denied"`: "", `"Your account is locked"`: "", `1`: ""} {
		d, got := verify(t, netauth.Permits{}, map[string]any{"decision": "deny", "reply": reply})
		if text == "" && got != "bad_reply" || text != "" && (got != "ok" || d.Text != text) {
			t.Errorf("reply %s: %s %+v", reply, got, d)
		}
	}
	if d, got := verify(t, netauth.Permits{}, map[string]any{"decision": "deny"}); got != "ok" || d.Text != "Sign-in refused" {
		t.Errorf("deny without a reply: %s", got)
	}
}

func TestPermitsNormalize(t *testing.T) {
	p, err := netauth.Permits{VendorIDs: []uint32{25461, 9}}.Normalize()
	if err != nil || !slices.Equal(p.VendorIDs, []uint32{9, 25461}) {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := (netauth.Permits{}).Normalize(); err != nil || p.VendorIDs == nil {
		t.Fatal("vendor_ids would be sent as null")
	}
	many := make([]uint32, 17)
	for i := range many {
		many[i] = uint32(i + 1)
	}
	for _, bad := range [][]uint32{{311}, {0}, {1 << 24}, {9, 9}, many} {
		if _, err := (netauth.Permits{VendorIDs: bad}).Normalize(); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, err := netauth.New(netauth.Config{Issuer: vecIssuer, ConnectorID: "c", Signer: fixedSigner{}, Permits: netauth.Permits{VendorIDs: []uint32{311}}}); err == nil {
		t.Error("New accepted vendor 311")
	}
}

// Pushing the report of unserved devices past the body limit must not cost
// this host its device list.
func TestNotServedReportIsCut(t *testing.T) {
	tenant, c := start(t)
	long := map[string]string{}
	for i := range 250 {
		long[fmt.Sprintf("nd_%0125d", i)] = "fingerprint_mismatch"
	}
	if _, _, err := c.Devices(context.Background(), long); err != nil {
		t.Fatal(err)
	}
	if n := len(tenant.LastConfig().NotServed); n < 90 || n >= 200 {
		t.Errorf("%d long entries", n)
	}
	short := map[string]string{}
	for i := range 250 {
		short[fmt.Sprintf("nd_%d", i)] = "disabled"
	}
	if _, _, err := c.Devices(context.Background(), short); err != nil || len(tenant.LastConfig().NotServed) != 200 {
		t.Errorf("%d short entries, %v", len(tenant.LastConfig().NotServed), err)
	}
}

// An agent never falls back to an older format.
func TestNoFallbackToAnOlderTenant(t *testing.T) {
	tenant, c := start(t)
	tenant.Set(func(b *netauthtest.Behavior) { b.Old = true })
	if _, _, err := c.Devices(context.Background(), nil); netauth.Reason(err) != "bad_request" {
		t.Error(err)
	}
	if _, err := c.Decide(context.Background(), ask("pw")); netauth.Reason(err) != "bad_request" {
		t.Error(err)
	}
	if got := tenant.Wires(); !slices.Equal(got, []string{"1.1", "1.1"}) {
		t.Errorf("formats sent: %v", got)
	}
}
