package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// answers.json: see its description. Package radius builds the same packets
// from the decisions.
func TestAnswerVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/answers.json")
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		Identifier string `json:"identifier"`
		Packet     string `json:"packet"`
	}
	var f struct {
		Secret        string `json:"shared_secret"`
		Authenticator string `json:"request_authenticator"`
		Accept        answer `json:"access_accept"`
		Challenge     answer `json:"access_challenge"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	must := func(a Attribute, err error) Attribute {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	vlan, err := VLAN("120")
	if err != nil {
		t.Fatal(err)
	}
	accept := append([]Attribute{
		{Class, []byte("nle_3f2a1c44-5b6d-4e7f-8a9b-0c1d2e3f4a5b")},
		{Class, []byte("OU=Staff;")},
		{FilterID, []byte("staff")},
		{SessionTimeout, Uint32(3600)},
		{IdleTimeout, Uint32(600)},
		{ServiceType, Uint32(ServiceFramed)},
	}, vlan...)
	accept = append(accept, must(Vendor(12356, 1, []byte("vpn-staff"))), must(Vendor(9, 1, []byte("shell:priv-lvl=1"))))
	challenge := []Attribute{
		{State, []byte("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")},
		{ReplyMessage, []byte("Open the Sigilen app on your phone and enter 482913 there. Then type ok here.")},
	}
	for _, c := range []struct {
		code  Code
		want  answer
		attrs []Attribute
		size  int
	}{{AccessAccept, f.Accept, accept, 174}, {AccessChallenge, f.Challenge, challenge, 162}} {
		req := &Packet{Code: AccessRequest, Identifier: unhex(t, c.want.Identifier)[0], Authenticator: [16]byte(unhex(t, f.Authenticator))}
		got, err := Response(c.code, req, []byte(f.Secret), c.attrs...)
		if err != nil || len(got) != c.size || !bytes.Equal(got, unhex(t, c.want.Packet)) {
			t.Errorf("code %d: %d octets, %v\n got %x\nwant %s", c.code, len(got), err, got, c.want.Packet)
		}
		if err == nil && !mustParse(t, got).VerifyResponse(req.Authenticator, []byte(f.Secret)) {
			t.Errorf("code %d does not verify", c.code)
		}
	}
}

func TestVendor(t *testing.T) {
	a, err := Vendor(9, 1, Uint32(3))
	if err != nil || a.Type != VendorSpecific || !bytes.Equal(a.Value, []byte{0, 0, 0, 9, 1, 6, 0, 0, 0, 3}) {
		t.Fatalf("%x %v", a.Value, err)
	}
	if a, err := Vendor(1<<24-1, 255, bytes.Repeat([]byte("x"), 247)); err != nil || len(a.Value) != MaxValue || a.Value[5] != 249 {
		t.Fatalf("the longest value: %d %v", len(a.Value), err)
	}
	for name, c := range map[string]struct {
		vendor uint32
		kind   byte
		value  string
		want   error
	}{
		"vendor 0":        {0, 1, "x", ErrMalformed},
		"vendor too big":  {1 << 24, 1, "x", ErrMalformed},
		"type 0":          {9, 0, "x", ErrMalformed},
		"no value":        {9, 1, "", ErrMalformed},
		"one octet more":  {9, 1, strings.Repeat("x", 248), ErrTooLarge},
		"Microsoft":       {311, 1, "x", ErrNeverSent},
		"an MPPE key":     {311, 16, "x", ErrNeverSent},
		"Microsoft, long": {311, 17, strings.Repeat("x", 248), ErrNeverSent},
	} {
		if _, err := Vendor(c.vendor, c.kind, []byte(c.value)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestVLAN(t *testing.T) {
	a, err := VLAN("staff-net")
	if err != nil || len(a) != 3 || a[0].Type != 64 || !bytes.Equal(a[0].Value, []byte{0, 0, 0, 13}) ||
		a[1].Type != 65 || !bytes.Equal(a[1].Value, []byte{0, 0, 0, 6}) || a[2].Type != 81 || string(a[2].Value) != "staff-net" {
		t.Fatalf("%+v %v", a, err)
	}
	// An octet up to 0x1F would be read as a tag.
	for _, bad := range []string{"", "\x01120", "\x1f1", strings.Repeat("1", 254)} {
		if _, err := VLAN(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// What would need RADIUS's own encryption never leaves, however it is made.
func TestResponseRefusesWhatNeedsEncryption(t *testing.T) {
	req := mustParse(t, packet())
	for name, a := range map[string]Attribute{
		"Tunnel-Password":         {TunnelPassword, []byte("\x00\x80\x01secret")},
		"MS-MPPE-Send-Key":        {VendorSpecific, []byte{0, 0, 1, 55, 16, 4, 0x80, 1}},
		"MS-CHAP2-Success":        {VendorSpecific, []byte{0, 0, 1, 55, 26, 3, 0}},
		"Vendor-Specific, no id":  {VendorSpecific, []byte{0, 0, 9}},
		"Vendor-Specific, no one": {VendorSpecific, nil},
	} {
		if b, err := Response(AccessAccept, req, []byte("s"), Attribute{Class, []byte("c")}, a); !errors.Is(err, ErrNeverSent) || b != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
