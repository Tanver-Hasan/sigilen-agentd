package radius

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/ifkey"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius/wire"
)

func vsaClaim(vendor int) map[string]any {
	return map[string]any{"vsa": []any{map[string]any{"vendor": vendor, "type": 1, "format": "string", "value": "vsa-value"}}}
}

var permitAll = netauth.Permits{VLAN: true, ServiceType: true, VendorIDs: []uint32{9, 12356}}

// The packets of wire's answers.json come out of the running server for the
// decisions that they belong to. Only identifier and authenticator are the
// device's own, so the answer's attributes are encoded again with the
// vector's.
func TestAnswerVectors(t *testing.T) {
	raw, err := os.ReadFile("wire/testdata/answers.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Secret        string `json:"shared_secret"`
		Authenticator string `json:"request_authenticator"`
		Accept        struct {
			Identifier string         `json:"identifier"`
			Attributes map[string]any `json:"attributes"`
			Packet     string         `json:"packet"`
		} `json:"access_accept"`
		Challenge struct {
			Identifier string         `json:"identifier"`
			Challenge  map[string]any `json:"challenge"`
			Packet     string         `json:"packet"`
		} `json:"access_challenge"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	r := newRigPermitting(t, permitAll, nil).serve()
	n := r.nas()
	again := func(got *wire.Packet, identifier string) string {
		id, _ := hex.DecodeString(identifier)
		auth, _ := hex.DecodeString(f.Authenticator)
		req := &wire.Packet{Code: wire.AccessRequest, Identifier: id[0], Authenticator: [16]byte(auth)}
		b, err := wire.Response(got.Code, req, []byte(f.Secret), got.Attributes[1:]...)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	r.tenant.Set(decision(map[string]any{"decision": "allow", "attributes": f.Accept.Attributes}))
	if got := again(n.ask(r.secret.Text, testPassword), f.Accept.Identifier); got != f.Accept.Packet {
		t.Errorf("Access-Accept\n got %s\nwant %s", got, f.Accept.Packet)
	}
	r.tenant.Set(decision(map[string]any{"decision": "challenge", "challenge": f.Challenge.Challenge}))
	if got := again(n.ask(r.secret.Text, testPassword), f.Challenge.Identifier); got != f.Challenge.Packet {
		t.Errorf("Access-Challenge\n got %s\nwant %s", got, f.Challenge.Packet)
	}
	if p := r.tenant.Decides()[0].Permits; !*p.VLAN || !*p.ServiceType || !slices.Equal(p.VendorIDs, []int64{9, 12356}) {
		t.Errorf("permits sent: %+v", p)
	}
}

func TestIntegerVendorAttributeAndServiceTypes(t *testing.T) {
	r := newRigPermitting(t, permitAll, nil).serve()
	n := r.nas()
	for name, value := range map[string]byte{"login": 1, "framed": 2, "administrative": 6, "nas_prompt": 7} {
		r.tenant.Set(decision(map[string]any{"decision": "allow", "attributes": map[string]any{"service_type": name, "vlan": testVLAN,
			"vsa": []any{map[string]any{"vendor": 9, "type": 1, "format": "integer", "value": 3}}}}))
		p := n.ask(r.secret.Text, testPassword)
		service, _ := p.Get(wire.ServiceType)
		vendor, _ := p.Get(wire.VendorSpecific)
		group, _ := p.Get(wire.TunnelPrivateGroupID)
		if p.Code != wire.AccessAccept || !bytes.Equal(service, []byte{0, 0, 0, value}) ||
			!bytes.Equal(vendor, []byte{0, 0, 0, 9, 1, 6, 0, 0, 0, 3}) || string(group) != testVLAN {
			t.Errorf("%s: %v %+v", name, p.Code, p.Attributes)
		}
	}
}

// push is a rig whose tenant asks for a push approval, with a second device
// at the same address.
func push(t *testing.T) (r *rig, second *Secret, p *netauthtest.Push) {
	t.Helper()
	r = start(t)
	second, err := OpenSecrets(r.dir).Add("dev-2", false)
	if err != nil {
		t.Fatal(err)
	}
	one, two := listed("dev-1", r.secret), listed("dev-2", second)
	one.MFAMode, two.MFAMode = "challenge_push", "challenge_push_or_totp"
	r.relist(one, two)
	p = &netauthtest.Push{Username: testUser, Password: testPassword, Number: testNumber}
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Decide = p.Decide })
	return r, second, p
}

// challenged checks that p is an Access-Challenge with the prompt, and
// returns its State.
func challenged(t *testing.T, p *wire.Packet, prompt string) wire.Attribute {
	t.Helper()
	state, _ := p.Get(wire.State)
	message, _ := p.Get(wire.ReplyMessage)
	if p.Code != wire.AccessChallenge || len(p.Attributes) != 3 || p.Attributes[1].Type != wire.State || p.Attributes[2].Type != wire.ReplyMessage ||
		string(message) != prompt {
		t.Fatalf("%v %q", p.Code, message)
	}
	return wire.Attribute{Type: wire.State, Value: bytes.Clone(state)}
}

const (
	textNumber  = "Open the Sigilen app on your phone and enter " + testNumber + " there. Then type ok here."
	textWaiting = "Not approved yet. Enter " + testNumber + " in the Sigilen app, then type ok here."
)

func TestPushApproval(t *testing.T) {
	r, _, p := push(t)
	n := r.nas()
	first := challenged(t, n.ask(r.secret.Text, testPassword), textNumber)
	second := challenged(t, n.ask(r.secret.Text, "ok", first), textWaiting)
	if bytes.Equal(first.Value, second.Value) {
		t.Fatal("the State was not replaced")
	}
	p.Approve()
	// The person may answer with nothing at all.
	if got := n.ask(r.secret.Text, "", second); got.Code != wire.AccessAccept {
		t.Fatalf("after the approval: %v", got.Code)
	}
	if d := r.tenant.Decides(); len(d) != 3 || d[2].Password != "" || *d[2].State != string(second.Value) || d[0].State != nil {
		t.Fatalf("asked: %+v", d)
	}
	r.until("the reports", func() bool { return r.rep.count("challenge:") == 2 && r.rep.count("allow:") == 1 })
	logs := r.logs.String()
	if !strings.Contains(logs, `"mfa":"challenge_push","prompt":"push_number"`) || !strings.Contains(logs, `"prompt":"push_waiting"`) {
		t.Errorf("the log lacks the prompt codes: %s", logs)
	}
}

// Every check on a challenge's State is the tenant's. The agent carries the
// State as it came, and the refusal back.
func TestPushRefusals(t *testing.T) {
	cases := map[string]func(t *testing.T, r *rig, second *Secret, p *netauthtest.Push, n *nas, state wire.Attribute) *wire.Packet{
		"unknown state": func(_ *testing.T, r *rig, _ *Secret, p *netauthtest.Push, n *nas, state wire.Attribute) *wire.Packet {
			p.Approve()
			state.Value[len(state.Value)-1] ^= 1
			return n.ask(r.secret.Text, "ok", state)
		},
		"unknown state after its use": func(t *testing.T, r *rig, _ *Secret, p *netauthtest.Push, n *nas, state wire.Attribute) *wire.Packet {
			p.Approve()
			if n.ask(r.secret.Text, "ok", state).Code != wire.AccessAccept {
				t.Fatal("not allowed")
			}
			return n.ask(r.secret.Text, "ok", state)
		},
		"unknown state after an answer that was too early": func(t *testing.T, r *rig, _ *Secret, p *netauthtest.Push, n *nas, state wire.Attribute) *wire.Packet {
			challenged(t, n.ask(r.secret.Text, "ok", state), textWaiting)
			p.Approve()
			return n.ask(r.secret.Text, "ok", state)
		},
		"state of another device": func(_ *testing.T, _ *rig, second *Secret, p *netauthtest.Push, n *nas, state wire.Attribute) *wire.Packet {
			p.Approve()
			return n.ask(second.Text, "ok", state)
		},
		"state of another user": func(t *testing.T, r *rig, _ *Secret, p *netauthtest.Push, n *nas, state wire.Attribute) *wire.Packet {
			p.Approve()
			raw, err := wire.Request(200, [16]byte{1}, []byte(r.secret.Text), []byte("ok"), attr(wire.UserName, "mallory.canary@example.com"), state)
			if err != nil {
				t.Fatal(err)
			}
			n.send(raw)
			return n.verified(n.receive(10*time.Second), [16]byte{1}, r.secret.Text)
		},
		"refused on the phone": func(_ *testing.T, r *rig, _ *Secret, p *netauthtest.Push, n *nas, state wire.Attribute) *wire.Packet {
			p.Deny()
			return n.ask(r.secret.Text, testNumber, state)
		},
		"too many challenges": func(t *testing.T, r *rig, _ *Secret, _ *netauthtest.Push, n *nas, state wire.Attribute) *wire.Packet {
			for range 4 {
				state = challenged(t, n.ask(r.secret.Text, "ok", state), textWaiting)
			}
			return n.ask(r.secret.Text, "ok", state)
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r, second, p := push(t)
			n := r.nas()
			state := challenged(t, n.ask(r.secret.Text, testPassword), textNumber)
			got := run(t, r, second, p, n, state)
			message, _ := got.Get(wire.ReplyMessage)
			if got.Code != wire.AccessReject || string(message) != netauth.RefusedText {
				t.Errorf("%v %q", got.Code, message)
			}
			if why := p.Refusals(); len(why) != 1 || !strings.HasPrefix(name, why[0]) {
				t.Errorf("refused for %v", why)
			}
		})
	}
}

// A repeated datagram of a challenge step gets the same Access-Challenge;
// the State is not spent twice.
func TestPushStepRetransmitted(t *testing.T) {
	r, _, _ := push(t)
	n := r.nas()
	raw, auth := n.build(r.secret.Text, testPassword)
	n.send(raw)
	first := n.receive(10 * time.Second)
	state := challenged(t, n.verified(first, auth, r.secret.Text), textNumber)
	step, _ := n.build(r.secret.Text, "", state)
	n.send(step)
	waiting := n.receive(10 * time.Second)
	for range 3 {
		n.send(step)
		if again := n.receive(10 * time.Second); !bytes.Equal(again, waiting) {
			t.Fatal("a repeated step got another answer")
		}
		n.send(raw)
		if again := n.receive(10 * time.Second); !bytes.Equal(again, first) {
			t.Fatal("a repeated first request got another answer")
		}
	}
	if c := len(r.tenant.Decides()); c != 2 {
		t.Fatalf("%d decisions", c)
	}
}

// Any agent host of the connector can carry any step.
func TestPushStepAtAnotherAgent(t *testing.T) {
	r, _, p := push(t)
	state := challenged(t, r.nas().ask(r.secret.Text, testPassword), textNumber)
	// Another host has a key of its own.
	ring, err := ifkey.LoadOrCreate(filepath.Join(t.TempDir(), ifkey.FileName), ifkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ring.Current().ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	r.tenant.Trust(pub)
	client, err := netauth.New(netauth.Config{Issuer: r.tenant.Issuer, ConnectorID: testConnector, Signer: ring})
	if err != nil {
		t.Fatal(err)
	}
	p.Approve()
	d, err := client.Decide(context.Background(), netauth.Request{DeviceID: "dev-1", Username: testUser, State: string(state.Value)})
	if err != nil || d.Result != netauth.Allow {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestStateWithoutPassword(t *testing.T) {
	r, _, _ := push(t)
	raw, auth := r.nas().signed(r.secret.Text, attr(wire.State, "s1"))
	n := r.nas()
	n.send(raw)
	if p := n.verified(n.receive(10*time.Second), auth, r.secret.Text); p.Code != wire.AccessReject {
		t.Errorf("no User-Password: %v", p.Code)
	}
	if p := n.ask(r.secret.Text, "ok", attr(wire.State, "s 1")); p.Code != wire.AccessReject {
		t.Errorf("State with a space: %v", p.Code)
	}
	if p := n.ask(r.secret.Text, "ok", attr(wire.State, strings.Repeat("s", 201))); p.Code != wire.AccessReject {
		t.Errorf("State of 201 octets: %v", p.Code)
	}
	r.until("the reasons", func() bool {
		return r.rep.count("refused:missing_password") == 1 && r.rep.count("refused:invalid_state") == 2
	})
	if len(r.tenant.Decides()) != 0 {
		t.Error("the tenant was asked")
	}
}

func TestTryLater(t *testing.T) {
	r := start(t)
	r.tenant.Set(decision(map[string]any{"decision": "deny", "reply": "try_later"}))
	p := r.nas().ask(r.secret.Text, testPassword)
	if m, _ := p.Get(wire.ReplyMessage); p.Code != wire.AccessReject || string(m) != "Sign-in is not possible right now. Try again in a minute." {
		t.Fatalf("%v %q", p.Code, m)
	}
}

// Echoed Proxy-State can make an answer larger than a packet: then there is
// none, and never one with less in it.
func TestAnswerTooLarge(t *testing.T) {
	r := newRigPermitting(t, permitAll, nil).serve()
	vsa := make([]any, 8)
	for i := range vsa {
		vsa[i] = map[string]any{"vendor": 9, "type": 1, "format": "string", "value": strings.Repeat("v", 247)}
	}
	r.tenant.Set(decision(map[string]any{"decision": "allow", "attributes": map[string]any{"vsa": vsa}}))
	n := r.nas()
	var proxy []wire.Attribute
	for range 9 {
		proxy = append(proxy, attr(wire.ProxyState, strings.Repeat("p", 253)))
	}
	if p := n.ask(r.secret.Text, testPassword, proxy[:7]...); p.Code != wire.AccessAccept || len(p.All(wire.VendorSpecific)) != 8 {
		t.Fatalf("an answer that fits: %v", p.Code)
	}
	raw, _ := n.build(r.secret.Text, testPassword, proxy...)
	n.send(raw)
	r.until("no answer", func() bool { return r.rep.count("no_answer:answer_too_large") == 1 })
	if n.receive(30*time.Millisecond) != nil {
		t.Error("answered")
	}
}

// Whatever the tenant interface returns, an attribute that cannot be encoded
// is never left out of an Accept.
func TestAcceptAttributesFailClosed(t *testing.T) {
	for name, a := range map[string]netauth.Attributes{
		"service type": {ServiceType: "outbound"},
		"VLAN":         {VLAN: "\x01x"},
		"Microsoft":    {Vendor: []netauth.VendorAttribute{{Vendor: 311, Type: 16, Text: "x"}}},
		"long value":   {Vendor: []netauth.VendorAttribute{{Vendor: 9, Type: 1, Text: strings.Repeat("x", 248)}}},
	} {
		if attrs, ok := acceptAttributes(&a); ok || attrs != nil {
			t.Errorf("%s: %+v", name, attrs)
		}
	}
}

func TestNotServedIsReportedToTheTenant(t *testing.T) {
	r := start(t)
	if got := r.tenant.LastConfig().NotServed; len(got) != 0 {
		t.Fatalf("on the first call: %v", got)
	}
	off, none, other := listed("dev-off", r.secret), listed("dev-none", r.secret), listed("dev-1", r.secret)
	off.Enabled = false
	other.SecretFingerprint = strings.Repeat("A", 43)
	r.relist(off, none, other)
	r.srv.refresh(context.Background())
	want := map[string]string{"dev-off": "disabled", "dev-none": "no_local_secret", "dev-1": "fingerprint_mismatch"}
	if got := r.tenant.LastConfig().NotServed; !maps.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	r.relist(listed("dev-1", r.secret))
	r.srv.refresh(context.Background())
	if got := r.tenant.LastConfig().NotServed; len(got) != 0 {
		t.Fatalf("after the repair: %v", got)
	}
}

// Against a tenant that knows only an older format no device is answered.
func TestOlderTenantServesNothing(t *testing.T) {
	r := newRig(t, nil)
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Old = true })
	ctx, cancel := context.WithCancel(context.Background())
	go func() { r.done <- r.srv.Serve(ctx) }()
	defer func() { cancel(); <-r.done }()
	r.until("the first refresh", func() bool {
		return strings.Contains(r.logs.String(), `"event":"radius_devices_failed","error_kind":"bad_request"`)
	})
	raw, _ := r.nas().build(r.secret.Text, testPassword)
	r.silent("older tenant", raw, dropNoList)
	if ok, _ := r.srv.ListState(); ok {
		t.Error("serving")
	}
	for _, w := range r.tenant.Wires() {
		if w != "1.2" {
			t.Errorf("fell back to %q", w)
		}
	}
}

func TestReturnedAttributesConfig(t *testing.T) {
	config := func(v string) string {
		return `{"bind_address":"192.0.2.10","issuer":"https://acme.example.com","connector_id":"conn_1"` + v + `}`
	}
	c, err := ParseConfig([]byte(config("")))
	if err != nil || c.ReturnedAttributes.VLAN || c.ReturnedAttributes.ServiceType || len(c.ReturnedAttributes.VendorIDs) != 0 {
		t.Fatalf("default: %+v %v", c, err)
	}
	c, err = ParseConfig([]byte(config(`,"returned_attributes":{"vlan":true,"vendor_ids":[12356,9]}`)))
	if err != nil || !c.ReturnedAttributes.VLAN || c.ReturnedAttributes.ServiceType || !slices.Equal(c.ReturnedAttributes.VendorIDs, []uint32{9, 12356}) {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{`{"vendor_ids":[311]}`, `{"vendor_ids":[0]}`, `{"vendor_ids":[-1]}`, `{"vendor_ids":[16777216]}`, `{"vendor_ids":[9,9]}`,
		`{"vendor_ids":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17]}`, `{"tunnel_password":true}`, `{"vlan":"yes"}`, `true`} {
		if _, err := ParseConfig([]byte(config(`,"returned_attributes":` + bad))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
