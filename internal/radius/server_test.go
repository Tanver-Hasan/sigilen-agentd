package radius

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/ifkey"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius/wire"
)

const (
	testConnector = "conn_test"
	testUser      = "alice.canary@example.com"
	testPassword  = "canary password"
	testCalling   = "203.0.113.77"
	testNumber    = "482913"
	testVLAN      = "vlan-name"
)

// syncBuffer is a log sink that a test may read while the server runs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// recorder is a Reporter that keeps what it was told, as "kind:code".
type recorder struct {
	mu     sync.Mutex
	counts map[string]int
	list   string
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counts[s]++
}

func (r *recorder) count(s string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts[s]
}

func (r *recorder) RadiusListening(on bool) {
	if on {
		r.add("listening")
	} else {
		r.add("stopped")
	}
}

func (r *recorder) RadiusDevices(_, _, _ int, _ map[string]string, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = errKind
}
func (r *recorder) RadiusResult(result, reason string) { r.add(result + ":" + reason) }
func (r *recorder) RadiusDropped(reason string)        { r.add("dropped:" + reason) }

// rig is a real server on a loopback UDP socket with an in-process tenant
// that lists one device, dev-1, reachable from 127.0.0.0/8.
type rig struct {
	t      *testing.T
	tenant *netauthtest.Tenant
	srv    *Server
	rep    *recorder
	logs   *syncBuffer
	addr   netip.AddrPort
	dir    string
	secret *Secret
	offset atomic.Int64 // added to the server's clock
	ticks  atomic.Int64
	stop   context.CancelFunc
	done   chan error
}

func listed(id string, sec *Secret) netauthtest.Device {
	return netauthtest.Device{ID: id, Name: "VPN", SecretFingerprint: sec.Fingerprint(), SourceAddresses: []string{"127.0.0.0/8"}, MFAMode: "challenge_totp", Enabled: true}
}

func newRig(t *testing.T, change func(*Options)) *rig {
	t.Helper()
	return newRigPermitting(t, netauth.Permits{}, change)
}

func newRigPermitting(t *testing.T, permits netauth.Permits, change func(*Options)) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir(), logs: &syncBuffer{}, rep: &recorder{counts: map[string]int{}}, done: make(chan error, 1)}
	r.tenant = netauthtest.New(t, testConnector)
	ring, err := ifkey.LoadOrCreate(filepath.Join(r.dir, ifkey.FileName), ifkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ring.Current().ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	r.tenant.Trust(pub)
	client, err := netauth.New(netauth.Config{Issuer: r.tenant.Issuer, ConnectorID: testConnector, Signer: ring, Permits: permits})
	if err != nil {
		t.Fatal(err)
	}
	if r.secret, err = OpenSecrets(r.dir).Add("dev-1", false); err != nil {
		t.Fatal(err)
	}
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Devices = []netauthtest.Device{listed("dev-1", r.secret)} })
	conn, err := Listen(context.Background(), netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	r.addr = netip.MustParseAddrPort(conn.LocalAddr().String())
	o := Options{Tenant: client, Secrets: OpenSecrets(r.dir), Workers: 8, RatePerMinute: 1000,
		Logger:   slog.New(slog.NewJSONHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Reporter: r.rep, OnTick: func() { r.ticks.Add(1) },
		Now: func() time.Time { return time.Now().Add(time.Duration(r.offset.Load())) }}
	if change != nil {
		change(&o)
	}
	r.srv = New(conn, o)
	return r
}

// serve starts the server and waits for the first refresh of its list.
func (r *rig) serve() *rig {
	r.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	go func() { r.done <- r.srv.Serve(ctx) }()
	r.t.Cleanup(func() {
		cancel()
		select {
		case err := <-r.done:
			if err != nil {
				r.t.Errorf("Serve: %v", err)
			}
		case <-time.After(15 * time.Second):
			r.t.Error("Serve did not stop")
		}
		r.noSecretsInLogs()
	})
	r.until("the first device list", func() bool { ok, _ := r.srv.ListState(); return ok })
	return r
}

func start(t *testing.T) *rig { t.Helper(); return newRig(t, nil).serve() }

func (r *rig) until(what string, ok func() bool) {
	r.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	r.t.Fatalf("timed out waiting for %s; counts %v", what, r.rep.counts)
}

func (r *rig) noSecretsInLogs() {
	logs := r.logs.String()
	bad := append([]string{testUser, "alice", testPassword, "canary", testCalling, r.secret.Text, "127.0.0.1", "state-canary", "123456", testNumber, testVLAN, "vsa-value"}, r.tenant.Tokens()...)
	for _, s := range bad {
		if strings.Contains(strings.ReplaceAll(logs, r.tenant.Issuer, ""), s) {
			r.t.Errorf("the log contains %.20q: %s", s, logs)
		}
	}
}

// nas is a network device: one UDP socket.
type nas struct {
	t    *testing.T
	conn *net.UDPConn
	next byte
}

func (r *rig) nas() *nas {
	r.t.Helper()
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(r.addr))
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return &nas{t: r.t, conn: c}
}

func attr(t wire.AttrType, v string) wire.Attribute { return wire.Attribute{Type: t, Value: []byte(v)} }

// build makes a PAP request.
func (n *nas) build(secret, password string, attrs ...wire.Attribute) (raw []byte, auth [16]byte) {
	n.t.Helper()
	n.next++
	_, _ = rand.Read(auth[:])
	attrs = append([]wire.Attribute{attr(wire.UserName, testUser), attr(wire.CallingStationID, testCalling)}, attrs...)
	raw, err := wire.Request(n.next, auth, []byte(secret), []byte(password), attrs...)
	if err != nil {
		n.t.Fatal(err)
	}
	return raw, auth
}

func (n *nas) send(raw []byte) {
	n.t.Helper()
	if _, err := n.conn.Write(raw); err != nil {
		n.t.Fatal(err)
	}
}

// receive returns the next answer, or nil when none comes in time.
func (n *nas) receive(wait time.Duration) []byte {
	n.t.Helper()
	buf := make([]byte, 4096)
	_ = n.conn.SetReadDeadline(time.Now().Add(wait))
	l, err := n.conn.Read(buf)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil
	}
	if err != nil {
		n.t.Fatal(err)
	}
	return buf[:l]
}

// ask sends a request and returns its verified answer.
func (n *nas) ask(secret, password string, attrs ...wire.Attribute) *wire.Packet {
	n.t.Helper()
	raw, auth := n.build(secret, password, attrs...)
	n.send(raw)
	got := n.receive(10 * time.Second)
	if got == nil {
		n.t.Fatal("no answer")
	}
	return n.verified(got, auth, secret)
}

func (n *nas) verified(raw []byte, auth [16]byte, secret string) *wire.Packet {
	n.t.Helper()
	p, err := wire.Parse(raw)
	if err != nil {
		n.t.Fatal(err)
	}
	if !p.VerifyResponse(auth, []byte(secret)) {
		n.t.Fatal("the answer does not verify")
	}
	if p.Attributes[0].Type != wire.MessageAuthenticator {
		n.t.Fatal("Message-Authenticator is not the first attribute")
	}
	return p
}

func decision(m map[string]any) func(*netauthtest.Behavior) {
	return func(b *netauthtest.Behavior) { b.Decide = func(netauthtest.Body) map[string]any { return m } }
}

func TestAllow(t *testing.T) {
	r := start(t)
	r.tenant.Set(decision(map[string]any{"decision": "allow", "attributes": map[string]any{
		"class": "grp-1", "filter_id": []string{"vpn-full", "vpn-2"}, "session_timeout": 3600}}))
	p := r.nas().ask(r.secret.Text, testPassword, attr(wire.NASIdentifier, "fw-1"), attr(wire.ProxyState, "ps"))
	if p.Code != wire.AccessAccept {
		t.Fatalf("code %v", p.Code)
	}
	class, _ := p.Get(wire.Class)
	timeout, _ := p.Get(wire.SessionTimeout)
	proxy, _ := p.Get(wire.ProxyState)
	if string(class) != "grp-1" || !bytes.Equal(timeout, []byte{0, 0, 14, 16}) || string(proxy) != "ps" ||
		!reflect.DeepEqual(p.All(wire.FilterID), [][]byte{[]byte("vpn-full"), []byte("vpn-2")}) {
		t.Fatalf("attributes: %+v", p.Attributes)
	}
	got := r.tenant.Decides()
	if len(got) != 1 || got[0].DeviceID != "dev-1" || got[0].Username != testUser || got[0].Password != testPassword ||
		got[0].State != nil || *got[0].CallingStationID != testCalling || *got[0].NASIdentifier != "fw-1" {
		t.Fatalf("decide bodies: %+v", got)
	}
	r.until("the report", func() bool { return r.rep.count("allow:") == 1 })
	logs := r.logs.String()
	if strings.Count(logs, `"event":"radius_decision"`) != 1 || !strings.Contains(logs, `"device_id":"dev-1","result":"allow","duration_ms":`) ||
		!strings.Contains(logs, `"method":"pap","mfa":"challenge_totp"`) {
		t.Fatalf("log: %s", logs)
	}
}

func TestDeny(t *testing.T) {
	r := start(t)
	p := r.nas().ask(r.secret.Text, testPassword)
	msg, _ := p.Get(wire.ReplyMessage)
	if p.Code != wire.AccessReject || string(msg) != netauth.RefusedText {
		t.Fatalf("%v %q", p.Code, msg)
	}
	r.until("the report", func() bool { return r.rep.count("deny:") == 1 })
}

func TestChallengeThenAllow(t *testing.T) {
	r := start(t)
	r.tenant.Set(func(b *netauthtest.Behavior) {
		b.Decide = func(in netauthtest.Body) map[string]any {
			if in.State == nil {
				return map[string]any{"decision": "challenge", "challenge": map[string]any{"state": "state-canary", "prompt": "totp_code"}}
			}
			if *in.State == "state-canary" && in.Password == "123456" {
				return map[string]any{"decision": "allow"}
			}
			return map[string]any{"decision": "deny", "reply": "denied"}
		}
	})
	n := r.nas()
	p := n.ask(r.secret.Text, testPassword)
	state, _ := p.Get(wire.State)
	msg, _ := p.Get(wire.ReplyMessage)
	if p.Code != wire.AccessChallenge || string(state) != "state-canary" || len(msg) == 0 {
		t.Fatalf("%v state %q message %q", p.Code, state, msg)
	}
	if p := n.ask(r.secret.Text, "123456", attr(wire.State, string(state))); p.Code != wire.AccessAccept {
		t.Fatalf("second round: %v", p.Code)
	}
	r.until("the reports", func() bool { return r.rep.count("challenge:") == 1 && r.rep.count("allow:") == 1 })
}

// silent sends raw and checks that it is dropped for reason: no answer, no
// call to the tenant, and the server still answers a good request after it.
func (r *rig) silent(name string, raw []byte, reason string) {
	r.t.Helper()
	n := r.nas()
	calls, before := len(r.tenant.Decides()), r.rep.count("dropped:"+reason)
	n.send(raw)
	r.until(name+": "+reason, func() bool { return r.rep.count("dropped:"+reason) == before+1 })
	if n.receive(30*time.Millisecond) != nil {
		r.t.Errorf("%s: answered", name)
	}
	if len(r.tenant.Decides()) != calls {
		r.t.Errorf("%s: the tenant was asked", name)
	}
}

func TestSilentDrops(t *testing.T) {
	r := start(t)
	n := r.nas()
	good := func() []byte { raw, _ := n.build(r.secret.Text, testPassword); return raw }

	wrongSecret, _ := n.build("not the secret", testPassword)
	r.silent("wrong secret", wrongSecret, dropBadMAC)

	changed := good()
	changed[1]++
	r.silent("changed identifier", changed, dropBadMAC)

	p, err := wire.Parse(good())
	if err != nil {
		t.Fatal(err)
	}
	r.silent("no Message-Authenticator", rebuild(p, wire.MessageAuthenticator), dropNoMAC)

	r.silent("empty", []byte{}, dropMalformed)
	r.silent("short", []byte{1, 2, 3}, dropMalformed)
	r.silent("cut", good()[:40], dropMalformed)
	r.silent("long", bytes.Repeat([]byte{1}, 9000), dropMalformed)

	other := good()
	other[0] = 12 // Status-Server
	r.silent("another code", other, dropCode)

	if p := n.ask(r.secret.Text, testPassword); p.Code != wire.AccessReject {
		t.Fatalf("a good request afterwards: %v", p.Code)
	}
}

// rebuild encodes p again without the attributes of one type.
func rebuild(p *wire.Packet, without wire.AttrType) []byte {
	out := append([]byte{byte(p.Code), p.Identifier, 0, 0}, p.Authenticator[:]...)
	for _, a := range p.Attributes {
		if a.Type != without {
			out = append(append(out, byte(a.Type), byte(len(a.Value)+2)), a.Value...)
		}
	}
	out[2], out[3] = byte(len(out)>>8), byte(len(out))
	return out
}

func (r *rig) relist(d ...netauthtest.Device) {
	r.t.Helper()
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Devices = d })
	r.srv.refresh(context.Background())
}

// These refresh from the test: the loop is idle for RefreshInterval after
// the first list.
func TestOnlyListedDevicesAreServed(t *testing.T) {
	r := start(t)
	n := r.nas()
	raw, _ := n.build(r.secret.Text, testPassword)
	base := listed("dev-1", r.secret)

	d := base
	d.SourceAddresses = []string{"192.0.2.0/24", "2001:db8::/32"}
	r.relist(d)
	r.silent("source not listed", raw, dropSource)

	d = base
	d.Enabled = false
	r.relist(d)
	r.silent("disabled", raw, dropSource)

	d = base
	d.SecretFingerprint = strings.Repeat("A", 43)
	r.relist(d)
	r.silent("fingerprint mismatch", raw, dropSource)

	r.relist()
	r.silent("not listed", raw, dropSource)

	d = base
	d.ID = "dev-2"
	r.relist(d)
	r.silent("no local secret", raw, dropSource)

	r.relist(base)
	if p := n.ask(r.secret.Text, testPassword); p.Code != wire.AccessReject {
		t.Fatal("not served again")
	}

	if err := OpenSecrets(r.dir).Remove("dev-1"); err != nil {
		t.Fatal(err)
	}
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Down = true })
	r.srv.refresh(context.Background())
	r.silent("secret removed while the tenant is down", raw, dropSource)
	for _, want := range []string{notServedDisabled, notServedFingerprint, notServedNoSecret} {
		if !strings.Contains(r.logs.String(), `"reason":"`+want+`"`) {
			t.Errorf("no log says %s", want)
		}
	}
}

func TestDevicesBehindOneAddressAreToldApartBySecret(t *testing.T) {
	r := start(t)
	second, err := OpenSecrets(r.dir).Add("dev-2", false)
	if err != nil {
		t.Fatal(err)
	}
	r.relist(listed("dev-1", r.secret), listed("dev-2", second))
	n := r.nas()
	n.ask(second.Text, testPassword)
	n.ask(r.secret.Text, testPassword)
	got := r.tenant.Decides()
	if len(got) != 2 || got[0].DeviceID != "dev-2" || got[1].DeviceID != "dev-1" {
		t.Fatalf("%+v", got)
	}
}

func TestStaleDeviceListServesNothing(t *testing.T) {
	r := start(t)
	n := r.nas()
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Devices, b.Status = nil, 503 })
	r.srv.refresh(context.Background())
	r.offset.Store(int64(MaxListAge - 30*time.Second))
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Status = 0 }) // decide works, the list is not asked for again
	if p := n.ask(r.secret.Text, testPassword); p.Code != wire.AccessReject {
		t.Fatal("not served within MaxListAge")
	}
	r.offset.Store(int64(MaxListAge + time.Second))
	raw, _ := n.build(r.secret.Text, testPassword)
	r.silent("stale list", raw, dropStaleList)
	if ok, _ := r.srv.ListState(); ok {
		t.Error("ListState says serving")
	}
	r.rep.mu.Lock()
	defer r.rep.mu.Unlock()
	if r.rep.list == "" {
		t.Error("the failed refresh was not reported")
	}
}

func TestNoListServesNothingUntilOneArrives(t *testing.T) {
	r := newRig(t, nil)
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Off = true })
	ctx, cancel := context.WithCancel(context.Background())
	go func() { r.done <- r.srv.Serve(ctx) }()
	defer func() { cancel(); <-r.done }()
	r.until("the first refresh", func() bool { return strings.Contains(r.logs.String(), "radius_devices_failed") })
	n := r.nas()
	raw, _ := n.build(r.secret.Text, testPassword)
	r.silent("no list", raw, dropNoList)
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Off = false })
	r.srv.RefreshSoon()
	r.until("the list", func() bool { ok, _ := r.srv.ListState(); return ok })
	if p := n.ask(r.secret.Text, testPassword); p.Code != wire.AccessReject {
		t.Fatal("not served")
	}
	if r.ticks.Load() < 2 {
		t.Error("the liveness tick was not called")
	}
}

func TestRetransmitNeverDecidesTwice(t *testing.T) {
	r := start(t)
	r.tenant.Set(decision(map[string]any{"decision": "allow"}))
	hold := make(chan struct{})
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Hold = hold })
	n := r.nas()
	raw, auth := n.build(r.secret.Text, testPassword)
	n.send(raw)
	r.until("the request in progress", func() bool { return len(r.tenant.Decides()) == 1 })
	n.send(raw)
	r.until("the repeat", func() bool { return r.rep.count("dropped:"+dropInProgress) == 1 })
	close(hold)
	first := n.receive(10 * time.Second)
	n.verified(first, auth, r.secret.Text)
	for range 3 {
		n.send(raw)
		if again := n.receive(10 * time.Second); !bytes.Equal(again, first) {
			t.Fatal("a repeat got another answer")
		}
	}
	if c := len(r.tenant.Decides()); c != 1 {
		t.Fatalf("%d decisions", c)
	}

	// The same packet from another port is another request.
	n2 := r.nas()
	n2.send(raw)
	if n2.receive(10*time.Second) == nil || len(r.tenant.Decides()) != 2 {
		t.Fatal("another source port was taken for a repeat")
	}

	// A request without an answer is not decided again either.
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Hold, b.Typ = nil, "JWT" })
	raw, _ = n.build(r.secret.Text, testPassword)
	n.send(raw)
	r.until("no answer", func() bool { return r.rep.count("no_answer:bad_typ") == 1 })
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Typ = "" })
	r.silent2(n, raw, dropRepeat)
	if c := len(r.tenant.Decides()); c != 3 {
		t.Fatalf("%d decisions", c)
	}
}

// silent2 is silent from an existing socket.
func (r *rig) silent2(n *nas, raw []byte, reason string) {
	r.t.Helper()
	n.send(raw)
	r.until(reason, func() bool { return r.rep.count("dropped:"+reason) == 1 })
	if n.receive(30*time.Millisecond) != nil {
		r.t.Error("answered")
	}
}

// Whatever is wrong with the tenant's answer, the device gets none.
func TestUnusableDecisionsGetNoAnswer(t *testing.T) {
	r := start(t)
	allow := decision(map[string]any{"decision": "allow"})
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var recorded string
	r.tenant.Set(func(b *netauthtest.Behavior) {
		allow(b)
		b.EditToken = func(tok string) string { recorded = tok; return tok }
	})
	n := r.nas()
	if n.ask(r.secret.Text, testPassword).Code != wire.AccessAccept {
		t.Fatal("the recorded decision was not an allow")
	}
	edit := func(f func(map[string]any)) func(*netauthtest.Behavior) {
		return func(b *netauthtest.Behavior) { b.Edit = f }
	}
	cases := map[string]func(*netauthtest.Behavior){
		"replayed":             func(b *netauthtest.Behavior) { b.EditToken = func(string) string { return recorded } },
		"forged":               func(b *netauthtest.Behavior) { b.Key = stranger },
		"wrong typ":            func(b *netauthtest.Behavior) { b.Typ = "sigilen-netauth-config+jwt" },
		"expired":              edit(func(c map[string]any) { c["iat"], c["exp"] = c["iat"].(int64)-3600, c["exp"].(int64)-3600 }),
		"other device":         edit(func(c map[string]any) { c["device_id"] = "dev-2" }),
		"other request":        edit(func(c map[string]any) { c["request_id"] = "00000000-0000-4000-8000-000000000000" }),
		"other token":          edit(func(c map[string]any) { c["req_jti"] = "x" }),
		"other connector":      edit(func(c map[string]any) { c["aud"] = "urn:sigilen:connector:conn_other" }),
		"capital Allow":        edit(func(c map[string]any) { c["decision"] = "Allow" }),
		"wire 1.0":             edit(func(c map[string]any) { c["wire"] = "1.0" }),
		"unknown reply":        edit(func(c map[string]any) { c["decision"], c["reply"] = "deny", "text of the tenant" }),
		"unknown attribute":    edit(func(c map[string]any) { c["attributes"] = map[string]any{"class": "c", "tunnel_password": "x"} }),
		"VLAN not permitted":   edit(func(c map[string]any) { c["attributes"] = map[string]any{"vlan": testVLAN} }),
		"type not permitted":   edit(func(c map[string]any) { c["attributes"] = map[string]any{"service_type": "administrative"} }),
		"vendor not permitted": edit(func(c map[string]any) { c["attributes"] = vsaClaim(9) }),
		"vendor 311":           edit(func(c map[string]any) { c["attributes"] = vsaClaim(311) }),
		"push without number": edit(func(c map[string]any) {
			c["decision"], c["challenge"] = "challenge", map[string]any{"state": "s", "prompt": "push_number"}
		}),
		"older tenant":         func(b *netauthtest.Behavior) { b.Old = true },
		"no decision":          edit(func(c map[string]any) { delete(c, "decision") }),
		"challenge, no state":  edit(func(c map[string]any) { c["decision"] = "challenge" }),
		"tenant down":          func(b *netauthtest.Behavior) { b.Down = true },
		"network login is off": func(b *netauthtest.Behavior) { b.Off = true },
		"server error":         func(b *netauthtest.Behavior) { b.Status = 500 },
	}
	done := 0
	for name, change := range cases {
		r.tenant.Set(func(b *netauthtest.Behavior) {
			*b = netauthtest.Behavior{Devices: b.Devices}
			allow(b)
			change(b)
		})
		n := r.nas()
		raw, _ := n.build(r.secret.Text, testPassword)
		n.send(raw)
		done++
		r.until(name, func() bool { return strings.Count(r.logs.String(), `"result":"no_answer"`) == done })
		if n.receive(20*time.Millisecond) != nil {
			t.Errorf("%s: answered", name)
		}
	}
	for _, line := range strings.Split(r.logs.String(), "\n") {
		if strings.Contains(line, `"result":"no_answer"`) && !strings.Contains(line, `"reason":"`) {
			t.Errorf("no reason: %s", line)
		}
	}
}

// signed is a request without a User-Password.
func (n *nas) signed(secret string, attrs ...wire.Attribute) (raw []byte, auth [16]byte) {
	n.t.Helper()
	n.next++
	_, _ = rand.Read(auth[:])
	raw, err := wire.Request(n.next, auth, []byte(secret), nil, append([]wire.Attribute{attr(wire.UserName, testUser)}, attrs...)...)
	if err != nil {
		n.t.Fatal(err)
	}
	return raw, auth
}

func TestOtherMethodsAreRefused(t *testing.T) {
	r := start(t)
	r.tenant.Set(decision(map[string]any{"decision": "allow"}))
	n := r.nas()
	msCHAP := func(kind byte) wire.Attribute { // Microsoft, vendor 311
		return wire.Attribute{Type: wire.VendorSpecific, Value: append([]byte{0, 0, 1, 55, kind, 52}, make([]byte, 50)...)}
	}
	for name, c := range map[string]struct {
		attr   wire.Attribute
		method string
	}{
		"CHAP":       {wire.Attribute{Type: wire.CHAPPassword, Value: make([]byte, 17)}, "chap"},
		"MS-CHAP":    {msCHAP(1), "mschap"},
		"MS-CHAP v2": {msCHAP(25), "mschap"},
		"EAP":        {attr(wire.EAPMessage, "\x02\x01\x00\x06\x01a"), "eap"},
		"none":       {attr(wire.NASIdentifier, "fw-1"), "none"},
	} {
		raw, auth := n.signed(r.secret.Text, c.attr)
		n.send(raw)
		got := n.receive(10 * time.Second)
		if got == nil {
			t.Fatalf("%s: no answer", name)
		}
		if p := n.verified(got, auth, r.secret.Text); p.Code != wire.AccessReject {
			t.Errorf("%s: %v", name, p.Code)
		}
		r.until(name, func() bool { return strings.Contains(r.logs.String(), `"method":"`+c.method+`"`) })

		// The same without a valid Message-Authenticator gets no answer.
		raw[len(raw)-1] ^= 1
		raw[1]++
		r.silent(name+", not signed", raw, dropBadMAC)
	}
	// PAP together with another method is not PAP.
	if p := n.ask(r.secret.Text, testPassword, attr(wire.EAPMessage, "\x02\x01\x00\x06\x01a")); p.Code != wire.AccessReject {
		t.Errorf("PAP with EAP: %v", p.Code)
	}
	if len(r.tenant.Decides()) != 0 {
		t.Error("the tenant was asked")
	}
}

func TestUnusableRequestsAreRefusedHere(t *testing.T) {
	r := start(t)
	r.tenant.Set(decision(map[string]any{"decision": "allow"}))
	n := r.nas()
	for name, c := range map[string]struct {
		password string
		attrs    []wire.Attribute
		reason   string
	}{
		"empty password":  {"", nil, "missing_password"},
		"not UTF-8":       {"\xff\xfe", nil, "invalid_password"},
		"State not ASCII": {testPassword, []wire.Attribute{attr(wire.State, "\x00\x01")}, "invalid_state"},
	} {
		if p := n.ask(r.secret.Text, c.password, c.attrs...); p.Code != wire.AccessReject {
			t.Errorf("%s: %v", name, p.Code)
		}
		r.until(name, func() bool { return r.rep.count("refused:"+c.reason) == 1 })
	}
	if len(r.tenant.Decides()) != 0 {
		t.Error("the tenant was asked")
	}
}

func TestRateGate(t *testing.T) {
	r := newRig(t, func(o *Options) { o.RatePerMinute = 2 }).serve()
	n := r.nas()
	n.ask(r.secret.Text, testPassword)
	raw, _ := n.build(r.secret.Text, testPassword)
	n.send(raw)
	if n.receive(10*time.Second) == nil {
		t.Fatal("the second request got no answer")
	}
	third, _ := n.build(r.secret.Text, testPassword)
	r.silent("over the rate", third, dropRate)
	n.send(raw) // a repeat is not a new request
	if n.receive(10*time.Second) == nil {
		t.Fatal("a repeat was rate limited")
	}
	r.offset.Store(int64(31 * time.Second))
	n.ask(r.secret.Text, testPassword)
}

func TestBoundedConcurrency(t *testing.T) {
	r := newRig(t, func(o *Options) { o.Workers = 2 }).serve()
	hold := make(chan struct{})
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Hold = hold })
	n := r.nas()
	for range 2 {
		raw, _ := n.build(r.secret.Text, testPassword)
		n.send(raw)
	}
	r.until("both workers", func() bool { return len(r.tenant.Decides()) == 2 })
	raw, _ := n.build(r.secret.Text, testPassword)
	r.silent("a third", raw, dropBusy)
	close(hold)
	for range 2 {
		if n.receive(10*time.Second) == nil {
			t.Fatal("no answer")
		}
	}
	// Dropped before it was recorded: the device's repeat is decided.
	// A worker is free only just after its answer is sent, so repeat as a
	// device does.
	r.until("an answer to the repeat", func() bool {
		n.send(raw)
		return n.receive(200*time.Millisecond) != nil
	})
}

// A stop lets the request in progress finish and takes no new one.
func TestShutdown(t *testing.T) {
	r := start(t)
	hold := make(chan struct{})
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Hold = hold })
	n := r.nas()
	raw, auth := n.build(r.secret.Text, testPassword)
	n.send(raw)
	r.until("the request in progress", func() bool { return len(r.tenant.Decides()) == 1 })
	r.stop()
	time.Sleep(20 * time.Millisecond)
	late, _ := n.build(r.secret.Text, testPassword)
	n.send(late)
	close(hold)
	n.verified(n.receive(10*time.Second), auth, r.secret.Text)
	select {
	case err := <-r.done:
		if err != nil {
			t.Fatal(err)
		}
		r.done <- nil // for the cleanup
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
	if len(r.tenant.Decides()) != 1 || r.rep.count("stopped") != 1 {
		t.Fatal("a request was taken after the stop, or the stop was not reported")
	}
	if c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(r.addr)); err != nil {
		t.Errorf("the port is still in use: %v", err)
	} else {
		_ = c.Close()
	}
}

// TestRadclient asks with FreeRADIUS's own client where it is installed.
func TestRadclient(t *testing.T) {
	bin, err := exec.LookPath("radclient")
	if err != nil {
		t.Skip("radclient (FreeRADIUS) is not installed")
	}
	r := start(t)
	r.tenant.Set(decision(map[string]any{"decision": "allow", "attributes": map[string]any{"class": "grp-1"}}))
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte(r.secret.Text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-x", "-r", "1", "-t", "10", "-S", secretFile, r.addr.String(), "auth")
	cmd.Stdin = strings.NewReader("User-Name = \"" + testUser + "\"\nUser-Password = \"" + testPassword + "\"\nMessage-Authenticator = 0x00\n")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Access-Accept") {
		t.Fatalf("%v: %s", err, out)
	}
}
