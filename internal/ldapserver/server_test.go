package ldapserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	asn1 "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/ber"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/proto"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/ifkey"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/listener"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
)

const (
	testConnector = "conn_test"
	testBase      = "ou=jenkins,dc=example,dc=com"
	serviceDN     = "cn=service," + testBase
	peopleDN      = "ou=people," + testBase
	groupsDN      = "ou=groups," + testBase
	aliceDN       = "uid=alice.canary," + peopleDN
	secretCanary  = "service-canary-secret"
	alicePassword = "canary password"
	hostName      = "ldap.example.test"
)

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
	mu        sync.Mutex
	counts    map[string]int
	list      string
	notServed map[string]string
	served    int
	invalid   int
	cert      string
	conns     int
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

func (r *recorder) LDAPListening(on bool) { r.add(fmt.Sprint("listening:", on)) }
func (r *recorder) LDAPCertificate(_ time.Time, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cert = errKind
}
func (r *recorder) LDAPApplications(_, served, invalid int, notServed map[string]string, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list, r.served, r.invalid, r.notServed = errKind, served, invalid, notServed
}
func (r *recorder) LDAPConnections(open int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns = open
}
func (r *recorder) LDAPRefused(reason string) { r.add("refused:" + reason) }
func (r *recorder) LDAPBind(result string)    { r.add("bind:" + result) }
func (r *recorder) LDAPSearch(result string)  { r.add("search:" + result) }

func (r *recorder) open() int { r.mu.Lock(); defer r.mu.Unlock(); return r.conns }

func (r *recorder) certificate() string { r.mu.Lock(); defer r.mu.Unlock(); return r.cert }

// rig is a real server on a loopback port with an in-process tenant that
// lists one application, app-1, reachable from 127.0.0.0/8.
type rig struct {
	t      *testing.T
	tenant *netauthtest.Tenant
	dir    *netauthtest.Directory
	client *netauth.Client
	srv    *Server
	rep    *recorder
	logs   *syncBuffer
	files  TLSConfig
	roots  atomic.Pointer[x509.CertPool]
	offset atomic.Int64 // added to the server's clock
	ticks  [2]atomic.Int64
	halt   func()
}

func testApp(id, base string) netauthtest.LDAPApp {
	return netauthtest.LDAPApp{ID: id, BaseDN: base, SourceAddresses: []string{"127.0.0.0/8"}, UserBind: "app_password", Enabled: true}
}

func (r *rig) now() time.Time { return time.Now().Add(time.Duration(r.offset.Load())) }

// newCertificate puts a new trial certificate made at the given time in
// place and makes the rig's clients trust it.
func (r *rig) newCertificate(at time.Time) {
	r.t.Helper()
	cert, key, err := MakeCertificate(hostName, at)
	if err != nil {
		r.t.Fatal(err)
	}
	r.write(r.files.CertificateFile, cert)
	r.write(r.files.KeyFile, key)
	r.trust(cert)
}

func (r *rig) trust(cert []byte) {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cert)
	r.roots.Store(pool)
}

func (r *rig) write(path string, data []byte) {
	r.t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func newRig(t *testing.T, change func(*Options)) *rig {
	t.Helper()
	dir := t.TempDir()
	r := &rig{t: t, logs: &syncBuffer{}, rep: &recorder{counts: map[string]int{}}, files: TLSConfig{filepath.Join(dir, "ldap.crt"), filepath.Join(dir, "ldap.key")}}
	r.tenant = netauthtest.New(t, testConnector)
	r.dir = netauthtest.NewDirectory(secretCanary)
	r.dir.People = []netauthtest.Person{
		{UID: "alice.canary", Password: alicePassword, CN: "Alice Canary", SN: "Canary", GivenName: "Alice", Mail: "alice.canary@example.com"},
		{UID: "bob", Password: "bob password", CN: "Bob", SN: "bob"},
		{UID: "o'neil, pat", Password: "pat password", CN: "Pat", SN: "O'Neil"},
	}
	r.dir.Groups = []netauthtest.Group{{CN: "vpn-users", Members: []string{"alice.canary", "bob"}}, {CN: "Admins", Description: "All admins", Members: []string{"alice.canary"}}}
	r.tenant.Set(func(b *netauthtest.Behavior) {
		b.LDAPApps, b.LDAPBind, b.LDAPSearch = []any{testApp("app-1", testBase)}, r.dir.Bind, r.dir.Search
	})
	ring, err := ifkey.LoadOrCreate(filepath.Join(dir, ifkey.FileName), ifkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ring.Current().ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	r.tenant.Trust(pub)
	if r.client, err = netauth.New(netauth.Config{Issuer: r.tenant.Issuer, ConnectorID: testConnector, Signer: ring}); err != nil {
		t.Fatal(err)
	}
	r.newCertificate(time.Now())
	r.make(change)
	return r
}

func (r *rig) make(change func(*Options)) {
	o := Options{Tenant: r.client, Addr: netip.MustParseAddrPort("127.0.0.1:0"), Certificate: r.files, RatePerMinute: 6000,
		Logger:   slog.New(slog.NewJSONHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Reporter: r.rep, OnApplicationsTick: func() { r.ticks[0].Add(1) }, OnCertificateTick: func() { r.ticks[1].Add(1) }, Now: r.now}
	if change != nil {
		change(&o)
	}
	r.srv = New(o)
}

// serve starts the server and waits for its first list of applications.
func (r *rig) serve() *rig {
	r.t.Helper()
	r.run()
	r.until("the first list", func() bool { ok, _ := r.srv.ListState(); return ok })
	return r
}

func (r *rig) run() {
	r.t.Helper()
	if err := r.srv.Open(context.Background()); err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.srv.Serve(ctx); close(done) }()
	r.halt = sync.OnceFunc(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			r.t.Error("Serve did not stop")
		}
		if n := r.rep.open(); n != 0 {
			r.t.Errorf("%d connections are left", n)
		}
		r.noSecretsInLogs()
	})
	r.t.Cleanup(r.halt)
}

func start(t *testing.T) *rig { t.Helper(); return newRig(t, nil).serve() }

func (r *rig) until(what string, ok func() bool) {
	r.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	r.t.Fatalf("timed out waiting for %s; logs %s", what, r.logs.String())
}

// refresh makes the running server ask for the list again now.
func (r *rig) refresh() {
	r.t.Helper()
	n := r.ticks[0].Load()
	seen := len(r.tenant.LDAPConfigs())
	r.srv.wake <- struct{}{}
	r.until("a refresh", func() bool { return r.ticks[0].Load() > n && len(r.tenant.LDAPConfigs()) > seen })
	// The answer is in force once the next round could begin.
	n = r.ticks[0].Load()
	r.srv.wake <- struct{}{}
	r.until("the round after it", func() bool { return r.ticks[0].Load() > n })
}

// recheck makes the running server read the certificate files now.
func (r *rig) recheck() {
	r.t.Helper()
	for range 2 {
		n := r.ticks[1].Load()
		r.srv.recheck <- struct{}{}
		r.until("a certificate round", func() bool { return r.ticks[1].Load() > n })
	}
}

func (r *rig) noSecretsInLogs() {
	logs := strings.ReplaceAll(r.logs.String(), r.tenant.Issuer, "")
	bad := []string{"canary", "alice", "bob", "o'neil", "dc=", "uid=", "cn=", "vpn-users", secretCanary, "127.0.0.1", hostName, "inetOrgPerson", "trial certificate"}
	bad = append(bad, r.tenant.Tokens()...)
	for _, b := range r.tenant.LDAPSearches() {
		bad = append(bad, b.Session)
		if b.Cursor != nil {
			bad = append(bad, *b.Cursor)
		}
	}
	for _, s := range bad {
		if strings.Contains(strings.ToLower(logs), strings.ToLower(s)) {
			r.t.Errorf("the log contains %.20q: %s", s, logs)
		}
	}
}

func (r *rig) tls() *tls.Config { return &tls.Config{RootCAs: r.roots.Load(), ServerName: hostName} }

func (r *rig) addr() string { return r.srv.Addr().String() }

// dial returns a connected go-ldap client.
func (r *rig) dial() *ldap.Conn {
	r.t.Helper()
	c, err := r.dialWith(r.tls())
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *rig) dialWith(config *tls.Config) (*ldap.Conn, error) {
	c, err := ldap.DialURL("ldaps://"+r.addr(), ldap.DialWithTLSConfig(config))
	if err == nil {
		c.SetTimeout(20 * time.Second)
		r.t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

func (r *rig) bound(name, password string) *ldap.Conn {
	r.t.Helper()
	c := r.dial()
	if err := c.Bind(name, password); err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *rig) service() *ldap.Conn { r.t.Helper(); return r.bound(serviceDN, secretCanary) }

func (r *rig) want(what string, err error, code proto.ResultCode) {
	r.t.Helper()
	got := int(proto.Success)
	if err != nil {
		var e *ldap.Error
		if !errors.As(err, &e) {
			r.t.Fatalf("%s: %v", what, err)
		}
		got = int(e.ResultCode)
		if e.MatchedDN != "" {
			r.t.Errorf("%s: matchedDN %q", what, e.MatchedDN)
		}
	}
	if got != int(code) {
		r.t.Errorf("%s: result %d (%v), want %d", what, got, err, code)
	}
}

func query(base string, scope int, filter string, attributes ...string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attributes, nil)
}

func dns(res *ldap.SearchResult) (out []string) {
	if res != nil {
		for _, e := range res.Entries {
			out = append(out, e.DN)
		}
	}
	return out
}

// raw is a TLS connection that sends and reads messages as bytes.
type raw struct {
	t *testing.T
	*tls.Conn
}

func (r *rig) raw() *raw {
	r.t.Helper()
	c, err := tls.Dial("tcp", r.addr(), r.tls())
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return &raw{r.t, c}
}

// all reads until the server closes the connection.
func (c *raw) all() []byte {
	c.t.Helper()
	b, err := io.ReadAll(c)
	if err != nil {
		c.t.Fatalf("the connection did not end: %v", err)
	}
	return b
}

func (c *raw) read(n int) []byte {
	c.t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		c.t.Fatal(err)
	}
	return b
}

func (c *raw) send(b []byte) {
	c.t.Helper()
	if _, err := c.Write(b); err != nil {
		c.t.Fatal(err)
	}
}

func bindRequest(id int32, name, password string) []byte {
	b := ber.AppendString(ber.AppendInt(nil, ber.Integer, 3), ber.OctetString, name)
	return ber.Append(nil, ber.Sequence, append(ber.AppendInt(nil, ber.Integer, id), ber.Append(nil, 0x60, ber.AppendString(b, 0x80, password))...))
}

// Every message of the codec's vectors gets exactly its response as the
// first request of a connection.
func TestMessageVectors(t *testing.T) {
	r := start(t)
	file, err := os.ReadFile("proto/testdata/messages.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct{ Name, Request, Outcome, Response string } `json:"vectors"`
	}
	if err := json.Unmarshal(file, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) < 30 {
		t.Fatal("vectors are missing")
	}
	for _, v := range f.Vectors {
		request, _ := hex.DecodeString(v.Request)
		want, _ := hex.DecodeString(v.Response)
		c := r.raw()
		c.send(request)
		if v.Outcome == "malformed" || v.Name == "unbind" {
			if got := c.all(); !bytes.Equal(got, want) {
				t.Errorf("%s: %x, want %x", v.Name, got, want)
			}
			continue
		}
		if got := c.read(len(want)); !bytes.Equal(got, want) {
			t.Errorf("%s: %x, want %x", v.Name, got, want)
		}
		// The connection goes on.
		c.send(bindRequest(9, serviceDN, secretCanary))
		if got := c.read(14); !bytes.Equal(got, proto.Result(9, proto.OpBind, proto.Success)) {
			t.Errorf("%s: then %x", v.Name, got)
		}
	}
}

func TestBind(t *testing.T) {
	r := start(t)
	c := r.dial()
	for _, x := range []struct {
		what, name, password string
		code                 proto.ResultCode
		calls                int
	}{
		{"service", serviceDN, secretCanary, proto.Success, 1},
		{"service, other letter case and spaces", "CN=Service, OU=Jenkins, DC=example,DC=com", secretCanary, proto.Success, 1},
		{"person", aliceDN, alicePassword, proto.Success, 1},
		{"escaped uid", `uid=o'neil\2c pat,` + peopleDN, "pat password", proto.Success, 1},
		{"wrong service secret", serviceDN, "wrong", proto.InvalidCredentials, 1},
		{"wrong password", aliceDN, "wrong", proto.InvalidCredentials, 1},
		{"unknown person", "uid=carol," + peopleDN, "x", proto.InvalidCredentials, 1},
		{"malformed DN", "alice", "x", proto.InvalidCredentials, 0},
		{"another application", "cn=service,ou=gitlab,dc=example,dc=com", secretCanary, proto.InvalidCredentials, 0},
		{"a container", peopleDN, "x", proto.InvalidCredentials, 0},
		{"a group", "cn=vpn-users," + groupsDN, "x", proto.InvalidCredentials, 0},
		{"password that is not UTF-8", aliceDN, "\xff", proto.InvalidCredentials, 0},
		{"password too long", aliceDN, strings.Repeat("x", 257), proto.InvalidCredentials, 0},
	} {
		before := len(r.tenant.LDAPBinds())
		r.want(x.what, c.Bind(x.name, x.password), x.code)
		if got := len(r.tenant.LDAPBinds()) - before; got != x.calls {
			t.Errorf("%s: %d tenant calls, want %d", x.what, got, x.calls)
		}
	}
	r.want("empty password", c.UnauthenticatedBind(serviceDN), proto.UnwillingToPerform)
	r.want("anonymous", c.UnauthenticatedBind(""), proto.InappropriateAuthentication)
	for _, event := range []string{`"event":"ldap_bind","result":"success"`, `"reason":"denied"`, `"reason":"outside_tree"`, `"tls_version":"TLS 1.3"`, `"kind":"user"`, `"app_id":"app-1"`} {
		if !strings.Contains(r.logs.String(), event) {
			t.Errorf("no %s in the log", event)
		}
	}
	if r.rep.count("bind:success") != 4 {
		t.Error("the binds were not reported")
	}
}

func TestWhoAmIAndRebind(t *testing.T) {
	r := start(t)
	c := r.dial()
	who := func(want string, code proto.ResultCode) {
		t.Helper()
		res, err := c.WhoAmI(nil)
		r.want("who am I", err, code)
		if err == nil && res.AuthzID != want {
			t.Errorf("%q, want %q", res.AuthzID, want)
		}
	}
	who("", proto.InsufficientAccessRights)
	r.want("bind", c.Bind(serviceDN, secretCanary), proto.Success)
	who("dn:"+serviceDN, proto.Success)
	// The uid is the tenant's, not the typed one.
	r.want("bind", c.Bind("uid=ALICE.canary,"+peopleDN, alicePassword), proto.Success)
	who("dn:"+aliceDN, proto.Success)
	// A failed bind leaves nothing of the one before, whatever failed.
	for _, bad := range [][2]string{{serviceDN, "wrong"}, {"x", "y"}} {
		r.want("bind", c.Bind(serviceDN, secretCanary), proto.Success)
		r.want("bad bind", c.Bind(bad[0], bad[1]), proto.InvalidCredentials)
		who("", proto.InsufficientAccessRights)
		_, err := c.Search(query(peopleDN, ldap.ScopeWholeSubtree, "(objectClass=*)"))
		r.want("search", err, proto.InsufficientAccessRights)
	}
}

func TestRefusedOperations(t *testing.T) {
	r := start(t)
	c := r.service()
	binds := len(r.tenant.LDAPBinds())
	add := ldap.NewAddRequest(aliceDN, nil)
	add.Attribute("cn", []string{"x"})
	r.want("add", c.Add(add), proto.UnwillingToPerform)
	modify := ldap.NewModifyRequest(aliceDN, nil)
	modify.Replace("cn", []string{"x"})
	r.want("modify", c.Modify(modify), proto.UnwillingToPerform)
	r.want("delete", c.Del(ldap.NewDelRequest(aliceDN, nil)), proto.UnwillingToPerform)
	r.want("modify DN", c.ModifyDN(ldap.NewModifyDNRequest(aliceDN, "uid=x", true, "")), proto.UnwillingToPerform)
	_, err := c.Compare(aliceDN, "cn", "x")
	r.want("compare", err, proto.UnwillingToPerform)
	_, err = c.PasswordModify(ldap.NewPasswordModifyRequest("", "a", "b"))
	r.want("password modify", err, proto.UnwillingToPerform)
	if len(r.tenant.LDAPBinds()) != binds || len(r.tenant.LDAPSearches()) != 0 {
		t.Error("a refused operation reached the tenant")
	}
	// None of it ended the session.
	if _, err := c.WhoAmI(nil); err != nil {
		t.Error(err)
	}
}

func TestSearch(t *testing.T) {
	r := start(t)
	c := r.service()
	pat := `uid=o'neil\, pat,` + peopleDN
	people := []string{aliceDN, "uid=bob," + peopleDN, pat}
	groups := []string{"cn=vpn-users," + groupsDN, "cn=Admins," + groupsDN}
	all := slices.Concat([]string{testBase, peopleDN, groupsDN}, people, groups)
	const base, one, sub = ldap.ScopeBaseObject, ldap.ScopeSingleLevel, ldap.ScopeWholeSubtree
	for _, x := range []struct {
		base   string
		scope  int
		filter string
		want   []string
		code   proto.ResultCode
	}{
		{testBase, sub, "(objectClass=*)", all, 0},
		{testBase, one, "(objectClass=*)", []string{peopleDN, groupsDN}, 0},
		{testBase, base, "(objectClass=*)", []string{testBase}, 0},
		{peopleDN, one, "(objectClass=*)", people, 0},
		{strings.ToUpper(peopleDN), sub, "(objectClass=INETORGPERSON)", people, 0},
		{groupsDN, one, "(objectClass=groupOfNames)", groups, 0},
		{testBase, sub, "(&(objectClass=inetOrgPerson)(uid=Alice.Canary))", []string{aliceDN}, 0},
		{testBase, sub, "(|(uid=bob)(sAMAccountName=bob))", []string{"uid=bob," + peopleDN}, 0},
		{testBase, sub, "(sAMAccountName=bob)", nil, 0},
		{testBase, sub, "(!(sAMAccountName=bob))", nil, 0}, // Undefined stays Undefined
		{testBase, sub, "(uid=ali*)", []string{aliceDN}, 0},
		{testBase, sub, "(mail=*)", []string{aliceDN}, 0},
		{testBase, sub, "(memberOf=cn=vpn-users," + groupsDN + ")", people[:2], 0},
		{testBase, sub, "(member=" + aliceDN + ")", groups, 0},
		{testBase, sub, "(member=cn=somebody else)", nil, 0},
		{testBase, sub, "(member=uid=al*)", nil, 0},
		{testBase, sub, "(uid=)", nil, 0},
		{aliceDN, base, "(objectClass=*)", []string{aliceDN}, 0},
		{pat, base, "(objectClass=*)", []string{pat}, 0},
		{"cn=ADMINS," + groupsDN, base, "(objectClass=*)", groups[1:], 0},
		{aliceDN, one, "(objectClass=*)", nil, 0},
		{testBase, sub, "(uid=*ice)", nil, proto.UnwillingToPerform},
		{testBase, sub, "(uid=a*b)", nil, proto.UnwillingToPerform},
		{testBase, sub, "(uid>=a)", nil, proto.UnwillingToPerform},
		{testBase, sub, "(uid<=a)", nil, proto.UnwillingToPerform},
		{testBase, sub, "(uid~=a)", nil, proto.UnwillingToPerform},
		{testBase, sub, "(uid:caseExactMatch:=a)", nil, proto.UnwillingToPerform},
		{testBase, sub, "(!(!(!(!(!(!(uid=a)))))))", nil, proto.UnwillingToPerform},
		{testBase, sub, "(uid=" + strings.Repeat("x", 257) + ")", nil, proto.UnwillingToPerform},
		{"uid=carol," + peopleDN, base, "(objectClass=*)", nil, proto.NoSuchObject},
		{serviceDN, base, "(objectClass=*)", nil, proto.NoSuchObject},
		{"dc=example,dc=com", sub, "(objectClass=*)", nil, proto.NoSuchObject},
		{"ou=gitlab,dc=example,dc=com", sub, "(objectClass=*)", nil, proto.NoSuchObject},
		{"nonsense", sub, "(objectClass=*)", nil, proto.NoSuchObject},
		{"cn=subschema", base, "(objectClass=*)", nil, proto.NoSuchObject},
		{"", one, "(objectClass=*)", nil, proto.NoSuchObject},
		{"", sub, "(objectClass=*)", nil, proto.NoSuchObject},
	} {
		what := fmt.Sprint(x.base, " ", x.scope, " ", x.filter)
		res, err := c.Search(query(x.base, x.scope, x.filter))
		r.want(what, err, x.code)
		if got := dns(res); !slices.Equal(got, x.want) {
			t.Errorf("%s: %q, want %q", what, got, x.want)
		}
	}
	for _, s := range []string{`"event":"ldap_search","scope":"sub","result":"success","entries":8,"calls":1,"nodes":1`, `"reason":"unsupported_search"`} {
		if !strings.Contains(r.logs.String(), s) {
			t.Errorf("no %s in the log", s)
		}
	}
}

func TestEntryAttributes(t *testing.T) {
	r := start(t)
	c := r.service()
	names := func(e *ldap.Entry) (out []string) {
		for _, a := range e.Attributes {
			out = append(out, a.Name)
		}
		return out
	}
	user := []string{"objectClass", "uid", "cn", "sn", "givenName", "mail", "memberOf"}
	for _, x := range []struct {
		dn    string
		asked []string
		want  []string
	}{
		{aliceDN, nil, user},
		{aliceDN, []string{"*"}, user},
		{aliceDN, []string{"*", "+"}, append(slices.Clone(user), "entryUUID")},
		{aliceDN, []string{"+"}, []string{"memberOf", "entryUUID"}},
		{aliceDN, []string{"MAIL", "entryuuid", "userPassword"}, []string{"mail", "entryUUID"}},
		{aliceDN, []string{"1.1"}, nil},
		{aliceDN, []string{"userPassword"}, nil},
		{"cn=Admins," + groupsDN, nil, []string{"objectClass", "cn", "description", "member"}},
		{"cn=Admins," + groupsDN, []string{"cn"}, []string{"cn"}},
		{peopleDN, nil, []string{"objectClass", "ou"}},
	} {
		res, err := c.Search(query(x.dn, ldap.ScopeBaseObject, "(objectClass=*)", x.asked...))
		if err != nil || len(res.Entries) != 1 {
			t.Fatal(x.dn, x.asked, err)
		}
		if got := names(res.Entries[0]); !slices.Equal(got, x.want) {
			t.Errorf("%s %q: %q, want %q", x.dn, x.asked, got, x.want)
		}
	}
	// The costly attributes are asked of the tenant only when wanted.
	last := func() (member, memberOf bool) {
		all := r.tenant.LDAPSearches()
		w := all[len(all)-1].Want
		return *w.Member, *w.MemberOf
	}
	for _, x := range []struct {
		asked            []string
		member, memberOf bool
	}{{nil, true, true}, {[]string{"cn"}, false, false}, {[]string{"Member"}, true, false}, {[]string{"+"}, false, true}, {[]string{"memberOf"}, false, true}} {
		if _, err := c.Search(query(testBase, ldap.ScopeWholeSubtree, "(objectClass=*)", x.asked...)); err != nil {
			t.Fatal(err)
		}
		if m, mo := last(); m != x.member || mo != x.memberOf {
			t.Errorf("%q: want %v %v", x.asked, m, mo)
		}
	}
	res, err := c.Search(query(aliceDN, ldap.ScopeBaseObject, "(objectClass=*)"))
	if err != nil {
		t.Fatal(err)
	}
	e := res.Entries[0]
	if got := e.GetAttributeValues("memberOf"); !slices.Equal(got, []string{"cn=vpn-users," + groupsDN, "cn=Admins," + groupsDN}) {
		t.Error(got)
	}
	if got := e.GetAttributeValues("objectClass"); !slices.Equal(got, []string{"top", "person", "organizationalPerson", "inetOrgPerson"}) {
		t.Error(got)
	}
	types := query(aliceDN, ldap.ScopeBaseObject, "(objectClass=*)")
	types.TypesOnly = true
	if res, err = c.Search(types); err != nil || len(res.Entries[0].Attributes) != len(user) || len(res.Entries[0].Attributes[0].Values) != 0 {
		t.Error("types only:", err)
	}
	res, err = c.Search(query(testBase, ldap.ScopeBaseObject, "(objectClass=*)", "ou"))
	if err != nil || res.Entries[0].GetAttributeValue("ou") != "jenkins" {
		t.Error("the application's ou:", err)
	}
}

func TestRootDSE(t *testing.T) {
	r := start(t)
	c := r.dial()
	read := func(asked ...string) *ldap.Entry {
		t.Helper()
		res, err := c.Search(query("", ldap.ScopeBaseObject, "(objectClass=*)", asked...))
		if err != nil || len(res.Entries) != 1 {
			t.Fatal(err)
		}
		return res.Entries[0]
	}
	e := read("+", "*")
	for name, want := range map[string]string{"objectClass": "top", "supportedLDAPVersion": "3", "supportedControl": proto.OIDPagedResults,
		"supportedExtension": proto.OIDWhoAmI, "vendorName": "Sigilen", "namingContexts": "", "supportedSASLMechanisms": ""} {
		if got := e.GetAttributeValue(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	if len(e.Attributes) != 5 {
		t.Errorf("%d attributes before a bind", len(e.Attributes))
	}
	if len(read().Attributes) != 1 {
		t.Error("operational attributes were returned unasked")
	}
	r.want("bind", c.Bind(aliceDN, alicePassword), proto.Success)
	if got := read("namingContexts").GetAttributeValues("namingContexts"); !slices.Equal(got, []string{testBase}) {
		t.Error(got)
	}
	// A critical paged results control gets its response control: all of the
	// root DSE is the first page.
	paged := func(size uint32, cookie, filter string) (*ldap.SearchResult, error) {
		p := &critical{ldap.NewControlPaging(size)}
		p.SetCookie([]byte(cookie))
		q := query("", ldap.ScopeBaseObject, filter)
		q.Controls = []ldap.Control{p}
		return c.Search(q)
	}
	for filter, entries := range map[string]int{"(objectClass=*)": 1, "(uid=x)": 0} {
		res, err := paged(5, "", filter)
		if err != nil || len(res.Entries) != entries || len(cookieOf(t, res)) != 0 {
			t.Errorf("paged, %s: %v", filter, err)
		}
	}
	_, err := paged(5, "abc", "(objectClass=*)")
	r.want("a cookie", err, proto.UnwillingToPerform)
	_, err = paged(0, "", "(objectClass=*)")
	r.want("page size 0", err, proto.UnwillingToPerform)
	if len(r.tenant.LDAPSearches()) != 0 {
		t.Error("the tenant was asked")
	}
}

// critical is a paged results control that is marked critical.
type critical struct{ *ldap.ControlPaging }

func (c *critical) Encode() *asn1.Packet {
	p := c.ControlPaging.Encode()
	out := asn1.Encode(asn1.ClassUniversal, asn1.TypeConstructed, asn1.TagSequence, nil, "")
	out.AppendChild(p.Children[0])
	out.AppendChild(asn1.NewBoolean(asn1.ClassUniversal, asn1.TypePrimitive, asn1.TagBoolean, true, ""))
	out.AppendChild(p.Children[1])
	return out
}

func TestPersonReadsOwnEntryOnly(t *testing.T) {
	r := start(t)
	c := r.bound(aliceDN, alicePassword)
	res, err := c.Search(query("uid=Alice.Canary,"+peopleDN, ldap.ScopeBaseObject, "(objectClass=*)"))
	if err != nil || !slices.Equal(dns(res), []string{aliceDN}) {
		t.Fatal(dns(res), err)
	}
	for _, x := range []*ldap.SearchRequest{
		query(aliceDN, ldap.ScopeWholeSubtree, "(objectClass=*)"),
		query("uid=bob,"+peopleDN, ldap.ScopeBaseObject, "(objectClass=*)"),
		query("cn=vpn-users,"+groupsDN, ldap.ScopeBaseObject, "(objectClass=*)"),
		query(peopleDN, ldap.ScopeSingleLevel, "(uid=alice.canary)"),
		query(testBase, ldap.ScopeWholeSubtree, "(objectClass=*)"),
	} {
		res, err := c.Search(x)
		r.want(x.BaseDN, err, proto.InsufficientAccessRights)
		if len(dns(res)) != 0 {
			t.Errorf("%s: %q", x.BaseDN, dns(res))
		}
	}
}

// many fills the directory with n people.
func (r *rig) many(n int) {
	r.dir.Change(func() {
		r.dir.People, r.dir.Groups = nil, nil
		for i := range n {
			r.dir.People = append(r.dir.People, netauthtest.Person{UID: fmt.Sprintf("p%04d", i), Password: "x", CN: "P", SN: "P"})
		}
	})
}

func TestSizeAndTimeLimits(t *testing.T) {
	r := start(t)
	r.many(620)
	c := r.service()
	limited := func(size int) (int, error) {
		q := query(peopleDN, ldap.ScopeSingleLevel, "(objectClass=*)", "uid")
		q.SizeLimit = size
		res, err := c.Search(q)
		return len(dns(res)), err
	}
	for _, x := range []struct {
		size, want int
		code       proto.ResultCode
	}{{0, 500, proto.SizeLimitExceeded}, {1000, 500, proto.SizeLimitExceeded}, {150, 150, proto.SizeLimitExceeded}, {1, 1, proto.SizeLimitExceeded}} {
		got, err := limited(x.size)
		r.want(fmt.Sprint("size ", x.size), err, x.code)
		if got != x.want {
			t.Errorf("size %d: %d entries, want %d", x.size, got, x.want)
		}
	}
	r.many(150)
	for _, size := range []int{0, 150} {
		got, err := limited(size)
		r.want("all fit", err, proto.Success)
		if got != 150 {
			t.Errorf("%d entries", got)
		}
	}

	hold := make(chan struct{})
	defer close(hold)
	r.tenant.Set(func(b *netauthtest.Behavior) { b.LDAPHold = hold })
	q := query(peopleDN, ldap.ScopeSingleLevel, "(objectClass=*)")
	q.TimeLimit = 1
	_, err := c.Search(q)
	r.want("the client's time limit", err, proto.TimeLimitExceeded)
	if _, err := c.WhoAmI(nil); err != nil {
		t.Error("the connection ended:", err)
	}
}

func TestSlowTenant(t *testing.T) {
	r := newRig(t, nil)
	r.srv.timeouts.search = 300 * time.Millisecond
	r.serve()
	r.many(300)
	c := r.service()
	slowFrom := func(n int32) {
		var calls atomic.Int32
		r.tenant.Set(func(b *netauthtest.Behavior) {
			b.LDAPSearch = func(in netauthtest.LDAPSearchBody) netauthtest.LDAPPage {
				if calls.Add(1) >= n {
					time.Sleep(400 * time.Millisecond)
				}
				return r.dir.Search(in)
			}
		})
	}
	slowFrom(2)
	res, err := c.Search(query(peopleDN, ldap.ScopeSingleLevel, "(objectClass=*)", "uid"))
	r.want("slow second call", err, proto.TimeLimitExceeded)
	if len(dns(res)) != 100 {
		t.Errorf("%d entries", len(dns(res)))
	}
	slowFrom(1)
	_, err = c.Search(query(peopleDN, ldap.ScopeSingleLevel, "(objectClass=*)", "uid"))
	r.want("no answer at all", err, proto.Unavailable)
	r.until("the connection to close", func() bool { return r.rep.open() == 0 })
}

func page(size uint32, cookie []byte) *ldap.SearchRequest {
	q := query(peopleDN, ldap.ScopeSingleLevel, "(objectClass=*)", "uid")
	p := ldap.NewControlPaging(size)
	p.SetCookie(cookie)
	q.Controls = []ldap.Control{p}
	return q
}

func cookieOf(t *testing.T, res *ldap.SearchResult) []byte {
	t.Helper()
	c, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok {
		t.Fatal("no paging control in the response")
	}
	return c.Cookie
}

func TestPaging(t *testing.T) {
	r := start(t)
	r.many(620)
	c := r.service()
	for _, size := range []uint32{1000, 500, 250, 100, 207} {
		seen := map[string]bool{}
		var cookie []byte
		pages := 0
		for {
			res, err := c.Search(page(size, cookie))
			if err != nil {
				t.Fatal(size, err)
			}
			if len(res.Entries) > min(int(size), 500) {
				t.Errorf("a page of %d has %d entries", size, len(res.Entries))
			}
			for _, dn := range dns(res) {
				if seen[dn] {
					t.Errorf("%s twice", dn)
				}
				seen[dn] = true
			}
			pages++
			if cookie = cookieOf(t, res); len(cookie) == 0 {
				break
			}
		}
		if want := (620 + min(int(size), 500) - 1) / min(int(size), 500); len(seen) != 620 || pages != want {
			t.Errorf("size %d: %d entries in %d pages", size, len(seen), pages)
		}
	}
	first := func() []byte {
		t.Helper()
		res, err := c.Search(page(2, nil))
		if err != nil {
			t.Fatal(err)
		}
		return cookieOf(t, res)
	}
	cookie := first()
	if _, err := c.Search(page(2, cookie)); err != nil {
		t.Fatal(err)
	}
	_, err := c.Search(page(2, cookie))
	r.want("a cookie used twice", err, proto.UnwillingToPerform)
	changed := page(2, first())
	changed.Filter = "(uid=*)"
	_, err = c.Search(changed)
	r.want("a cookie with another filter", err, proto.UnwillingToPerform)
	_, err = c.Search(page(2, []byte("not a cursor")))
	r.want("an invented cookie", err, proto.UnwillingToPerform)
	other := r.service()
	_, err = other.Search(page(2, first()))
	r.want("a cookie of another connection", err, proto.UnwillingToPerform)

	calls := len(r.tenant.LDAPSearches())
	res, err := c.Search(page(0, []byte("abc")))
	if err != nil || len(res.Entries) != 0 || len(cookieOf(t, res)) != 0 {
		t.Error("giving up:", err)
	}
	_, err = c.Search(page(0, nil))
	r.want("page size 0", err, proto.UnwillingToPerform)
	if len(r.tenant.LDAPSearches()) != calls {
		t.Error("the tenant was asked")
	}
	small := page(10, nil)
	small.SizeLimit = 3
	res, err = c.Search(small)
	r.want("size limit below the page size", err, proto.SizeLimitExceeded)
	if len(dns(res)) != 3 {
		t.Errorf("%d entries", len(dns(res)))
	}
}

// The client's size limit is for the whole search, not for each page.
func TestSizeLimitAcrossPages(t *testing.T) {
	r := start(t)
	r.many(20)
	c := r.service()
	next := func(c *ldap.Conn, limit int, size uint32, cookie []byte) (int, []byte, error) {
		t.Helper()
		q := page(size, cookie)
		q.SizeLimit = limit
		res, err := c.Search(q)
		if err != nil { // the client library drops the controls
			return len(dns(res)), nil, err
		}
		return len(res.Entries), cookieOf(t, res), err
	}
	for _, x := range []struct {
		limit int
		size  uint32
		pages []int
		code  proto.ResultCode
	}{
		{3, 2, []int{2, 1}, proto.SizeLimitExceeded},
		{4, 2, []int{2, 2}, proto.SizeLimitExceeded},
		{15, 6, []int{6, 6, 3}, proto.SizeLimitExceeded},
		{20, 8, []int{8, 8, 4}, proto.Success}, // all fit
		{21, 10, []int{10, 10}, proto.Success},
	} {
		what := fmt.Sprintf("limit %d, page %d", x.limit, x.size)
		var got []int
		var cookie []byte
		for {
			n, more, err := next(c, x.limit, x.size, cookie)
			got = append(got, n)
			if cookie = more; len(more) == 0 {
				r.want(what, err, x.code)
				break
			}
			r.want(what, err, proto.Success)
		}
		if !slices.Equal(got, x.pages) {
			t.Errorf("%s: pages %v, want %v", what, got, x.pages)
		}
	}

	// Two searches in turns are counted apart.
	_, a, _ := next(c, 3, 2, nil)
	_, b, _ := next(c, 5, 4, nil)
	for limit, cookie := range map[int][]byte{3: a, 5: b} {
		n, _, err := next(c, limit, 2, cookie)
		r.want("in turns", err, proto.SizeLimitExceeded)
		if n != 1 {
			t.Errorf("limit %d: %d entries on the second page", limit, n)
		}
	}

	// A limit that the pages before have used up already.
	_, a, _ = next(c, 9, 4, nil)
	calls := len(r.tenant.LDAPSearches())
	n, _, err := next(c, 3, 4, a)
	r.want("a limit lowered on the way", err, proto.SizeLimitExceeded)
	if n != 0 || len(r.tenant.LDAPSearches()) != calls {
		t.Errorf("%d entries, or the tenant was asked", n)
	}

	// A page whose count is not known is refused, not served without limit:
	// after too many open searches, and after a new bind.
	_, oldest, _ := next(c, 3, 2, nil)
	for range maxPagings {
		if _, _, err := next(c, 3, 2, nil); err != nil {
			t.Fatal(err)
		}
	}
	calls = len(r.tenant.LDAPSearches())
	_, _, err = next(c, 3, 2, oldest)
	r.want("a forgotten search", err, proto.UnwillingToPerform)
	if len(r.tenant.LDAPSearches()) != calls {
		t.Error("the tenant was asked")
	}
	_, cookie, _ := next(c, 3, 2, nil)
	r.want("bind", c.Bind(serviceDN, secretCanary), proto.Success)
	_, _, err = next(c, 3, 2, cookie)
	r.want("after a new bind", err, proto.UnwillingToPerform)
}

// Without a client size limit the agent holds nothing between two pages: a
// page can come from another run of the server.
func TestPagingSurvivesARestart(t *testing.T) {
	r := start(t)
	r.many(5)
	// This tenant only looks at the cursor, to show that the agent needs
	// nothing else between two pages.
	r.tenant.Set(func(b *netauthtest.Behavior) {
		b.LDAPSearch = func(in netauthtest.LDAPSearchBody) netauthtest.LDAPPage {
			at := 0
			if in.Cursor != nil {
				_, _ = fmt.Sscanf(*in.Cursor, "at-%d", &at)
			}
			p := netauthtest.LDAPPage{Status: "done"}
			for i := at; i < 5; i++ {
				if len(p.Entries) == in.Limit {
					p.Status, p.Next = "more", fmt.Sprint("at-", i)
					break
				}
				p.Entries = append(p.Entries, map[string]any{"kind": "user", "uid": fmt.Sprint("p", i), "uuid": "0f8fad5b-d9cb-869f-a165-70867728950e", "cn": "P", "sn": "P"})
			}
			return p
		}
	})
	var got []string
	var cookie []byte
	for range 3 {
		res, err := r.service().Search(page(2, cookie))
		if err != nil {
			t.Fatal(err)
		}
		got, cookie = append(got, dns(res)...), cookieOf(t, res)
		r.halt()
		r.make(nil)
		r.serve()
	}
	if len(got) != 5 || len(cookie) != 0 {
		t.Errorf("%q, cookie %q", got, cookie)
	}
}

// Whatever is wrong with the tenant's answer: no success, no entry, no
// second call, and the connection ends.
func TestTenantFaultsFailClosed(t *testing.T) {
	type behavior = netauthtest.Behavior
	other := netauthtest.FixedKey(netauthtest.InterfaceScalar)
	both := map[string]func(*behavior){
		"wrong key":       func(b *behavior) { b.Key = other },
		"wrong typ":       func(b *behavior) { b.Typ = "sigilen-netauth-decision+jwt" },
		"changed token":   func(b *behavior) { b.EditToken = func(s string) string { return s[:len(s)-4] + "AAAA" } },
		"other request":   func(b *behavior) { b.Edit = func(c map[string]any) { c["req_jti"] = "AAAAAAAAAAAAAAAAAAAAAA" } },
		"other conn":      func(b *behavior) { b.Edit = func(c map[string]any) { c["conn_id"] = c["request_id"] } },
		"other app":       func(b *behavior) { b.Edit = func(c map[string]any) { c["app_id"] = "app-2" } },
		"wire 1.1":        func(b *behavior) { b.Edit = func(c map[string]any) { c["wire"] = "1.1" } },
		"expired":         func(b *behavior) { b.Edit = func(c map[string]any) { c["exp"] = time.Now().Unix() - 60 } },
		"status 401":      func(b *behavior) { b.LDAPStatus = 401 },
		"status 404":      func(b *behavior) { b.LDAPStatus = 404 },
		"status 500":      func(b *behavior) { b.LDAPStatus = 500 },
		"status 503":      func(b *behavior) { b.LDAPStatus = 503 },
		"connection lost": func(b *behavior) { b.LDAPDown = true },
	}
	claims := func(change func(map[string]any)) func(*behavior) {
		return func(b *behavior) {
			b.Edit = func(c map[string]any) {
				if c["decision"] != nil || c["status"] != nil {
					change(c)
				}
			}
		}
	}
	binds := map[string]func(*behavior){
		"Allow":      claims(func(c map[string]any) { c["decision"] = "Allow" }),
		"challenge":  claims(func(c map[string]any) { c["decision"] = "challenge" }),
		"no session": claims(func(c map[string]any) { delete(c, "session") }),
		"other kind": claims(func(c map[string]any) { c["bound"] = map[string]any{"kind": "user", "uid": "alice"} }),
		"400":        func(b *behavior) { b.LDAPStatus = 400 },
	}
	searches := map[string]func(*behavior){
		"entries changed": func(b *behavior) {
			b.EditEntries = func(s string) string { return strings.Replace(s, "Bob", "Eve", 1) }
		},
		"entries dropped": func(b *behavior) { b.EditEntries = func(string) string { return "[]" } },
		"unknown status":  claims(func(c map[string]any) { c["status"] = "ok" }),
		"wrong count":     claims(func(c map[string]any) { c["count"] = 1 }),
	}
	r := start(t)
	run := func(name string, change func(*behavior), search bool) {
		t.Run(name, func(t *testing.T) {
			r.t = t
			c := r.dial()
			if search {
				r.want("bind", c.Bind(serviceDN, secretCanary), proto.Success)
			}
			var saved behavior
			r.tenant.Set(func(b *behavior) { saved = *b; change(b) })
			defer r.tenant.Set(func(b *behavior) { *b = saved })
			seen := len(r.tenant.LDAPBinds()) + len(r.tenant.LDAPSearches())
			if search {
				res, err := c.Search(query(testBase, ldap.ScopeWholeSubtree, "(objectClass=*)"))
				r.want("search", err, proto.Unavailable)
				if n := len(dns(res)); n != 0 {
					t.Errorf("%d entries", n)
				}
			} else {
				r.want("bind", c.Bind(serviceDN, secretCanary), proto.Unavailable)
			}
			if n := len(r.tenant.LDAPBinds()) + len(r.tenant.LDAPSearches()) - seen; n > 1 {
				t.Errorf("%d calls", n)
			}
			r.until("the connection to close", func() bool { return r.rep.open() == 0 })
		})
	}
	for name, change := range both {
		run("bind, "+name, change, false)
		run("search, "+name, change, true)
	}
	for name, change := range binds {
		run("bind, "+name, change, false)
	}
	for name, change := range searches {
		run("search, "+name, change, true)
	}
	r.t = t
}

func TestTenantRefusals(t *testing.T) {
	r := start(t)
	c := r.service()
	answer := func(p netauthtest.LDAPPage, status int) {
		r.tenant.Set(func(b *netauthtest.Behavior) {
			b.LDAPSearch, b.LDAPStatus = func(netauthtest.LDAPSearchBody) netauthtest.LDAPPage { return p }, status
		})
	}
	for name, x := range map[string]struct {
		page   netauthtest.LDAPPage
		status int
		code   proto.ResultCode
	}{
		"not allowed":    {netauthtest.LDAPPage{Status: "not_allowed"}, 0, proto.InsufficientAccessRights},
		"no such object": {netauthtest.LDAPPage{Status: "no_such_object"}, 0, proto.NoSuchObject},
		"admin limit":    {netauthtest.LDAPPage{Status: "admin_limit"}, 0, proto.AdminLimitExceeded},
		"refused":        {netauthtest.LDAPPage{Status: "refused"}, 0, proto.UnwillingToPerform},
		"400":            {netauthtest.LDAPPage{Invalid: true}, 0, proto.UnwillingToPerform},
		"429":            {netauthtest.LDAPPage{}, 429, proto.Busy},
	} {
		answer(x.page, x.status)
		_, err := c.Search(query(testBase, ldap.ScopeWholeSubtree, "(objectClass=*)"))
		r.want(name, err, x.code)
	}
	answer(netauthtest.LDAPPage{}, 429)
	r.want("bind, 429", c.Bind(serviceDN, secretCanary), proto.Busy)
	answer(netauthtest.LDAPPage{}, 0)
	r.want("bind", c.Bind(serviceDN, secretCanary), proto.Success)

	// The session is over: the result, a Notice of Disconnection, the end.
	answer(netauthtest.LDAPPage{Status: "session_ended"}, 0)
	w := r.raw()
	w.send(bindRequest(1, serviceDN, secretCanary))
	w.read(14)
	w.send(searchRequest(2, testBase))
	want := append(proto.SearchDone(2, proto.Unavailable, nil), proto.NoticeOfDisconnection(proto.Unavailable)...)
	if got := w.all(); !bytes.Equal(got, want) {
		t.Errorf("%x, want %x", got, want)
	}
}

// searchRequest is a subtree search for (objectClass=*).
func searchRequest(id int32, base string) []byte {
	b := ber.AppendString(nil, ber.OctetString, base)
	b = ber.AppendInt(ber.AppendInt(b, ber.Enumerated, 2), ber.Enumerated, 0)
	b = ber.AppendInt(ber.AppendInt(b, ber.Integer, 0), ber.Integer, 0)
	b = append(b, 1, 1, 0)
	b = ber.Append(ber.AppendString(b, 0x87, "objectClass"), ber.Sequence, nil)
	return ber.Append(nil, ber.Sequence, ber.Append(ber.AppendInt(nil, ber.Integer, id), 0x63, b))
}

// A group that is too large makes the search fail; it is never cut short.
func TestLargeGroup(t *testing.T) {
	r := start(t)
	r.dir.Change(func() { r.dir.MaxMembers = 1 })
	c := r.service()
	res, err := c.Search(query(groupsDN, ldap.ScopeSingleLevel, "(cn=vpn-users)", "cn", "member"))
	r.want("member", err, proto.AdminLimitExceeded)
	if len(dns(res)) != 0 {
		t.Error("an entry was sent")
	}
	if _, err := c.Search(query(groupsDN, ldap.ScopeSingleLevel, "(cn=vpn-users)", "cn")); err != nil {
		t.Error(err)
	}
}

func TestSessionLife(t *testing.T) {
	r := start(t)
	c, d := r.service(), r.service()
	r.offset.Store(int64(61 * time.Minute))
	r.refresh()
	calls := len(r.tenant.LDAPSearches())
	_, err := c.Search(query(testBase, ldap.ScopeWholeSubtree, "(objectClass=*)"))
	r.want("search after the session's end", err, proto.Unavailable)
	_, err = d.WhoAmI(nil)
	r.want("who am I after the session's end", err, proto.Unavailable)
	r.until("the connections to close", func() bool { return r.rep.open() == 0 })
	if len(r.tenant.LDAPSearches()) != calls {
		t.Error("the tenant was asked")
	}
}

func TestSourceNotListedIsClosedBeforeTLS(t *testing.T) {
	r := start(t)
	app := testApp("app-1", testBase)
	app.SourceAddresses = []string{"192.0.2.1"}
	r.tenant.Set(func(b *netauthtest.Behavior) { b.LDAPApps = []any{app} })
	open := r.service()
	r.refresh()
	c, err := net.Dial("tcp", r.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("%d bytes, %v", n, err)
	}
	r.until("the refusal", func() bool { return r.rep.count("refused:source_not_listed") == 1 })
	if r.rep.count("refused:handshake_failed") != 0 {
		t.Error("the handshake began")
	}
	// A connection that is already open ends with its next request.
	if _, err := open.WhoAmI(nil); err == nil {
		t.Error("the open connection goes on")
	}
	r.until("the connection to close", func() bool { return r.rep.open() == 0 })
}

func TestApplicationChangeEndsItsSessions(t *testing.T) {
	for name, change := range map[string]func(*netauthtest.LDAPApp){
		"disabled":  func(a *netauthtest.LDAPApp) { a.Enabled = false },
		"base":      func(a *netauthtest.LDAPApp) { a.BaseDN = "ou=other,dc=example,dc=com" },
		"mode":      func(a *netauthtest.LDAPApp) { a.UserBind = "none" },
		"pin":       func(a *netauthtest.LDAPApp) { a.ClientCertificate = netauth.CertificateSHA256(nil) },
		"addresses": func(a *netauthtest.LDAPApp) { a.SourceAddresses = []string{"192.0.2.1"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := start(t)
			// Another application keeps the source address listed.
			app := testApp("app-1", testBase)
			change(&app)
			c := r.service()
			r.tenant.Set(func(b *netauthtest.Behavior) {
				b.LDAPApps = []any{app, testApp("app-2", "ou=gitlab,dc=example,dc=com")}
			})
			r.refresh()
			if _, err := c.WhoAmI(nil); err == nil {
				t.Error("the session goes on")
			}
			r.until("the connection to close", func() bool { return r.rep.open() == 0 })
		})
	}
}

func TestListOfApplications(t *testing.T) {
	r := newRig(t, nil)
	const other = "ou=gitlab,dc=example,dc=com"
	disabled := testApp("off", "ou=off,dc=example,dc=com")
	disabled.Enabled = false
	noSource := testApp("nowhere", "ou=nowhere,dc=example,dc=com")
	noSource.SourceAddresses = []string{}
	apps := []any{testApp("app-1", testBase), testApp("app-2", other), disabled, noSource, testApp("upper", "ou=Upper,dc=example"),
		testApp("twin-1", "ou=twin,dc=example,dc=com"), testApp("twin-2", "ou=twin,dc=example,dc=com"), map[string]any{"id": "bad", "note": 1}}
	r.tenant.Set(func(b *netauthtest.Behavior) { b.LDAPApps = apps })
	r.serve()
	want := map[string]string{"off": "disabled", "nowhere": "no_source_address", "upper": "invalid", "twin-1": "invalid", "twin-2": "invalid", "bad": "invalid"}
	r.rep.mu.Lock()
	if r.rep.served != 2 || r.rep.invalid != 4 || fmt.Sprint(r.rep.notServed) != fmt.Sprint(want) {
		t.Errorf("served %d, invalid %d, not served %v", r.rep.served, r.rep.invalid, r.rep.notServed)
	}
	r.rep.mu.Unlock()
	r.refresh()
	configs := r.tenant.LDAPConfigs()
	last := configs[len(configs)-1].LDAP
	if fmt.Sprint(last.NotServed) != fmt.Sprint(want) || !*last.Listening || string(last.NotAfter) == "null" {
		t.Errorf("reported to the tenant: %+v", last)
	}
	// Two applications on one address are told apart by the DN, and each
	// connection sees only its own tree.
	c := r.bound("cn=service,"+other, secretCanary)
	binds := r.tenant.LDAPBinds()
	if binds[len(binds)-1].AppID != "app-2" {
		t.Error("the wrong application")
	}
	_, err := c.Search(query(testBase, ldap.ScopeWholeSubtree, "(objectClass=*)"))
	r.want("another application's tree", err, proto.NoSuchObject)
	r.want("a disabled application", c.Bind("cn=service,ou=off,dc=example,dc=com", secretCanary), proto.InvalidCredentials)
	r.want("an ambiguous base", c.Bind("cn=service,ou=twin,dc=example,dc=com", secretCanary), proto.InvalidCredentials)
}

func TestNoFreshListServesNothing(t *testing.T) {
	r := newRig(t, nil)
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Status = 503 })
	r.run()
	r.until("the first refresh", func() bool {
		return strings.Contains(r.logs.String(), `"event":"ldap_applications_failed","error_kind":"tenant_error"`)
	})
	if _, err := r.dialWith(r.tls()); err == nil {
		t.Error("a connection without a list")
	}
	if r.rep.count("refused:no_application_list") == 0 {
		t.Error("not counted")
	}
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Status = 0 })
	r.srv.RefreshSoon()
	r.until("the list", func() bool { ok, _ := r.srv.ListState(); return ok })
	c := r.service()
	// The list stays in force for ten minutes without the tenant.
	r.tenant.Set(func(b *netauthtest.Behavior) { b.Status = 503 })
	r.offset.Store(int64(9 * time.Minute))
	if _, err := c.WhoAmI(nil); err != nil {
		t.Error(err)
	}
	r.offset.Store(int64(11 * time.Minute))
	if _, err := c.WhoAmI(nil); err == nil {
		t.Error("a stale list serves an open connection")
	}
	if _, err := r.dialWith(r.tls()); err == nil {
		t.Error("a stale list serves a new connection")
	}
	if r.rep.count("refused:stale_application_list") == 0 {
		t.Error("not counted")
	}
}

func TestClientCertificatePin(t *testing.T) {
	r := newRig(t, nil)
	pair := func() tls.Certificate {
		cert, key, err := MakeCertificate("application.example.test", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		c, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	right, wrong := pair(), pair()
	pin := netauth.CertificateSHA256(right.Certificate[0])
	app := testApp("app-1", testBase)
	app.ClientCertificate = pin
	r.tenant.Set(func(b *netauthtest.Behavior) {
		b.LDAPApps = []any{app, testApp("app-2", "ou=gitlab,dc=example,dc=com")}
	})
	r.serve()
	try := func(name string, code proto.ResultCode, certs ...tls.Certificate) {
		t.Helper()
		config := r.tls()
		config.Certificates = certs
		c, err := r.dialWith(config)
		if err != nil {
			t.Fatal(err)
		}
		r.want(name, c.Bind(name, secretCanary), code)
	}
	try(serviceDN, proto.InvalidCredentials)
	try(serviceDN, proto.InvalidCredentials, wrong)
	if len(r.tenant.LDAPBinds()) != 0 {
		t.Error("the tenant was asked")
	}
	try(serviceDN, proto.Success, right)
	if got := r.tenant.LDAPBinds()[0].ClientCertificate; got == nil || *got != pin {
		t.Error("the tenant did not get the fingerprint")
	}
	// The tenant learns of a certificate that no application asked for.
	try("cn=service,ou=gitlab,dc=example,dc=com", proto.Success, wrong)
	if got := r.tenant.LDAPBinds()[1].ClientCertificate; got == nil || *got != netauth.CertificateSHA256(wrong.Certificate[0]) {
		t.Error("the tenant did not get the fingerprint")
	}
	// A client that shows a certificate it has no key for fails the
	// handshake.
	stolen := tls.Certificate{Certificate: right.Certificate, PrivateKey: wrong.PrivateKey}
	config := r.tls()
	config.Certificates = []tls.Certificate{stolen}
	if c, err := r.dialWith(config); err == nil {
		if err := c.Bind(serviceDN, secretCanary); err == nil {
			t.Error("a certificate without its key was accepted")
		}
	}
}

func TestConnectionLimits(t *testing.T) {
	r := newRig(t, func(o *Options) { o.MaxConnections = 40 })
	r.serve()
	var open []net.Conn
	dial := func() net.Conn {
		t.Helper()
		c, err := tls.Dial("tcp", r.addr(), r.tls())
		if err != nil {
			return nil
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	for range maxPerSource {
		c := dial()
		if c == nil {
			t.Fatal("refused too early")
		}
		open = append(open, c)
	}
	if dial() != nil {
		t.Error("one source has too many connections")
	}
	if r.rep.count("refused:too_many_connections") != 1 {
		t.Error("not counted")
	}
	_ = open[0].Close()
	r.until("a free place", func() bool { return r.rep.open() < maxPerSource })
	if dial() == nil {
		t.Error("the place was not given back")
	}

	r = newRig(t, func(o *Options) { o.MaxConnections = 2 })
	r.serve()
	if dial() == nil || dial() == nil || dial() != nil {
		t.Error("the total is not kept")
	}
}

func TestTimeouts(t *testing.T) {
	r := newRig(t, nil)
	r.srv.timeouts = timeouts{handshake: 200 * time.Millisecond, unbound: time.Minute, idle: 300 * time.Millisecond, message: 200 * time.Millisecond, write: time.Second, search: time.Second}
	r.serve()
	c, err := net.Dial("tcp", r.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r.until("the handshake to time out", func() bool { return r.rep.count("refused:handshake_failed") == 1 })
	if got := r.raw().all(); len(got) != 0 {
		t.Errorf("an idle connection got %x", got)
	}
	// A message that has begun must be complete soon, however slowly its
	// bytes drip in.
	w := r.raw()
	begin := time.Now()
	for _, b := range bindRequest(1, serviceDN, secretCanary) {
		if _, err := w.Write([]byte{b}); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.until("the slow client to be cut off", func() bool { return r.rep.open() == 0 })
	if time.Since(begin) > 5*time.Second || len(r.tenant.LDAPBinds()) != 0 {
		t.Error("a slow message was accepted")
	}
}

// Without a successful bind a connection ends soon, whatever it sends, so that
// it cannot hold a place for the idle time. A bound one stays.
func TestUnboundConnectionsEndSoon(t *testing.T) {
	if d := defaultTimeouts; d.unbound != 30*time.Second || d.idle != 30*time.Minute {
		t.Errorf("unbound %s, idle %s", d.unbound, d.idle)
	}
	r := newRig(t, nil)
	const unbound = 500 * time.Millisecond
	r.srv.timeouts.unbound = unbound
	r.serve()
	bound, rebound := r.service(), r.service()
	begin := time.Now()
	silent, busy := r.raw(), r.dial()
	if got := silent.all(); len(got) != 0 {
		t.Errorf("a silent connection got %x", got)
	}
	// Neither the root DSE nor a wrong bind buys time.
	r.until("the busy connection to end", func() bool {
		_, _ = busy.Search(query("", ldap.ScopeBaseObject, "(objectClass=*)"))
		if busy.Bind("uid=x", "wrong") == nil {
			t.Error("a wrong bind succeeded")
		}
		return r.rep.open() == 2
	})
	if d := time.Since(begin); d < unbound || d > 8*time.Second {
		t.Errorf("ended after %s", d)
	}
	for _, c := range []*ldap.Conn{bound, rebound} {
		if _, err := c.WhoAmI(nil); err != nil {
			t.Fatal("a bound connection ended:", err)
		}
	}
	// A failed bind drops the session, and the short time begins.
	r.want("rebind", rebound.Bind("uid=x", "wrong"), proto.InvalidCredentials)
	r.want("bind in time", rebound.Bind(serviceDN, secretCanary), proto.Success)
	r.want("rebind", rebound.Bind("uid=x", "wrong"), proto.InvalidCredentials)
	r.until("the connection that lost its session to end", func() bool { return r.rep.open() == 1 })
	if _, err := bound.WhoAmI(nil); err != nil {
		t.Error("the bound connection ended:", err)
	}
}

// corrupting is a connection that can put a broken TLS record before what the
// client reads next.
type corrupting struct {
	net.Conn
	broken atomic.Bool
}

func (c *corrupting) Read(b []byte) (int, error) {
	if c.broken.Load() {
		return copy(b, append([]byte{23, 3, 3, 0, 32}, make([]byte, 32)...)), nil
	}
	return c.Conn.Read(b)
}

// A client that refuses with an alert after the handshake is counted; one
// that only closes cannot be told from a client without a request.
func TestAlertAfterTheHandshakeIsCounted(t *testing.T) {
	r := start(t)
	_ = r.raw().Close()
	r.until("the connection to close", func() bool { return r.rep.open() == 0 })
	if n := r.rep.count("refused:handshake_failed"); n != 0 {
		t.Fatalf("a plain close was counted %d times", n)
	}
	tcp, err := net.Dial("tcp", r.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	wire := &corrupting{Conn: tcp}
	config := r.tls()
	config.MaxVersion = tls.VersionTLS12 // no session tickets after the handshake
	c := tls.Client(wire, config)
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	wire.broken.Store(true)
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the broken record was read")
	}
	r.until("the alert to be counted", func() bool { return r.rep.count("refused:handshake_failed") == 1 })
}

// With the defaults one application cannot use up what the tenant takes from
// the connector in a minute, not even with the burst of an idle one.
func TestDefaultRateLeavesTheConnectorRoom(t *testing.T) {
	gate, at, n := listener.NewRateGate(DefaultRatePerMinute), time.Now(), 0
	for range 60_000 {
		if gate.Allow("app-1", at) {
			n++
		}
		at = at.Add(time.Millisecond)
	}
	if n < 200 || n > 450 {
		t.Errorf("%d calls in a minute; the connector has 600 binds", n)
	}
}

func TestRateGate(t *testing.T) {
	r := newRig(t, func(o *Options) { o.RatePerMinute = 3 })
	r.serve()
	c := r.service()
	for range 2 {
		if _, err := c.Search(query(testBase, ldap.ScopeBaseObject, "(objectClass=*)")); err != nil {
			t.Fatal(err)
		}
	}
	_, err := c.Search(query(testBase, ldap.ScopeBaseObject, "(objectClass=*)"))
	r.want("search", err, proto.Busy)
	r.want("bind", c.Bind(serviceDN, secretCanary), proto.Busy)
	if len(r.tenant.LDAPSearches())+len(r.tenant.LDAPBinds()) != 3 {
		t.Error("the gate did not hold")
	}
}

// A page refused by a rate limit can be asked for again, and the size limit
// still counts the pages before it.
func TestBusyPageCanBeAskedAgain(t *testing.T) {
	r := newRig(t, func(o *Options) { o.RatePerMinute = 2 })
	r.serve()
	r.many(9)
	c := r.service()
	next := func(cookie []byte) (*ldap.SearchResult, error) {
		q := page(2, cookie)
		q.SizeLimit = 3
		return c.Search(q)
	}
	res, err := next(nil)
	if err != nil {
		t.Fatal(err)
	}
	cookie := cookieOf(t, res)
	for range 2 {
		_, err = next(cookie)
		r.want("above the agent's limit", err, proto.Busy)
	}
	r.offset.Store(int64(61 * time.Second))
	r.tenant.Set(func(b *netauthtest.Behavior) { b.LDAPStatus = 429 })
	_, err = next(cookie)
	r.want("above the tenant's limit", err, proto.Busy)
	r.tenant.Set(func(b *netauthtest.Behavior) { b.LDAPStatus = 0 })
	res, err = next(cookie)
	r.want("again", err, proto.SizeLimitExceeded)
	if len(dns(res)) != 1 {
		t.Errorf("%d entries", len(dns(res)))
	}
}

func TestTLSVersions(t *testing.T) {
	r := start(t)
	for version, ok := range map[uint16]bool{tls.VersionTLS10: false, tls.VersionTLS11: false, tls.VersionTLS12: true, tls.VersionTLS13: true} {
		config := r.tls()
		config.MinVersion, config.MaxVersion = version, version
		if c, err := r.dialWith(config); (err == nil) != ok {
			t.Errorf("%s: %v", tls.VersionName(version), err)
		} else if ok {
			r.want("bind", c.Bind(serviceDN, secretCanary), proto.Success)
		}
	}
	config := r.srv.certs.tlsConfig()
	if config.CipherSuites != nil || config.CurvePreferences != nil || config.MinVersion != tls.VersionTLS12 || config.Certificates != nil {
		t.Error("the TLS configuration is not the library's default with TLS 1.2 as minimum")
	}
}

func TestCertificateReload(t *testing.T) {
	r := start(t)
	open := r.service()
	r.newCertificate(time.Now())
	r.recheck()
	r.service() // trusts only the new certificate
	if _, err := open.WhoAmI(nil); err != nil {
		t.Error("the swap ended an open connection:", err)
	}
	good := r.roots.Load()
	keepsServing := func(why string) {
		t.Helper()
		r.recheck()
		if got := r.rep.certificate(); got != why {
			t.Errorf("reported %q, want %q", got, why)
		}
		r.roots.Store(good)
		r.service()
	}
	cert, _ := os.ReadFile(r.files.CertificateFile)
	key, _ := os.ReadFile(r.files.KeyFile)
	restore := func() { r.write(r.files.CertificateFile, cert); r.write(r.files.KeyFile, key) }

	r.write(r.files.KeyFile, []byte("nonsense"))
	keepsServing(CertificateMismatch)
	restore()
	_, otherKey, _ := MakeCertificate(hostName, time.Now())
	r.write(r.files.KeyFile, otherKey)
	keepsServing(CertificateMismatch)
	restore()
	_ = os.Remove(r.files.CertificateFile)
	keepsServing(CertificateUnreadable)
	restore()
	_ = os.Remove(r.files.KeyFile)
	keepsServing(CertificateKeyError)
	r.newCertificate(time.Now().Add(-TrialCertificateLife - time.Hour))
	keepsServing(CertificateExpired)
	r.newCertificate(time.Now().Add(time.Hour))
	keepsServing(CertificateNotYetValid)
	restore()
	keepsServing("")
	if !strings.Contains(r.logs.String(), `"event":"ldap_certificate_reload_failed","error_kind":"certificate_expired"`) {
		t.Error("not logged")
	}
}

func TestCertificateExpiryStopsTheListener(t *testing.T) {
	r := start(t)
	open := r.raw()
	open.send(bindRequest(1, serviceDN, secretCanary))
	open.read(14)
	r.offset.Store(int64(TrialCertificateLife + time.Hour))
	r.recheck()
	if got := open.all(); !bytes.Equal(got, proto.NoticeOfDisconnection(proto.Unavailable)) {
		t.Errorf("the open connection got %x", got)
	}
	if c, err := net.Dial("tcp", r.addr()); err == nil {
		_ = c.Close()
		t.Error("the port is still open")
	}
	if r.rep.count("listening:false") != 1 || r.srv.listening.Load() {
		t.Error("not reported")
	}
	r.refresh()
	if configs := r.tenant.LDAPConfigs(); *configs[len(configs)-1].LDAP.Listening {
		t.Error("the tenant was told that the listener is open")
	}
	r.newCertificate(r.now())
	r.recheck()
	config := r.tls()
	config.Time = r.now
	if _, err := r.dialWith(config); err != nil {
		t.Error("the listener did not open again:", err)
	}
}

func TestStartWithBadCertificate(t *testing.T) {
	r := newRig(t, nil)
	r.newCertificate(time.Now().Add(-TrialCertificateLife - time.Hour))
	r.run()
	if r.srv.listening.Load() || r.rep.certificate() != CertificateExpired {
		t.Error("an expired certificate is served")
	}
	r.newCertificate(time.Now())
	r.recheck()
	if !r.srv.listening.Load() {
		t.Error("the listener did not open")
	}

	r = newRig(t, nil)
	_ = os.Remove(r.files.KeyFile)
	if err := r.srv.Open(context.Background()); err == nil {
		t.Error("no key file")
	}
	busy := newRig(t, nil)
	other := start(t)
	busy.make(func(o *Options) { o.Addr = other.srv.Addr() })
	if err := busy.srv.Open(context.Background()); err == nil {
		t.Error("the port is taken")
	}
}

// A request in progress is answered when the agent stops, and an idle
// connection is told.
func TestStop(t *testing.T) {
	r := start(t)
	idle := r.raw()
	idle.send(bindRequest(1, serviceDN, secretCanary))
	idle.read(14)
	hold := make(chan struct{})
	r.tenant.Set(func(b *netauthtest.Behavior) { b.LDAPHold = hold })
	busy := r.raw()
	busy.send(bindRequest(1, serviceDN, secretCanary))
	r.until("the bind to reach the tenant", func() bool { return len(r.tenant.LDAPBinds()) == 2 })
	go func() { time.Sleep(200 * time.Millisecond); close(hold) }()
	r.halt()
	notice := proto.NoticeOfDisconnection(proto.Unavailable)
	if got := idle.all(); !bytes.Equal(got, notice) {
		t.Errorf("idle: %x", got)
	}
	if got := busy.all(); !bytes.Equal(got, append(proto.Result(1, proto.OpBind, proto.Success), notice...)) {
		t.Errorf("busy: %x", got)
	}
}

type panicTenant struct{ Tenant }

func (panicTenant) LDAPBind(context.Context, netauth.LDAPBindRequest) (*netauth.LDAPBound, error) {
	panic("canary in a panic")
}

func TestPanicEndsOnlyItsConnection(t *testing.T) {
	r := newRig(t, nil)
	r.make(func(o *Options) { o.Tenant = panicTenant{r.client} })
	r.serve()
	c := r.dial()
	if err := c.Bind(serviceDN, secretCanary); err == nil {
		t.Error("a bind succeeded")
	}
	r.until("the event", func() bool {
		return strings.Contains(r.logs.String(), `"event":"ldap_connection_failed","error_kind":"panic"`)
	})
	if _, err := r.dial().Search(query("", ldap.ScopeBaseObject, "(objectClass=*)")); err != nil {
		t.Error("the server stopped:", err)
	}
}

func TestRefusalsAreLoggedOnceAMinute(t *testing.T) {
	r := newRig(t, nil)
	for range 5 {
		r.srv.refused(refusedSource)
	}
	if n := strings.Count(r.logs.String(), "ldap_connection_refused"); n != 1 {
		t.Errorf("%d lines", n)
	}
	r.offset.Store(int64(2 * time.Minute))
	r.srv.refused(refusedSource)
	if !strings.Contains(r.logs.String(), `"reason":"source_not_listed","count":5`) {
		t.Error("the count is not logged")
	}
}

func TestMakeCertificate(t *testing.T) {
	at := time.Now()
	certPEM, keyPEM, err := MakeCertificate("LDAP.example.test", at)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicKeyAlgorithm != x509.ECDSA || c.SignatureAlgorithm != x509.ECDSAWithSHA256 || c.IsCA || !slices.Equal(c.DNSNames, []string{hostName}) ||
		c.NotAfter.Sub(at).Round(time.Hour) != 90*24*time.Hour || c.SerialNumber.BitLen() < 64 {
		t.Errorf("%+v", c)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, DNSName: hostName}); err != nil {
		t.Error(err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", "a b", "*.example.com", "-a.example", "a..b", "a/b", strings.Repeat("a", 64)} {
		if _, _, err := MakeCertificate(bad, at); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestConfig(t *testing.T) {
	const good = `{"bind_address":"10.0.5.20","issuer":"https://login.example.com","connector_id":"c1","tls":{"certificate_file":"a","key_file":"b"}`
	c, err := ParseConfig([]byte(good + "}"))
	if err != nil || c.Addr().String() != "10.0.5.20:636" || c.MaxConnections != 256 || c.RatePerMinute != 200 {
		t.Fatalf("%+v, %v", c, err)
	}
	for _, more := range []string{`,"port":65536`, `,"max_connections":257`, `,"rate_per_minute":6001`, `,"rate_per_minute":-1`, `,"ciphers":[]`, `,"tls":{"key_file":""}`,
		`,"bind_address":"0.0.0.0"`, `,"bind_address":""`, `,"bind_address":"localhost"`, `,"bind_address":"224.0.0.1"`, `,"issuer":"http://login.example.com"`, `,"connector_id":"a b"`, `}{"a":1`} {
		if _, err := ParseConfig([]byte(good + more + "}")); err == nil {
			t.Errorf("%s was accepted", more)
		}
	}
	if _, err := ParseConfig([]byte(good + `,"bind_address":"::","allow_all_interfaces":true}`)); err != nil {
		t.Error(err)
	}
}
