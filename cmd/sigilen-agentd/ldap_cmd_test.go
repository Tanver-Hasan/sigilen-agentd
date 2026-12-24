package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/status"
)

func ldapCmd(t *testing.T, args ...string) (out string, code int, msg string) {
	t.Helper()
	var b bytes.Buffer
	var err error
	stderr := captureStderr(t, func() { err = cmdLDAP(args, &b) })
	var exit *exitError
	switch {
	case errors.As(err, &exit):
		return b.String(), exit.code, stderr + exit.msg
	case err != nil:
		return b.String(), 1, stderr + err.Error()
	}
	return b.String(), 0, stderr
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return int(netip.MustParseAddrPort(ln.Addr().String()).Port())
}

func TestLDAPCertCommands(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	out, code, msg := ldapCmd(t, "cert", "make", "--name", "ldap.example.test", "--state", state)
	if code != 0 || strings.Contains(out, "PRIVATE") {
		t.Fatal(code, out, msg)
	}
	print := field(t, out, "SHA-256")
	if len(print) != 95 {
		t.Errorf("fingerprint %q", print)
	}
	key, err := os.ReadFile(filepath.Join(dir, "ldap.key"))
	if err != nil {
		t.Fatal(err)
	}
	if shown, code, _ := ldapCmd(t, "cert", "show", "--state", state); code != 0 || field(t, shown, "SHA-256") != print || field(t, shown, "valid until") != field(t, out, "valid until") {
		t.Errorf("show: %d %s", code, shown)
	}
	// Neither file is ever replaced, and a failed run leaves no key behind.
	if _, code, msg := ldapCmd(t, "cert", "make", "--name", "ldap.example.test", "--state", state); code == 0 || !strings.Contains(msg, "exists") {
		t.Error("a certificate was replaced", msg)
	}
	other := filepath.Join(dir, "other.key")
	if _, code, _ := ldapCmd(t, "cert", "make", "--name", "ldap.example.test", "--certificate-file", filepath.Join(dir, "ldap.crt"), "--key-file", other); code == 0 {
		t.Error("a certificate was replaced")
	}
	if _, err := os.Stat(other); err == nil {
		t.Error("a key without its certificate was left")
	}
	if _, code, _ := ldapCmd(t, "cert", "make", "--name", "ldap.example.test", "--certificate-file", filepath.Join(dir, "new.crt"), "--key-file", filepath.Join(dir, "ldap.key")); code == 0 {
		t.Error("a key was replaced")
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "ldap.key")); !bytes.Equal(now, key) {
		t.Error("the key changed")
	}
	for _, bad := range [][]string{{}, {"cert"}, {"cert", "rotate"}, {"cert", "make", "--state", state}, {"cert", "make", "--name", "a b", "--state", filepath.Join(dir, "x", "s.json")},
		{"cert", "make", "--name", "a", "--key-file", "x"}, {"test"}, {"cert", "show", "extra"}} {
		if _, code, _ := ldapCmd(t, bad...); code != 2 {
			t.Errorf("%q: exit %d", bad, code)
		}
	}
}

// The whole path: cert make, the running interface, its key confirmed by a
// heartbeat, and ldap test through the real listener.
func TestLDAPInterfaceEndToEnd(t *testing.T) {
	dir := t.TempDir()
	tenant := netauthtest.New(t, "conn_1")
	directory := netauthtest.NewDirectory("canary-secret")
	directory.People = []netauthtest.Person{{UID: "alice", Password: "canary-password", CN: "Alice", SN: "A"}}
	app := netauthtest.LDAPApp{ID: "la_1", BaseDN: "ou=jenkins,dc=example,dc=com", SourceAddresses: []string{"127.0.0.1"}, UserBind: "app_password", Enabled: true}
	off := app
	off.ID, off.BaseDN, off.Enabled = "la_2", "ou=other,dc=example,dc=com", false
	client := []string{"--client-certificate-file", filepath.Join(dir, "client.crt"), "--client-key-file", filepath.Join(dir, "client.key")}
	made, code, msg := ldapCmd(t, "cert", "make", "--name", "application.example.test", "--certificate-file", client[1], "--key-file", client[3])
	if code != 0 {
		t.Fatal(msg)
	}
	pinned := app
	pinned.ID, pinned.BaseDN = "la_3", "ou=pinned,dc=example,dc=com"
	pinned.ClientCertificate = field(t, made, "SHA-256 (base64url, as the Sigilen console writes it)")
	tenant.Set(func(b *netauthtest.Behavior) {
		b.LDAPApps, b.LDAPBind, b.LDAPSearch = []any{app, off, pinned}, directory.Bind, directory.Search
	})
	cfgPath := filepath.Join(dir, "ldap.json")
	raw, err := json.Marshal(map[string]any{"bind_address": "127.0.0.1", "port": freeTCPPort(t), "issuer": tenant.Issuer, "connector_id": "conn_1",
		"tls": map[string]any{"certificate_file": filepath.Join(dir, "a.crt"), "key_file": filepath.Join(dir, "a.key")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reg := status.New(status.Config{Version: "1.0.0"})
	login, err := openInterfaceKeys(dir, reg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := startLDAP(ctx, cfgPath, "conn_1", login, reg); err == nil || !strings.Contains(err.Error(), "certificate file") {
		t.Fatalf("without a certificate: %v", err)
	}
	if _, code, msg := ldapCmd(t, "cert", "make", "--name", "ldap.example.test", "--ldap-config", cfgPath); code != 0 {
		t.Fatal(msg)
	}
	if _, err := startLDAP(ctx, cfgPath, "conn_2", login, reg); err == nil || !strings.Contains(err.Error(), "connector_id") {
		t.Fatalf("another connector's config: %v", err)
	}
	l, err := startLDAP(ctx, cfgPath, "conn_1", login, reg)
	if err != nil {
		t.Fatal(err)
	}
	defer l.stop()
	if reg.Snapshot().LDAP.Serving {
		t.Fatal("serving before the tenant knows the key")
	}
	pub, err := login.ring.Current().ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	tenant.Trust(pub)
	login.hook()([]string{login.heartbeatKeys()[0].KID}, heartbeat.KeysResultStored)
	for end := time.Now().Add(10 * time.Second); !reg.Snapshot().LDAP.Serving; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not serving: %v", tenant.Failures())
		}
	}

	orig := stdinReader
	defer func() { stdinReader = orig }()
	test := func(password, dn string, more ...string) (string, int, string) {
		stdinReader = strings.NewReader(password + "\n")
		return ldapCmd(t, append([]string{"test", "--ldap-config", cfgPath, "--dn", dn, "--password-file", "-"}, more...)...)
	}
	const people = "ou=people,ou=jenkins,dc=example,dc=com"
	for _, x := range [][2]string{{"canary-secret", "CN=service,ou=jenkins,dc=example,dc=com"}, {"canary-password", "uid=ALICE," + people}} {
		if out, code, msg := test(x[0], x[1]); code != 0 || out != "bind: success (0)\nsearch: success (0)\nentries: 1\n" || strings.Contains(msg, "canary") {
			t.Fatalf("%s: %d %q %q", x[1], code, out, msg)
		}
	}
	if out, code, _ := test("wrong", "uid=alice,"+people); code != 1 || out != "bind: invalid_credentials (49)\n" {
		t.Fatalf("wrong password: %d %q", code, out)
	}
	// An application that needs a client certificate.
	const pinnedDN = "cn=service,ou=pinned,dc=example,dc=com"
	if out, code, _ := test("canary-secret", pinnedDN); code != 1 || out != "bind: invalid_credentials (49)\n" {
		t.Errorf("without the client certificate: %d %q", code, out)
	}
	if out, code, msg := test("canary-secret", pinnedDN, client...); code != 0 || !strings.Contains(out, "entries: 1\n") {
		t.Errorf("with the client certificate: %d %q %q", code, out, msg)
	}
	binds := len(tenant.LDAPBinds())
	if _, code, _ := test("canary-secret", pinnedDN, client[:2]...); code != 2 {
		t.Errorf("a client certificate without its key: exit %d", code)
	}
	if _, code, msg := test("canary-secret", pinnedDN, client[0], client[1], client[2], filepath.Join(dir, "a.key")); code != 1 || !strings.Contains(msg, "client certificate: ") {
		t.Errorf("another key: %d %q", code, msg)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(client[3], 0o644); err != nil {
			t.Fatal(err)
		}
		if _, code, msg := test("canary-secret", pinnedDN, client...); code != 1 || !strings.Contains(msg, "client certificate: ") {
			t.Errorf("a key that others can read: %d %q", code, msg)
		}
	}
	if len(tenant.LDAPBinds()) != binds {
		t.Error("the tenant was asked")
	}
	snap := reg.Snapshot()
	text := func() string {
		var b bytes.Buffer
		snap = reg.Snapshot()
		writeStatusText(&b, &snap, time.Now())
		return b.String()
	}
	for _, want := range []string{"ldap          ok ", "2 of 3 listed application(s) served", "ldap app      -           la_2 is not served (disabled)", "(89 days)",
		"binds: invalid_credentials 2, success 3", "ldap key      ok          kid " + login.ring.SigningKID()} {
		if got := text(); !strings.Contains(got, want) {
			t.Errorf("status lacks %q:\n%s", want, got)
		}
	}
	// The listener's certificate must be the one in the file.
	if err := os.Remove(filepath.Join(dir, "a.crt")); err != nil {
		t.Fatal(err)
	}
	if _, code, msg := ldapCmd(t, "cert", "make", "--name", "ldap.example.test", "--certificate-file", filepath.Join(dir, "a.crt"), "--key-file", filepath.Join(dir, "b.key")); code != 0 {
		t.Fatal(msg)
	}
	if out, code, msg := test("canary-secret", "cn=service,ou=jenkins,dc=example,dc=com"); code != 1 || out != "" || !strings.Contains(msg, "certificate") {
		t.Errorf("another certificate: %d %q %q", code, out, msg)
	}
	l.stop()
	if got := text(); !strings.Contains(got, "ldap          not serving") {
		t.Errorf("after the stop:\n%s", got)
	}
}

func TestLDAPStatusLines(t *testing.T) {
	reg := status.New(status.Config{Version: "1.0.0"})
	reg.EnableLDAP("192.0.2.1:636", func() (bool, time.Time) { return false, time.Time{} })
	reg.LDAPListening(true)
	reg.LDAPApplications(2, 0, 1, map[string]string{"la_1": "invalid"}, "wire_mismatch")
	reg.LDAPCertificate(time.Now().Add(49*time.Hour), "key_file_access")
	snap := reg.Snapshot()
	var text bytes.Buffer
	writeStatusText(&text, &snap, time.Now())
	for _, want := range []string{"ldap          refusing", "1 unusable list entries, last refresh failed (wire_mismatch): the tenant does not know this agent's wire format",
		"ldap app      attention   la_1 is not served (invalid)", "ldap cert     attention", "(2 days); the files cannot be used (key_file_access)", "ldap_certificate_expiring"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, text.String())
		}
	}
}

func TestConfigShowLDAP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ldap.json")
	if err := os.WriteFile(path, []byte(`{"bind_address":"192.0.2.10","issuer":"https://tenant.example","connector_id":"conn_1","tls":{"certificate_file":"/c.crt","key_file":"/c.key"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmdConfig([]string{"show", "--ldap-config", path, "--state", filepath.Join(t.TempDir(), "s.json")}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.0.2.10:636", "/c.key", "max_connections 256, rate_per_minute 200"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("lacks %q: %s", want, out.String())
		}
	}
}
