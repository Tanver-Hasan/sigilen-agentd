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
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/ifkey"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/status"
)

func radiusCmd(t *testing.T, args ...string) (out string, code int, msg string) {
	t.Helper()
	var b bytes.Buffer
	var err error
	stderr := captureStderr(t, func() { err = cmdRadius(args, &b) })
	var exit *exitError
	switch {
	case errors.As(err, &exit):
		return b.String(), exit.code, exit.msg + stderr
	case err != nil:
		return b.String(), 1, err.Error() + stderr
	}
	return b.String(), 0, stderr
}

func field(t *testing.T, out, name string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, name+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("no %q in %q", name, out)
	return ""
}

func TestRadiusClientCommands(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	out, code, _ := radiusCmd(t, "client", "add", "dev-1", "--state", state)
	secret, fp := field(t, out, "shared secret"), field(t, out, "fingerprint")
	if code != 0 || len(secret) != 43 || len(fp) != 43 || secret == fp {
		t.Fatalf("add: %d %q", code, out)
	}
	if out, code, msg := radiusCmd(t, "client", "add", "--state", state, "dev-1"); code == 0 || out != "" || !strings.Contains(msg, "--rotate") {
		t.Fatalf("second add: %d %q %q", code, out, msg)
	}
	for _, args := range [][]string{{"client", "list", "--state", state}, {"client", "list", "--state", state, "--json"}} {
		out, code, _ := radiusCmd(t, args...)
		if code != 0 || !strings.Contains(out, "dev-1") || !strings.Contains(out, fp) || strings.Contains(out, secret) {
			t.Fatalf("%v: %d %q", args, code, out)
		}
	}
	out, code, _ = radiusCmd(t, "client", "add", "--state", state, "--rotate", "dev-1")
	if code != 0 || field(t, out, "shared secret") == secret {
		t.Fatalf("rotate: %d", code)
	}
	if out, code, _ := radiusCmd(t, "client", "remove", "dev-1", "--state", state); code != 0 {
		t.Fatalf("remove: %q", out)
	}
	if out, _, _ := radiusCmd(t, "client", "list", "--state", state); !strings.Contains(out, "no shared secrets") {
		t.Fatalf("list: %q", out)
	}
	for _, bad := range [][]string{{}, {"client"}, {"client", "show"}, {"key"}, {"client", "add", "--state", state},
		{"client", "add", "a", "b", "--state", state}, {"client", "add", "../x", "--state", state}, {"client", "remove", "dev-1", "--state", state}, {"test"}} {
		if _, code, _ := radiusCmd(t, bad...); code == 0 {
			t.Errorf("%v succeeded", bad)
		}
	}
}

func TestRadiusKeyCommands(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	// A stray argument stops flag parsing, so a later --state would be ignored and the default folder used.
	for _, args := range [][]string{
		{"key", "rotate", "stray", "--state", state},
		{"key", "show", "stray", "--state", state},
		{"client", "list", "stray", "--state", state},
	} {
		if _, code, msg := radiusCmd(t, args...); code != 2 || !strings.Contains(msg, "takes no arguments") {
			t.Fatalf("%v: %d %q", args, code, msg)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(state), ifkey.FileName)); !os.IsNotExist(err) {
		t.Fatalf("a refused command made a key: %v", err)
	}
	if _, code, msg := radiusCmd(t, "key", "show", "--state", state); code == 0 || !strings.Contains(msg, "no interface key yet") {
		t.Fatalf("show without a key: %d %q", code, msg)
	}
	if out, code, _ := radiusCmd(t, "key", "rotate", "--state", state); code != 0 || !strings.Contains(out, "interface key, current") {
		t.Fatalf("rotate: %q", out)
	}
	if _, code, _ := radiusCmd(t, "key", "rotate", "--state", state); code != 0 {
		t.Fatal("second rotate")
	}
	out, _, _ := radiusCmd(t, "key", "show", "--state", state, "--json")
	var doc struct {
		Keys []heartbeat.InterfaceKey `json:"interface_keys"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Keys) != 2 || doc.Keys[0].JWK.Crv != "P-256" {
		t.Fatalf("show: %v %q", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(state), ifkey.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var file any
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `"d"`) {
		t.Fatal("show printed a private member")
	}
}

// freeUDPPort returns a port that was free a moment ago.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return int(netip.MustParseAddrPort(c.LocalAddr().String()).Port())
}

// The whole path: client add, the running interface, its key confirmed by a
// heartbeat, and radius test through the real listener.
func TestRadiusInterfaceEndToEnd(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	tenant := netauthtest.New(t, "conn_1")
	tenant.Set(func(b *netauthtest.Behavior) {
		b.Decide = func(in netauthtest.Body) map[string]any {
			switch {
			case in.State != nil && in.Password == "123456":
				return map[string]any{"decision": "allow"}
			case in.State == nil && in.Password == "canary-password":
				return map[string]any{"decision": "challenge", "challenge": map[string]any{"state": "s1", "prompt": "totp_code"}}
			}
			return map[string]any{"decision": "deny", "reply": "denied"}
		}
	})
	out, _, _ := radiusCmd(t, "client", "add", "dev-1", "--state", state)
	tenant.Set(func(b *netauthtest.Behavior) {
		b.Devices = []netauthtest.Device{{ID: "dev-1", Name: "VPN", SecretFingerprint: field(t, out, "fingerprint"),
			SourceAddresses: []string{"127.0.0.1"}, MFAMode: "challenge_totp", Enabled: true}}
	})
	cfgPath := filepath.Join(dir, "radius.json")
	raw, err := json.Marshal(map[string]any{"bind_address": "127.0.0.1", "port": freeUDPPort(t), "issuer": tenant.Issuer, "connector_id": "conn_1",
		"returned_attributes": map[string]any{"vlan": true, "vendor_ids": []int{12356, 9}}})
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
	if _, err := startRadius(context.Background(), cfgPath, dir, "conn_2", login, reg); err == nil || !strings.Contains(err.Error(), "connector_id") {
		t.Fatalf("another connector's config: %v", err)
	}
	r, err := startRadius(context.Background(), cfgPath, dir, "conn_1", login, reg)
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			r.stop()
		}
	}()
	if _, err := startRadius(context.Background(), cfgPath, dir, "conn_1", login, status.New(status.Config{})); err == nil {
		t.Fatal("a second listener on the same address started")
	}

	// The tenant learns the key from the heartbeat; its answer starts the
	// first refresh that can succeed.
	keys := login.heartbeatKeys()
	if len(keys) != 1 || keys[0].JWK.Kty != "EC" || len(keys[0].CreatedAt) != len("2026-12-23T10:00:00Z") {
		t.Fatalf("interface_keys: %+v", keys)
	}
	if snap := reg.Snapshot(); snap.Radius.Serving {
		t.Fatal("serving before the tenant knows the key")
	}
	pub, err := login.ring.Current().ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	tenant.Trust(pub)
	login.hook()([]string{keys[0].KID}, heartbeat.KeysResultStored)
	for end := time.Now().Add(10 * time.Second); !reg.Snapshot().Radius.Serving; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not serving: %v", tenant.Failures())
		}
	}

	const totpMessage = "message: Enter the code from your authenticator app\n"
	stdin := func(s string) { stdinReader = strings.NewReader(s) }
	orig := stdinReader
	defer func() { stdinReader = orig }()
	test := []string{"test", "--state", state, "--radius-config", cfgPath, "--device", "dev-1", "--user", "alice", "--password-file", "-"}

	stdin("canary-password\n123456\n")
	if out, code, msg := radiusCmd(t, append(test, "--code-file", "-")...); code != 0 || out != "outcome: access_challenge\n"+totpMessage+"outcome: access_accept\n" || strings.Contains(msg, "canary") {
		t.Fatalf("accept: %d %q %q", code, out, msg)
	}
	stdin("canary-password\n")
	if out, code, msg := radiusCmd(t, test...); code != 1 || out != "outcome: access_challenge\n"+totpMessage || !strings.Contains(msg, "--code-file") {
		t.Fatalf("challenge: %d %q %q", code, out, msg)
	}
	stdin("wrong\n")
	if out, code, _ := radiusCmd(t, test...); code != 1 || out != "outcome: access_reject\n" {
		t.Fatalf("reject: %d %q", code, out)
	}

	// Each request is counted just after its answer is sent.
	counted := func() bool {
		n := reg.Snapshot().Radius.Requests.ByResult
		return n["allow"]+n["challenge"]+n["deny"] == 4
	}
	for end := time.Now().Add(5 * time.Second); !counted() && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	snap := reg.Snapshot()
	var text bytes.Buffer
	writeStatusText(&text, &snap, time.Now())
	for _, want := range []string{"radius        ok ", "1 of 1 listed device(s) served", "allow 1, challenge 2, deny 1", "dropped: none", "kid " + keys[0].KID,
		"radius grant  -           the tenant may return VLAN: yes, Service-Type: no, vendor attributes: 9 12356"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, text.String())
		}
	}

	// A push approval: each challenge is answered with the next line, which
	// may be empty; without a further line the test stops.
	push := &netauthtest.Push{Username: "alice", Password: "canary-password", Number: "482913"}
	decide := push.Decide
	tenant.Set(func(b *netauthtest.Behavior) {
		b.Decide = func(in netauthtest.Body) map[string]any {
			if in.State != nil && in.Password == "" {
				push.Approve()
			}
			return decide(in)
		}
	})
	const number, waiting = "message: Open the Sigilen app on your phone and enter 482913 there. Then type ok here.\n", "message: Not approved yet. Enter 482913 in the Sigilen app, then type ok here.\n"
	challenge := "outcome: access_challenge\n"
	stdin("canary-password\nok\n\n")
	if out, code, msg := radiusCmd(t, append(test, "--code-file", "-")...); code != 0 || out != challenge+number+challenge+waiting+"outcome: access_accept\n" {
		t.Fatalf("push: %d %q %q", code, out, msg)
	}
	stdin("canary-password\nok\n")
	if out, code, msg := radiusCmd(t, append(test, "--code-file", "-")...); code != 1 || out != challenge+number+challenge+waiting || !strings.Contains(msg, "not answered") {
		t.Fatalf("push, no line left: %d %q %q", code, out, msg)
	}
	once := filepath.Join(dir, "answer")
	if err := os.WriteFile(once, []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin("canary-password\n")
	if out, code, _ := radiusCmd(t, append(test, "--code-file", once)...); code != 1 || out != challenge+number+challenge+waiting {
		t.Fatalf("push, a file answers once: %d %q", code, out)
	}

	r.stop()
	stopped = true
	snap = reg.Snapshot()
	text.Reset()
	writeStatusText(&text, &snap, time.Now())
	if !strings.Contains(text.String(), "radius        not serving") {
		t.Errorf("after the stop:\n%s", text.String())
	}
}

func TestRadiusStatusLines(t *testing.T) {
	reg := status.New(status.Config{Version: "1.0.0"})
	reg.EnableRadius("192.0.2.1:1812", status.RadiusPermits{}, func() (bool, time.Time) { return false, time.Time{} })
	reg.RadiusListening(true)
	reg.RadiusDevices(2, 0, 0, map[string]string{"dev-1": "fingerprint_mismatch", "dev-2": "disabled"}, "wire_mismatch")
	snap := reg.Snapshot()
	var text bytes.Buffer
	writeStatusText(&text, &snap, time.Now())
	for _, want := range []string{
		"last refresh failed (wire_mismatch): the tenant does not know this agent's wire format",
		"radius device attention   dev-1 is not served (fingerprint_mismatch)",
		"radius device -           dev-2 is not served (disabled)",
		"VLAN: no, Service-Type: no, vendor attributes: none",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, text.String())
		}
	}
}

func TestConfigShowRadius(t *testing.T) {
	path := filepath.Join(t.TempDir(), "radius.json")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"show", "--radius-config", path, "--state", filepath.Join(t.TempDir(), "s.json")}
	write(`{"bind_address":"192.0.2.10","issuer":"https://tenant.example","connector_id":"conn_1","returned_attributes":{"service_type":true}}`)
	var out bytes.Buffer
	if err := cmdConfig(args, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.0.2.10:1812", "VLAN: no, Service-Type: yes, vendor attributes: none", "none (bridge off)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("lacks %q: %s", want, out.String())
		}
	}
	write(`{"bind_address":"192.0.2.10","issuer":"https://tenant.example","connector_id":"conn_1","returned_attributes":{"vendor_ids":[311]}}`)
	if err := cmdConfig(args, &out); err == nil || !strings.Contains(err.Error(), "311") {
		t.Errorf("vendor 311: %v", err)
	}
}
