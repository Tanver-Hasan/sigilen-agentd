package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"go/build"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/devicetest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/keystore"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/offline"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof/prooftest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/state"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

// computer runs commands against one state folder and keeps all output.
type computer struct {
	t      *testing.T
	tenant *devicetest.Tenant
	dir    string
	path   string
	ahead  time.Duration // how far this computer's clock moved on
	output bytes.Buffer  // everything printed or logged so far
}

func newComputer(t *testing.T) *computer {
	t.Setenv(envLogLevel, "debug")
	dir := filepath.Join(t.TempDir(), "desktop")
	t.Setenv(state.EnvPath, filepath.Join(dir, "state.json"))
	return &computer{t: t, tenant: devicetest.New(t), dir: dir, path: filepath.Join(dir, "state.json")}
}

func (c *computer) run(stdin string, args ...string) (code int, stdout, stderr string) {
	c.t.Helper()
	var out, errOut bytes.Buffer
	a := &app{in: strings.NewReader(stdin), out: &out, errOut: &errOut, now: func() time.Time { return time.Now().Add(c.ahead) }}
	code = a.run(args)
	c.output.WriteString(out.String() + errOut.String())
	return code, out.String(), errOut.String()
}

func (c *computer) must(stdin string, args ...string) string {
	c.t.Helper()
	code, out, errOut := c.run(stdin, args...)
	if code != 0 {
		c.t.Fatalf("%v: exit %d\n%s%s%v", args, code, out, errOut, c.tenant.Failures())
	}
	return out
}

func (c *computer) enroll() {
	c.t.Helper()
	c.must(devicetest.Code+"\n", "enroll", "--issuer", c.tenant.Issuer, "--code-file", "-", "--display-name", "test computer")
}

func (c *computer) addUser() string {
	c.t.Helper()
	out := c.must(devicetest.Pass+"\n", "user", "add", "--login", devicetest.Login, "--pass-file", "-")
	return strings.TrimSpace(strings.TrimPrefix(out, "registered user key "))
}

func (c *computer) state() *state.State {
	c.t.Helper()
	st, err := state.Load(c.path)
	if err != nil {
		c.t.Fatal(err)
	}
	return st
}

func (c *computer) store() *offline.Store {
	st := c.state()
	return offline.NewStore(c.dir, st.Issuer, st.DeviceID)
}

func (c *computer) keyLabels() []string {
	c.t.Helper()
	ks, err := keystore.Open(keystore.BindingSoftware, keysDir(c.path))
	if err != nil {
		c.t.Fatal(err)
	}
	labels, err := ks.List()
	if err != nil {
		c.t.Fatal(err)
	}
	return labels
}

func contains(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("%q is missing in:\n%s", p, text)
		}
	}
}

func TestEnrollAddUserAndLogin(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	for _, event := range []string{"login", "unlock", "elevation", "remote", "ssh"} {
		out := c.must("", "login", "--user-key", uk, "--event", event)
		contains(t, out, "allow", "no_matching_rule", devicetest.Login, "staff")
	}
	contains(t, c.must("", "heartbeat"), "active", "900 s")
	contains(t, c.must("", "policy", "show"), "verified", "at most 3", uk, devicetest.Login)
	contains(t, c.must("", "status"), c.tenant.Issuer, "dev_1", "software", "active", "900 s", uk, "ok, expires")

	var rep statusReport
	if err := json.Unmarshal([]byte(c.must("", "status", "--json")), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Enrolled || !rep.DeviceKeyOK || rep.OfflinePolicy != "ok" || rep.DeviceState != "active" || !slices.Equal(rep.UserKeys, []string{uk}) {
		t.Fatalf("%+v", rep)
	}
	if f := c.tenant.Failures(); len(f) != 0 {
		t.Fatalf("the tenant refused something: %v", f)
	}

	// Offline: the policy that came with the login allows this person, and
	// the signed entry uploads when the tenant is back.
	st := c.state()
	u := st.User(uk)
	ks, _ := keystore.Open(st.Binding, keysDir(c.path))
	userKey, err := openKey(ks, u.KeyLabel, u.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	log := offline.NewLog(c.dir, st.Issuer, st.DeviceID)
	for i := range 4 {
		d := c.store().Decide(uk, time.Now())
		if d.Allow != (i < 3) {
			t.Fatalf("offline login %d: %+v", i+1, d)
		}
		if !d.Allow {
			if d.Reason != offline.ReasonLimit {
				t.Fatalf("%+v", d)
			}
			break
		}
		if _, err := log.Append(userKey, uk, proof.EventLogin, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	batch, err := log.Batch()
	if err != nil || len(batch) != 3 {
		t.Fatalf("%d %v", len(batch), err)
	}
	s, err := (&app{log: nil}).open(c.path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.dev.UploadOfflineLog(context.Background(), batch)
	if err != nil || res.Accepted != 3 || len(c.tenant.Failures()) != 0 {
		t.Fatalf("%+v %v %v", res, err, c.tenant.Failures())
	}
	if err := log.Accepted(batch, res.Accepted); err != nil {
		t.Fatal(err)
	}

	c.assertOwnerOnly()
	c.assertNoSecrets()
}

// assertOwnerOnly checks every file in the state folder.
func (c *computer) assertOwnerOnly() {
	c.t.Helper()
	n := 0
	err := filepath.WalkDir(c.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		if err := localfile.CheckOwnerOnly(p); err != nil {
			c.t.Error(err)
		}
		return nil
	})
	if err != nil || n < 5 { // state, two keys, policy, log
		c.t.Fatalf("checked %d files: %v", n, err)
	}
}

var jwsPattern = regexp.MustCompile(`[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`)

// assertNoSecrets scans everything the program printed and logged so far.
func (c *computer) assertNoSecrets() {
	c.t.Helper()
	text := c.output.String()
	secrets := c.tenant.Secrets()
	for _, label := range c.keyLabels() {
		raw, err := os.ReadFile(filepath.Join(c.dir, "keys", label+".key"))
		if err != nil {
			c.t.Fatal(err)
		}
		var f struct {
			PrivateKey string `json:"private_key"`
		}
		if err := json.Unmarshal(raw, &f); err != nil || f.PrivateKey == "" {
			c.t.Fatalf("no private key in %s: %v", label, err)
		}
		scalar, err := base64.RawURLEncoding.DecodeString(f.PrivateKey)
		if err != nil {
			c.t.Fatal(err)
		}
		secrets = append(secrets, f.PrivateKey, base64.StdEncoding.EncodeToString(scalar), string(scalar))
	}
	if len(secrets) < 5 {
		c.t.Fatalf("only %d secrets to look for", len(secrets))
	}
	for _, s := range secrets {
		if strings.Contains(text, s) {
			c.t.Errorf("a secret was printed or logged (%d bytes)", len(s))
		}
	}
	if jwsPattern.MatchString(text) {
		c.t.Error("a signed object was printed or logged")
	}
	// The login may be printed for the person at the terminal, never logged.
	logged := 0
	for line := range strings.Lines(text) {
		if !strings.HasPrefix(line, "{\"time\"") {
			continue
		}
		logged++
		if strings.Contains(line, devicetest.Login) || !strings.Contains(line, `"event":"desktop_`) {
			c.t.Errorf("log line: %s", line)
		}
	}
	if logged == 0 {
		c.t.Error("no log lines were captured")
	}
}

func TestRefusedEnrollmentLeavesNothing(t *testing.T) {
	c := newComputer(t)
	code, _, errOut := c.run("WRONG-CODE-0001\n", "enroll", "--issuer", c.tenant.Issuer, "--code-file", "-")
	if code != exitProblem || strings.Contains(errOut, "WRONG-CODE") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	contains(t, errOut, "the enrollment code was not accepted")
	if _, err := os.Stat(c.path); !os.IsNotExist(err) || len(c.keyLabels()) != 0 {
		t.Fatalf("something was left: %v %v", err, c.keyLabels())
	}
	if code, _, _ := c.run("", "status"); code != exitUsage {
		t.Fatalf("status exit %d", code)
	}
	code, out, _ := c.run("", "status", "--json")
	if code != exitUsage || !strings.Contains(out, `"enrolled": false`) {
		t.Fatalf("exit %d: %s", code, out)
	}
	// The code still works for the next try.
	c.enroll()
}

func TestEnrollTwiceIsRefusedBeforeTheCodeIsSent(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	before, n := c.state().DeviceID, len(c.tenant.Requests())
	code, _, errOut := c.run("ANOTHER-CODE\n", "enroll", "--issuer", c.tenant.Issuer, "--code-file", "-")
	if code != exitProblem || !strings.Contains(errOut, "already enrolled") || len(c.tenant.Requests()) != n || c.state().DeviceID != before {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestInsecureIssuerIsRefusedBeforeTheCodeIsRead(t *testing.T) {
	c := newComputer(t)
	code, _, errOut := c.run(devicetest.Code, "enroll", "--issuer", "http://tenant.example", "--code-file", "-")
	if code != exitUsage || !strings.Contains(errOut, "https") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if _, err := os.Stat(c.dir); !os.IsNotExist(err) {
		t.Fatal("the folder was created")
	}
}

func TestRefusedAccessPassKeepsNoKey(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	code, _, errOut := c.run("WRONG-PASS-0001", "user", "add", "--login", devicetest.Login, "--pass-file", "-")
	if code != exitProblem || !strings.Contains(errOut, "access pass was not accepted") || strings.Contains(errOut, "WRONG-PASS") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if len(c.keyLabels()) != 1 || len(c.state().Users) != 0 {
		t.Fatalf("%v %v", c.keyLabels(), c.state().Users)
	}
}

func TestReplayedNonceIsRefused(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	c.tenant.Set(func(b *devicetest.Behavior) { b.FixedNonce = "FIXED-NONCE-0001" })
	c.must("", "login", "--user-key", uk, "--event", "login")
	code, out, errOut := c.run("", "login", "--user-key", uk, "--event", "login")
	if code != exitProblem || strings.Contains(out, "allow") || !strings.Contains(errOut, "refused the login") {
		t.Fatalf("exit %d: %s%s", code, out, errOut)
	}
	c.assertNoSecrets()
}

func TestDenyAndStepUpAreNotSuccess(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	for _, d := range []client.Decision{client.Deny, client.StepUp} {
		c.tenant.Set(func(b *devicetest.Behavior) { b.Decision = d })
		code, out, _ := c.run("", "login", "--user-key", uk, "--event", "login")
		if code != exitProblem || !strings.Contains(out, string(d)) || strings.Contains(out, "administrator") {
			t.Fatalf("%s: exit %d: %s", d, code, out)
		}
	}
}

func TestBlockedDevice(t *testing.T) {
	for _, command := range []string{"login", "heartbeat", "policy"} {
		t.Run(command, func(t *testing.T) {
			c := newComputer(t)
			c.enroll()
			uk := c.addUser()
			c.must("", "login", "--user-key", uk, "--event", "login")
			if d := c.store().Decide(uk, time.Now()); !d.Allow {
				t.Fatalf("%+v", d)
			}
			c.tenant.Set(func(b *devicetest.Behavior) { b.DeviceState = client.StateBlocked })
			args := map[string][]string{"login": {"login", "--user-key", uk, "--event", "login"}, "heartbeat": {"heartbeat"}, "policy": {"policy", "show"}}[command]
			code, out, errOut := c.run("", args...)
			if code != exitProblem || !strings.Contains(out+errOut, "blocked") {
				t.Fatalf("exit %d: %s%s", code, out, errOut)
			}
			// Going offline does not get around it.
			if d := c.store().Decide(uk, time.Now()); d.Allow || d.Reason != offline.ReasonNoPolicy {
				t.Fatalf("%+v", d)
			}
			if command == "heartbeat" {
				if code, out, _ := c.run("", "status"); code != exitProblem || !strings.Contains(out, "blocked") {
					t.Fatalf("status exit %d: %s", code, out)
				}
			}
		})
	}
}

func TestSignOutStopsOfflineLogins(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	c.must("", "policy", "show")
	c.tenant.Set(func(b *devicetest.Behavior) { b.SignOut = []string{uk} })
	contains(t, c.must("", "heartbeat"), uk)
	if d := c.store().Decide(uk, time.Now()); d.Allow || d.Reason != offline.ReasonRevoked {
		t.Fatalf("%+v", d)
	}
}

func TestTamperedOrExpiredOfflinePolicyIsNotStored(t *testing.T) {
	other := prooftest.FixedKey(prooftest.UserScalar)
	resign := func(edit func(*devicetest.PolicyClaims), key prooftest.Signer, kid string) func(string) string {
		return func(jws string) string {
			raw, err := base64.RawURLEncoding.DecodeString(strings.Split(jws, ".")[1])
			if err != nil {
				panic(err)
			}
			var p devicetest.PolicyClaims
			if err := json.Unmarshal(raw, &p); err != nil {
				panic(err)
			}
			edit(&p)
			return prooftest.SignPolicy(key, kid, "", p)
		}
	}
	for name, edit := range map[string]func(*devicetest.Tenant) func(string) string{
		"payload changed": func(*devicetest.Tenant) func(string) string {
			return func(jws string) string {
				p := strings.Split(jws, ".")
				raw, _ := base64.RawURLEncoding.DecodeString(p[1])
				raw = bytes.Replace(raw, []byte(`"max_offline_logins":3`), []byte(`"max_offline_logins":9`), 1)
				return p[0] + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + p[2]
			}
		},
		"signed by another key": func(f *devicetest.Tenant) func(string) string {
			return resign(func(*devicetest.PolicyClaims) {}, other, prooftest.KID(&f.Key.PublicKey))
		},
		"for another computer": func(f *devicetest.Tenant) func(string) string {
			return resign(func(p *devicetest.PolicyClaims) { p.Sub = "dev_other" }, prooftest.Signer{Private: f.Key}, "")
		},
		"expired": func(f *devicetest.Tenant) func(string) string {
			return resign(func(p *devicetest.PolicyClaims) { p.Exp = p.Iat + 1 }, prooftest.Signer{Private: f.Key}, "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newComputer(t)
			c.enroll()
			uk := c.addUser()
			f := edit(c.tenant)
			c.tenant.Set(func(b *devicetest.Behavior) { b.EditPolicy = f })
			if code, out, errOut := c.run("", "policy", "show"); code != exitProblem || out != "" || !strings.Contains(errOut, "offline policy was refused") {
				t.Fatalf("exit %d: %s%s", code, out, errOut)
			}
			// The online decision stands, but nothing is kept for later.
			_, _, errOut := c.run("", "login", "--user-key", uk, "--event", "login")
			contains(t, errOut, "was not kept", "desktop_offline_policy_refused")
			if d := c.store().Decide(uk, time.Now()); d.Allow || d.Reason != offline.ReasonNoPolicy {
				t.Fatalf("%+v", d)
			}
			c.assertNoSecrets()
		})
	}
}

func TestStoredPolicyExpires(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	c.must("", "policy", "show")
	if d := c.store().Decide(uk, time.Now().Add(2*time.Hour)); d.Allow || d.Reason != offline.ReasonExpired {
		t.Fatalf("%+v", d)
	}
}

func TestSecretsAreNotAcceptedAsArguments(t *testing.T) {
	c := newComputer(t)
	const secret = "SECRET-ON-ARGV-0001"
	for _, args := range [][]string{
		{"enroll", "--issuer", c.tenant.Issuer, "--code", secret},
		{"enroll", "--issuer", c.tenant.Issuer, "--code=" + secret},
		{"enroll", "--issuer", c.tenant.Issuer, secret},
		{"user", "add", "--login", "x", "--pass", secret},
		{"user", "add", "--login", "x", secret},
		{secret},
		{"user", secret},
		{"offline-log", secret},
		{"offline-log", "upload", secret},
		{"login", "--user-key", "x", "--event", secret},
		{"enroll", "--issuer", c.tenant.Issuer},
		{},
	} {
		code, out, errOut := c.run("", args...)
		if code != exitUsage || strings.Contains(out+errOut, secret) {
			t.Errorf("%v: exit %d: %s%s", args, code, out, errOut)
		}
	}
	if n := len(c.tenant.Requests()); n != 0 {
		t.Fatalf("%d requests were sent", n)
	}
}

func TestSwappedDeviceKeyIsRefused(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	label := c.state().DeviceKeyLabel
	ks, _ := keystore.Open(keystore.BindingSoftware, keysDir(c.path))
	if err := ks.Delete(label); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Create(label); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := c.run("", "heartbeat"); code != exitProblem || !strings.Contains(errOut, "device key") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if code, out, _ := c.run("", "status"); code != exitProblem || !strings.Contains(out, "missing or not usable") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestHelpAndVersion(t *testing.T) {
	c := newComputer(t)
	contains(t, c.must("", "version"), "sigilen-desktop "+devVersion)
	contains(t, c.must("", "help"), "not for production")
	for _, cmd := range [][]string{{"enroll"}, {"status"}, {"heartbeat"}, {"policy", "show"}, {"user", "add"}, {"login"}, {"offline-log", "upload"}} {
		code, _, errOut := c.run("", append(cmd, "-help")...)
		if code != exitOK || !strings.Contains(errOut, "Usage of") {
			t.Errorf("%v: exit %d: %s", cmd, code, errOut)
		}
	}
	t.Setenv(envLogLevel, "loud")
	if code, _, _ := c.run("", "version"); code != exitUsage {
		t.Errorf("bad log level: exit %d", code)
	}
}

func TestDevelopmentVersion(t *testing.T) {
	info := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"}, {Key: "vcs.modified", Value: "true"}}}
	if got := developmentVersion(info, true); got != "dev+0123456789ab.dirty" {
		t.Fatal(got)
	}
	if got := developmentVersion(nil, false); got != "dev" {
		t.Fatal(got)
	}
}

func TestPlatform(t *testing.T) {
	for goos, want := range map[string]string{"windows": "windows", "darwin": "macos", "linux": "linux", "plan9": ""} {
		if got, err := platform(goos); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q %v", goos, got, err)
		}
	}
}

// The endpoint client must never pull in the connector's parts, nor a test
// helper; and the connector must not pull in the endpoint client.
func TestProgramsStaySeparate(t *testing.T) {
	const module = "github.com/Tanver-Hasan/sigilen-agentd/"
	deps := func(pkg string) []string {
		seen := map[string]bool{}
		var walk func(string)
		walk = func(p string) {
			if seen[p] {
				return
			}
			seen[p] = true
			b, err := build.ImportDir(filepath.Join("..", "..", filepath.FromSlash(p)), 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, i := range b.Imports {
				if rel, ok := strings.CutPrefix(i, module); ok {
					walk(rel)
				}
			}
		}
		walk(pkg)
		var out []string
		for p := range seen {
			out = append(out, p)
		}
		slices.Sort(out)
		return out
	}
	allowed := []string{"cmd/sigilen-desktop", "internal/device/client", "internal/device/filelock", "internal/device/keystore",
		"internal/device/offline", "internal/device/posture", "internal/device/proof", "internal/device/state", "internal/egress", "internal/localfile"}
	if got := deps("cmd/sigilen-desktop"); !slices.Equal(got, allowed) {
		t.Errorf("sigilen-desktop is built from %v", got)
	}
	for _, p := range deps("cmd/sigilen-agentd") {
		if strings.HasPrefix(p, "internal/device/") {
			t.Errorf("sigilen-agentd imports %s", p)
		}
		if p == "internal/netauth/netauthtest" {
			t.Errorf("sigilen-agentd imports the test tenant %s", p)
		}
	}
}
