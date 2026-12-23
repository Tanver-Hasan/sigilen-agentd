package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/devicetest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/offline"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

// waiting returns how many offline logins wait for upload.
func (c *computer) waiting() int {
	c.t.Helper()
	st := c.state()
	b, err := offline.NewLog(c.dir, st.Issuer, st.DeviceID).Batch()
	if err != nil {
		c.t.Fatal(err)
	}
	return len(b)
}

// refused runs a command that must fail with the given text in its output.
func (c *computer) refused(want string, args ...string) {
	c.t.Helper()
	code, out, errOut := c.run("", args...)
	if code != exitProblem || !strings.Contains(out+errOut, want) || strings.Contains(out, "allow") {
		c.t.Fatalf("%v: exit %d, want %q\n%s%s", args, code, want, out, errOut)
	}
}

// The whole life of a computer through the program itself, against a tenant
// that enforces wire format 1.1: every request but the scripted outages must
// be accepted, in this order.
func TestEndToEnd(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	login := []string{"login", "--user-key", uk, "--event", "login"}
	contains(t, c.must("", login...), "allow", "no_matching_rule", devicetest.Login)
	contains(t, c.must("", "policy", "show"), "verified", "at most 3", uk)
	contains(t, c.must("", "heartbeat"), "active", "900 s")

	outages := []func(*devicetest.Behavior){
		func(b *devicetest.Behavior) { b.Down = true },
		func(b *devicetest.Behavior) { b.Down, b.Status, b.RetryAfter = false, 503, "" },
		func(b *devicetest.Behavior) { b.Status, b.RetryAfter = 429, "60" },
	}
	for i, outage := range outages {
		c.tenant.Set(outage)
		contains(t, c.must("", login...), "allow", "offline_policy", "the tenant did not answer", devicetest.Login)
		if n := c.waiting(); n != i+1 {
			t.Fatalf("%d entries wait", n)
		}
	}
	c.refused(offline.ReasonLimit, login...)
	if n := c.waiting(); n != 3 {
		t.Fatalf("a denied login was recorded: %d entries", n)
	}

	c.tenant.Set(func(b *devicetest.Behavior) { b.Status = 0 })
	contains(t, c.must("", "offline-log", "upload"), "offline logins sent:", "3")
	if n := c.waiting(); n != 0 {
		t.Fatalf("%d entries wait after the upload", n)
	}
	n := len(c.tenant.Requests())
	contains(t, c.must("", "offline-log", "upload"), "0")
	if len(c.tenant.Requests()) != n {
		t.Fatal("an empty log was uploaded")
	}
	contains(t, c.must("", login...), "allow", "no_matching_rule")

	if f := c.tenant.Failures(); len(f) != 0 {
		t.Fatalf("the tenant refused something: %v", f)
	}
	want := []string{
		"POST /device/v1/enroll 201",
		"POST /device/v1/nonce 200", "POST /device/v1/user-keys 201",
		"POST /device/v1/nonce 200", "POST /device/v1/login 200", "GET /.well-known/jwks.json 200",
		"GET /device/v1/policy 200", "GET /.well-known/jwks.json 200",
		"POST /device/v1/heartbeat 200",
		"POST /device/v1/nonce 0", "POST /device/v1/nonce 503", "POST /device/v1/nonce 429", "POST /device/v1/nonce 429",
		"POST /device/v1/offline-log 200",
		"POST /device/v1/nonce 200", "POST /device/v1/login 200", "GET /.well-known/jwks.json 200",
	}
	if got := c.tenant.Requests(); !slices.Equal(got, want) {
		t.Fatalf("requests:\n%s", strings.Join(got, "\n"))
	}
	c.assertOwnerOnly()
	c.assertNoSecrets()
}

func TestLoginIsOfflineOnlyWithoutAnAnswer(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	c.must("", "policy", "show")
	login := []string{"login", "--user-key", uk, "--event", "unlock"}
	// Also when only the second request gets no answer.
	c.tenant.Set(func(b *devicetest.Behavior) { b.Status, b.StatusPath = 503, client.PathLogin })
	contains(t, c.must("", login...), "allow", "offline_policy")
	c.tenant.Set(func(b *devicetest.Behavior) { b.Status, b.StatusPath = 0, "" })
	// Every other failure is an answer.
	c.tenant.Set(func(b *devicetest.Behavior) { b.Off = true })
	c.refused("not switched on", login...)
	c.tenant.Set(func(b *devicetest.Behavior) { b.Off, b.Status = false, 500 })
	c.refused("could not answer", login...)
	c.tenant.Set(func(b *devicetest.Behavior) { b.Status, b.Decision = 0, client.Deny })
	c.refused("test_rule", login...)
	if n := c.waiting(); n != 1 {
		t.Fatalf("%d offline logins", n)
	}
	// Without a stored policy, no answer is a denial.
	if err := c.store().Clear(); err != nil {
		t.Fatal(err)
	}
	c.tenant.Set(func(b *devicetest.Behavior) { b.Down = true })
	c.refused(offline.ReasonNoPolicy, login...)
}

// No record, no login.
func TestOfflineLoginIsRefusedWhenItCannotBeRecorded(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	c.must("", "policy", "show")
	if err := localfile.WriteOwnerOnly(c.dir+"/offline-log.json", []byte("x")); err != nil {
		t.Fatal(err)
	}
	c.tenant.Set(func(b *devicetest.Behavior) { b.Down = true })
	c.refused("could not be recorded", "login", "--user-key", uk, "--event", "login")
}

func TestOnlineLoginResetsOnlyThatKeysCount(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	first, second := c.addUser(), c.addUser()
	c.tenant.Set(func(b *devicetest.Behavior) { b.PolicyMax = 1 })
	c.must("", "policy", "show")
	online := func(yes bool) { c.tenant.Set(func(b *devicetest.Behavior) { b.Down = !yes }) }
	login := func(uk string) []string { return []string{"login", "--user-key", uk, "--event", "login"} }

	online(false)
	for _, uk := range []string{first, second} { // one each, not one for both
		contains(t, c.must("", login(uk)...), "offline_policy")
		c.refused(offline.ReasonLimit, login(uk)...)
	}
	// Neither a new policy nor a denied login starts a count again.
	online(true)
	c.must("", "policy", "show")
	c.tenant.Set(func(b *devicetest.Behavior) { b.Decision = client.Deny })
	c.refused("deny", login(first)...)
	online(false)
	c.refused(offline.ReasonLimit, login(first)...)

	online(true)
	c.tenant.Set(func(b *devicetest.Behavior) { b.Decision = client.Allow })
	c.must("", login(first)...)
	online(false)
	contains(t, c.must("", login(first)...), "offline_policy")
	c.refused(offline.ReasonLimit, login(second)...)
}

// The tenant answers a blocked computer's heartbeat with 200. From then on
// every login is refused here, without asking, until a heartbeat says active.
func TestHeartbeatLocksABlockedComputer(t *testing.T) {
	for _, ds := range []client.DeviceState{client.StateBlocked, client.StateRetired} {
		t.Run(string(ds), func(t *testing.T) {
			c := newComputer(t)
			c.enroll()
			uk := c.addUser()
			login := []string{"login", "--user-key", uk, "--event", "login"}
			c.must("", login...)
			c.tenant.Set(func(b *devicetest.Behavior) { b.DeviceState = ds })
			code, out, _ := c.run("", "heartbeat")
			if code != exitProblem {
				t.Fatalf("exit %d", code)
			}
			contains(t, out, string(ds), uk)
			if r := c.tenant.Requests(); r[len(r)-1] != "POST /device/v1/heartbeat 200" {
				t.Fatal(r)
			}
			n := len(c.tenant.Requests())
			c.refused("blocked or retired", login...)
			if len(c.tenant.Requests()) != n {
				t.Fatal("a locked computer asked for a login")
			}
			if d := c.store().Decide(uk, time.Now()); d.Allow || d.Reason != offline.ReasonNoPolicy {
				t.Fatalf("%+v", d)
			}
			c.tenant.Set(func(b *devicetest.Behavior) { b.DeviceState = client.StateActive })
			c.must("", "heartbeat")
			c.must("", login...)
		})
	}
}

// A signed-out key loses its offline logins; the others keep theirs.
func TestSignOutIsForTheNamedKeys(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	first, second := c.addUser(), c.addUser()
	c.must("", "policy", "show")
	c.tenant.Set(func(b *devicetest.Behavior) { b.SignOut = []string{first} })
	c.must("", "heartbeat")
	c.tenant.Set(func(b *devicetest.Behavior) { b.Down = true })
	c.refused(offline.ReasonRevoked, "login", "--user-key", first, "--event", "login")
	c.must("", "login", "--user-key", second, "--event", "login")
}

func TestBackgroundCallsBackOff(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	c.must("", "policy", "show")
	requests := func() int { return len(c.tenant.Requests()) }

	c.tenant.Set(func(b *devicetest.Behavior) { b.Status, b.RetryAfter = 429, "600" })
	c.refused("too many attempts", "heartbeat")
	wait := time.Until(c.state().Backoff.Until)
	if wait < 599*time.Second || wait > 752*time.Second {
		t.Fatalf("waits %s after Retry-After 600", wait)
	}
	// Every background call waits, also after the tenant recovered.
	c.tenant.Set(func(b *devicetest.Behavior) { b.Status = 0 })
	n := requests()
	c.refused("asked this computer to wait", "heartbeat")
	c.refused("asked this computer to wait", "policy", "show")
	c.ahead = 590 * time.Second
	c.refused("asked this computer to wait", "heartbeat")
	if requests() != n {
		t.Fatal("the tenant was contacted before the wait was over")
	}
	// A person at the login screen does not wait.
	c.ahead = 0
	contains(t, c.must("", "login", "--user-key", uk, "--event", "login"), "no_matching_rule")

	// Without Retry-After the wait grows with each failure.
	c.tenant.Set(func(b *devicetest.Behavior) { b.Status, b.RetryAfter = 503, "" })
	c.ahead = 800 * time.Second
	c.refused("temporarily unavailable", "heartbeat")
	b := c.state().Backoff
	if wait := time.Until(b.Until) - c.ahead; b.Failures != 2 || wait < 58*time.Second || wait > 77*time.Second {
		t.Fatalf("failure %d waits %s", b.Failures, wait)
	}
	c.ahead += 80 * time.Second
	c.tenant.Set(func(b *devicetest.Behavior) { b.Status = 0 })
	c.must("", "heartbeat")
	if b := c.state().Backoff; b != nil {
		t.Fatalf("still waiting after success: %+v", b)
	}
	c.assertNoSecrets()
}

func TestBackoffDelay(t *testing.T) {
	for _, tc := range []struct {
		failures   int
		retryAfter time.Duration
		jitter     float64
		want       time.Duration
	}{
		{1, 0, 0, 30 * time.Second},
		{2, 0, 0, time.Minute},
		{7, 0, 0, 32 * time.Minute},
		{8, 0, 0, time.Hour},
		{1 << 40, 0, 0, time.Hour},
		{1, 5 * time.Second, 0, 30 * time.Second},
		{1, 2 * time.Hour, 0, 2 * time.Hour},
		{2, 0, 0.5, 67500 * time.Millisecond},
		{1, 24 * time.Hour, 1, maxWait},
	} {
		if got := backoffDelay(tc.failures, tc.retryAfter, tc.jitter); got != tc.want {
			t.Errorf("%+v: %s", tc, got)
		}
	}
}

// More than 100 entries go in further calls, and an outage in between loses
// nothing.
func TestLongOfflineLogIsUploadedInParts(t *testing.T) {
	c := newComputer(t)
	c.enroll()
	uk := c.addUser()
	s, err := (&app{}).open(c.path)
	if err != nil {
		t.Fatal(err)
	}
	u := s.st.User(uk)
	key, err := openKey(s.keys, u.KeyLabel, u.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	add := func(n int) {
		t.Helper()
		for range n {
			if _, err := s.log.Append(key, uk, proof.EventLogin, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	uploads := func() int {
		n := 0
		for _, r := range c.tenant.Requests() {
			if r == "POST /device/v1/offline-log 200" {
				n++
			}
		}
		return n
	}
	add(230)
	contains(t, c.must("", "offline-log", "upload"), "230")
	if n := uploads(); n != 3 || c.waiting() != 0 {
		t.Fatalf("%d uploads, %d entries left", n, c.waiting())
	}

	// The tenant wants these people out: their offline logins end.
	c.must("", "policy", "show")
	add(1)
	c.tenant.Set(func(b *devicetest.Behavior) { b.Status = 503 })
	c.refused("temporarily unavailable", "offline-log", "upload")
	if c.waiting() != 1 {
		t.Fatal("an entry was lost")
	}
	c.ahead = 2 * time.Minute
	c.tenant.Set(func(b *devicetest.Behavior) { b.Status, b.AcceptOnly = 0, 1; b.Revoke = []string{uk} })
	c.must("", "offline-log", "upload")
	if d := c.store().Decide(uk, time.Now().Add(c.ahead)); d.Allow || d.Reason != offline.ReasonRevoked {
		t.Fatalf("%+v", d)
	}

	// Entries the tenant did not accept stay.
	add(3)
	c.refused("did not accept every offline login", "offline-log", "upload")
	if n := c.waiting(); n != 2 {
		t.Fatalf("%d entries wait", n)
	}
	if f := c.tenant.Failures(); len(f) != 0 {
		t.Fatal(fmt.Sprint(f))
	}
}
