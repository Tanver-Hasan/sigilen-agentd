package client_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/devicetest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof/prooftest"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func enrollment(code string) proof.Enrollment {
	return proof.Enrollment{Code: code, Binding: "software", Platform: "linux", DisplayName: "test"}
}

func newClient(t *testing.T, issuer string, o client.Options) *client.Client {
	t.Helper()
	c, err := client.New(issuer, o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCheckIssuer(t *testing.T) {
	for _, ok := range []string{"https://t.example", "https://t.example/", "https://t.example:8443", "http://127.0.0.1:1", "http://localhost", "http://[::1]:9"} {
		if err := client.CheckIssuer(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "t.example", "http://t.example", "http://127.0.0.1.example", "http://10.0.0.1", "ftp://t.example",
		"https://", "https://:443", "https://u:p@t.example", "https://t.example/path", "https://t.example?x", "https://t.example/?", "https://t.example#f", "https://t.example#"} {
		if err := client.CheckIssuer(bad); !errors.Is(err, client.ErrInsecureIssuer) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestEveryRoute(t *testing.T) {
	ctx := context.Background()
	ten := devicetest.New(t)
	c := newClient(t, ten.Issuer, client.Options{})
	devKey, userKey := newKey(t), newKey(t)
	en, err := c.Enroll(ctx, devKey, enrollment(devicetest.Code))
	if err != nil || en.HeartbeatSeconds != 600 {
		t.Fatalf("%+v %v %v", en, err, ten.Failures())
	}
	d := c.Device(en.DeviceID, devKey)
	nonce, err := d.Nonce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	uk, err := d.AddUserKey(ctx, userKey, devicetest.Login, nonce, "software", devicetest.Pass)
	if err != nil {
		t.Fatal(err, ten.Failures())
	}
	// The registration used the nonce up, for a login as well.
	if _, err := d.AddUserKey(ctx, userKey, devicetest.Login, nonce, "software", devicetest.Pass); !errors.Is(err, client.ErrBootstrapRefused) {
		t.Fatalf("replayed nonce in user-keys = %v", err)
	}
	if _, err := d.Login(ctx, userKey, uk.UserKeyID, nonce, proof.EventSSH); !errors.Is(err, client.ErrLoginRefused) {
		t.Fatalf("nonce of a registration in a login = %v", err)
	}
	if nonce, err = d.Nonce(ctx); err != nil {
		t.Fatal(err)
	}
	res, err := d.Login(ctx, userKey, uk.UserKeyID, nonce, proof.EventSSH)
	if err != nil || res.Decision != client.Allow || res.Rights.Administrator || len(res.Rights.Groups) != 1 || res.User.ID != devicetest.UserID || res.OfflinePolicy == "" {
		t.Fatalf("%+v %v %v", res, err, ten.Failures())
	}
	// The same nonce, in a fresh request with a fresh assertion.
	if _, err := d.Login(ctx, userKey, uk.UserKeyID, nonce, proof.EventSSH); !errors.Is(err, client.ErrLoginRefused) {
		t.Fatalf("replayed nonce = %v", err)
	}
	// Another person's key.
	nonce, _ = d.Nonce(ctx)
	if _, err := d.Login(ctx, newKey(t), uk.UserKeyID, nonce, proof.EventLogin); !errors.Is(err, client.ErrLoginRefused) {
		t.Fatalf("wrong user key = %v", err)
	}
	if _, err := d.Policy(ctx); err != nil {
		t.Fatal(err)
	}
	v := "Example OS 1"
	if hb, err := d.Heartbeat(ctx, "dev", client.Posture{OSVersion: &v}); err != nil || hb.State != client.StateActive || hb.HeartbeatSeconds != 900 {
		t.Fatalf("%+v %v", hb, err)
	}
	if got := ten.Posture(); got != `{"disk_encrypted":null,"firewall":null,"os_version":"Example OS 1","screen_lock":null}` {
		t.Fatal(got)
	}
	at := time.Now()
	jws, err := proof.UserOffline(userKey, ten.Issuer, en.DeviceID, 1, proof.EventLogin, at)
	if err != nil {
		t.Fatal(err)
	}
	up, err := d.UploadOfflineLog(ctx, []client.OfflineEntry{{Seq: 1, UserKeyID: uk.UserKeyID, Event: proof.EventLogin, At: at.Unix(), Assertion: jws}})
	if err != nil || up.Accepted != 1 {
		t.Fatalf("%+v %v %v", up, err, ten.Failures())
	}
	// Another computer's key is not accepted for this device id.
	if _, err := c.Device(en.DeviceID, newKey(t)).Nonce(ctx); !errors.Is(err, client.ErrInvalidDeviceProof) {
		t.Fatalf("wrong device key = %v", err)
	}
	ten.Set(func(b *devicetest.Behavior) { b.DeviceState = client.StateRetired })
	if _, err := d.Nonce(ctx); !errors.Is(err, client.ErrDeviceBlocked) {
		t.Fatalf("retired = %v", err)
	}
	ten.Set(func(b *devicetest.Behavior) { b.Off = true })
	if _, err := d.Nonce(ctx); !errors.Is(err, client.ErrNotEnabled) {
		t.Fatalf("off = %v", err)
	}
}

// A proof with a jti seen before is refused, so a captured request is
// useless.
func TestRepeatedProofIsRefused(t *testing.T) {
	ten := devicetest.New(t)
	key := newKey(t)
	en, err := newClient(t, ten.Issuer, client.Options{}).Enroll(context.Background(), key, enrollment(devicetest.Code))
	if err != nil {
		t.Fatal(err)
	}
	fixed := proof.Builder{NewJTI: func() (string, error) { return "AAECAwQFBgcICQoLDA0ODw", nil }}
	d := newClient(t, ten.Issuer, client.Options{Proofs: fixed}).Device(en.DeviceID, key)
	if _, err := d.Nonce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Nonce(context.Background()); !errors.Is(err, client.ErrInvalidDeviceProof) {
		t.Fatalf("err = %v", err)
	}
}

// answer serves one fixed answer and captures the client's logs.
func answer(t *testing.T, status int, body string) (*client.Device, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	var logs bytes.Buffer
	c := newClient(t, srv.URL, client.Options{Logger: slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	return c.Device("dev_1", newKey(t)), &logs
}

func TestErrorsAreFixedAndQuoteNothing(t *testing.T) {
	const marker = "SERVER-TEXT-0001"
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{400, `{"error":"invalid_request","detail":"` + marker + `"}`, client.ErrInvalidRequest},
		{400, `{"error":"unsupported_bootstrap"}`, client.ErrUnsupportedBootstrap},
		{401, marker, client.ErrInvalidDeviceProof},
		{403, `{"error":"device_blocked"}`, client.ErrDeviceBlocked},
		{403, `{"error":"enrollment_refused"}`, client.ErrEnrollmentRefused},
		{403, `{"error":"bootstrap_refused"}`, client.ErrBootstrapRefused},
		{403, `{"error":"login_refused"}`, client.ErrLoginRefused},
		{403, `{"error":"` + marker + `"}`, client.ErrUnexpected},
		{404, marker, client.ErrNotEnabled},
		{429, marker, client.ErrRateLimited},
		{500, marker, client.ErrServer},
		{502, marker, client.ErrServer},
		{503, marker, client.ErrUnavailable},
		{302, marker, client.ErrUnexpected},
		{204, "", client.ErrUnexpected},
		{200, marker, client.ErrUnexpected},
		{200, `{"nonce":"` + marker + `"}`, client.ErrUnexpected},
		{200, `{"nonce":"` + strings.Repeat("x", 1<<20) + `","expires_in":120}`, client.ErrUnexpected},
	} {
		d, logs := answer(t, tc.status, tc.body)
		_, err := d.Nonce(context.Background())
		if !errors.Is(err, tc.want) {
			t.Errorf("%d %.40s: %v", tc.status, tc.body, err)
			continue
		}
		if strings.Contains(err.Error()+logs.String(), marker) {
			t.Errorf("%d: server text was repeated", tc.status)
		}
		if !strings.Contains(logs.String(), `"event":"desktop_`) {
			t.Errorf("%d: no event logged", tc.status)
		}
	}
}

// Only an exact, complete "allow" lets a person in.
func TestLoginAnswersFailClosed(t *testing.T) {
	const person, rights = `"user":{"id":"u1","login":"l","display_name":"d"}`, `"rights":{"administrator":true,"groups":[]}`
	for body, want := range map[string]client.Decision{
		`{"decision":"allow",` + person + `,` + rights + `}`:                                  client.Allow,
		`{"decision":"deny","reason":"r",` + person + `,` + rights + `}`:                      client.Deny,
		`{"decision":"step_up","rights":null}`:                                                client.StepUp,
		`{"decision":"allow",` + person + `}`:                                                 "",
		`{"decision":"allow",` + rights + `}`:                                                 "",
		`{"decision":"ALLOW",` + person + `,` + rights + `}`:                                  "",
		`{` + person + `,` + rights + `}`:                                                     "",
		`{"decision":"allow","user":{"id":"","login":"l","display_name":"d"},` + rights + `}`: "",
		`{"decision":true}`:                                                                   "",
	} {
		d, _ := answer(t, 200, body)
		res, err := d.Login(context.Background(), newKey(t), "uk_1", "nonce", proof.EventLogin)
		if want == "" {
			if res != nil || !errors.Is(err, client.ErrUnexpected) {
				t.Errorf("%s: %+v %v", body, res, err)
			}
			continue
		}
		if err != nil || res.Decision != want {
			t.Errorf("%s: %+v %v", body, res, err)
			continue
		}
		if want != client.Allow && (res.Rights.Administrator || res.User.ID != "") {
			t.Errorf("%s: rights without allow", body)
		}
	}
}

func TestOtherInvalidAnswers(t *testing.T) {
	ctx := context.Background()
	d, _ := answer(t, 200, `{"state":"unknown","sign_out":[],"heartbeat_seconds":60}`)
	if _, err := d.Heartbeat(ctx, "dev", client.Posture{}); !errors.Is(err, client.ErrUnexpected) {
		t.Errorf("heartbeat state: %v", err)
	}
	d, _ = answer(t, 200, `{"state":"active","heartbeat_seconds":1}`)
	if hb, err := d.Heartbeat(ctx, "dev", client.Posture{}); err != nil || hb.HeartbeatSeconds != 30 {
		t.Errorf("heartbeat interval: %+v %v", hb, err)
	}
	d, _ = answer(t, 200, `{"accepted":2,"revoke":[]}`)
	if _, err := d.UploadOfflineLog(ctx, make([]client.OfflineEntry, 1)); !errors.Is(err, client.ErrUnexpected) {
		t.Errorf("accepted: %v", err)
	}
	if _, err := d.UploadOfflineLog(ctx, make([]client.OfflineEntry, 101)); !errors.Is(err, client.ErrTooLarge) {
		t.Errorf("101 entries: %v", err)
	}
	d, _ = answer(t, 201, `{"user_key_id":"a\u001b[31m","user_id":"u"}`)
	k := newKey(t)
	if _, err := d.AddUserKey(ctx, k, "l", "n", "software", "p"); !errors.Is(err, client.ErrUnexpected) {
		t.Errorf("control characters in an id: %v", err)
	}
	for name, in := range map[string][3]string{"login": {"", "n", "p"}, "nonce": {"l", "", "p"}, "pass": {"l", "n", ""}} {
		if _, err := d.AddUserKey(ctx, k, in[0], in[1], "software", in[2]); err == nil || errors.Is(err, client.ErrUnexpected) {
			t.Errorf("sent without %s: %v", name, err)
		}
	}

	// An enrollment must be for this issuer and binding.
	for _, body := range []string{
		`{"device_id":"d","issuer":"https://other.example","binding":"software","heartbeat_seconds":60}`,
		`{"device_id":"d","issuer":"ISSUER","binding":"tpm","heartbeat_seconds":60}`,
		`{"device_id":"","issuer":"ISSUER","binding":"software","heartbeat_seconds":60}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(201)
			_, _ = io.WriteString(w, strings.Replace(body, "ISSUER", "http://"+r.Host, 1))
		}))
		if _, err := newClient(t, srv.URL, client.Options{}).Enroll(ctx, k, enrollment("c")); !errors.Is(err, client.ErrUnexpected) {
			t.Errorf("%s: %v", body, err)
		}
		srv.Close()
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	_, err := newClient(t, srv.URL, client.Options{}).Enroll(context.Background(), newKey(t), enrollment("c"))
	if !errors.Is(err, client.ErrUnexpected) || hits.Load() != 0 {
		t.Fatalf("%v, %d requests followed", err, hits.Load())
	}
}

func TestNetworkAndSizeErrors(t *testing.T) {
	srv := httptest.NewServer(nil)
	url := srv.URL
	srv.Close()
	d := newClient(t, url, client.Options{}).Device("dev_1", newKey(t))
	_, err := d.Nonce(context.Background())
	var ne *client.NetworkError
	if !errors.As(err, &ne) || ne.Kind != "connect_failed" || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("err = %v", err)
	}
	k := newKey(t)
	if _, err := d.AddUserKey(context.Background(), k, strings.Repeat("x", 64<<10), "n", "software", "p"); !errors.Is(err, client.ErrTooLarge) {
		t.Fatalf("large body = %v", err)
	}
}

func TestOfflineMeansNoAnswer(t *testing.T) {
	for _, tc := range []struct {
		status  int
		offline bool
	}{{429, true}, {503, true}, {400, false}, {401, false}, {403, false}, {404, false}, {500, false}, {502, false}, {200, false}} {
		d, _ := answer(t, tc.status, `{"error":"x"}`)
		if _, err := d.Nonce(context.Background()); err == nil || client.Offline(err) != tc.offline {
			t.Errorf("%d: %v, offline %v", tc.status, err, client.Offline(err))
		}
	}
	if !client.Offline(&client.NetworkError{Kind: "timeout"}) || client.Offline(nil) || client.Offline(client.ErrLoginRefused) {
		t.Error("wrong answer without a status")
	}
}

func TestRetryAfter(t *testing.T) {
	ten := devicetest.New(t)
	d := newClient(t, ten.Issuer, client.Options{}).Device("dev_1", newKey(t))
	for header, want := range map[string][2]time.Duration{
		"":       {0, 0},
		"120":    {2 * time.Minute, 2 * time.Minute},
		"-5":     {0, 0},
		"soon":   {0, 0},
		"999999": {24 * time.Hour, 24 * time.Hour},
		time.Now().Add(10 * time.Minute).UTC().Format(http.TimeFormat): {9 * time.Minute, 10 * time.Minute},
		time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat):       {0, 0},
	} {
		for _, status := range []int{429, 503} {
			ten.Set(func(b *devicetest.Behavior) { b.Status, b.RetryAfter = status, header })
			_, err := d.Nonce(context.Background())
			var ue *client.UnavailableError
			if !errors.As(err, &ue) || ue.RetryAfter < want[0] || ue.RetryAfter > want[1] {
				t.Errorf("%d with %q: %v %+v", status, header, err, ue)
			}
		}
	}
}

// The tenant of these tests must refuse what 1.0 sent, or the tests of the
// client's flow prove nothing.
func TestTenantRefusesOlderShapes(t *testing.T) {
	ctx := context.Background()
	ten := devicetest.New(t)
	devKey, userKey, otherKey := newKey(t), newKey(t), newKey(t)
	c := newClient(t, ten.Issuer, client.Options{})
	en, err := c.Enroll(ctx, devKey, enrollment(devicetest.Code))
	if err != nil {
		t.Fatal(err)
	}
	d := c.Device(en.DeviceID, devKey)
	nonce := func() string {
		t.Helper()
		n, err := d.Nonce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	post := func(path string, in any) int {
		t.Helper()
		body, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := proof.Builder{}.Device(devKey, ten.Issuer, en.DeviceID, "POST", path, body)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("POST", ten.Issuer+path, bytes.NewReader(body))
		req.Header.Set("Authorization", proof.Scheme+" "+jws)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	possession := func(b proof.Builder, k *ecdsa.PrivateKey, issuer, device, login, n string) string {
		t.Helper()
		jws, err := b.UserKey(k, issuer, device, login, n)
		if err != nil {
			t.Fatal(err)
		}
		return jws
	}
	userKeys := func(jws string) map[string]any {
		in := map[string]any{"login": devicetest.Login, "user_jwk": jose.JSONWebKey{Key: &userKey.PublicKey}, "binding": "software",
			"bootstrap": map[string]string{"type": "access_pass", "code": devicetest.Pass}}
		if jws != "" {
			in["possession"] = jws
		}
		return in
	}
	old := proof.Builder{Now: func() time.Time { return time.Now().Add(-151 * time.Second) }}
	login, err := proof.Builder{}.UserLogin(userKey, ten.Issuer, "uk", en.DeviceID, nonce(), proof.EventLogin)
	if err != nil {
		t.Fatal(err)
	}
	for name, jws := range map[string]string{
		"missing (1.0)": "",
		"wrong key":     possession(proof.Builder{}, otherKey, ten.Issuer, en.DeviceID, devicetest.Login, nonce()),
		"wrong aud":     possession(proof.Builder{}, userKey, "https://other.example", en.DeviceID, devicetest.Login, nonce()),
		"wrong device":  possession(proof.Builder{}, userKey, ten.Issuer, "dev_other", devicetest.Login, nonce()),
		"wrong login":   possession(proof.Builder{}, userKey, ten.Issuer, en.DeviceID, "other@tenant.example", nonce()),
		"unknown nonce": possession(proof.Builder{}, userKey, ten.Issuer, en.DeviceID, devicetest.Login, "made-up"),
		"expired":       possession(old, userKey, ten.Issuer, en.DeviceID, devicetest.Login, nonce()),
		"wrong typ":     login,
	} {
		if got := post(client.PathUserKeys, userKeys(jws)); got != 403 {
			t.Errorf("possession %s: %d", name, got)
		}
	}
	if got := post(client.PathUserKeys, userKeys(possession(proof.Builder{}, userKey, ten.Issuer, en.DeviceID, devicetest.Login, nonce()))); got != 201 {
		t.Fatalf("good possession: %d %v", got, ten.Failures())
	}

	entries := func(issuer string, n int) map[string]any {
		var out []client.OfflineEntry
		for i := range n {
			seq := int64(i + 1)
			jws, err := proof.UserOffline(userKey, issuer, en.DeviceID, seq, proof.EventLogin, time.Unix(1, 0))
			if issuer == "" {
				jws, err = prooftest.Sign(userKey, "", proof.TypeUserOffline, map[string]any{"device_id": en.DeviceID, "seq": seq, "event": "login", "at": 1}), nil
			}
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, client.OfflineEntry{Seq: seq, UserKeyID: "uk_2", Event: proof.EventLogin, At: 1, Assertion: jws})
		}
		return map[string]any{"entries": out}
	}
	for name, tc := range map[string]struct {
		issuer string
		n      int
	}{"without aud (1.0)": {"", 1}, "wrong aud": {"https://other.example", 1}, "101 entries (1.0)": {ten.Issuer, 101}} {
		if got := post(client.PathOfflineLog, entries(tc.issuer, tc.n)); got != 400 {
			t.Errorf("offline log %s: %d", name, got)
		}
	}
	if got := post(client.PathOfflineLog, entries(ten.Issuer, 100)); got != 200 {
		t.Errorf("100 entries: %d %v", got, ten.Failures())
	}
}
