package radius

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

func TestParseConfig(t *testing.T) {
	const rest = `"issuer":"https://acme.example.com","connector_id":"conn_1"`
	c, err := ParseConfig([]byte(`{"bind_address":"192.0.2.10",` + rest + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr().String() != "192.0.2.10:1812" || c.Workers != DefaultWorkers || c.RatePerMinute != DefaultRatePerMinute {
		t.Fatalf("defaults: %+v", c)
	}
	for _, ok := range []string{
		`{"bind_address":"0.0.0.0","allow_all_interfaces":true,` + rest + `}`,
		`{"bind_address":"::","allow_all_interfaces":true,` + rest + `}`,
		`{"bind_address":"2001:db8::1","port":11812,"workers":256,"rate_per_minute":1,` + rest + `}`,
	} {
		if _, err := ParseConfig([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{` + rest + `}`,
		`{"allow_all_interfaces":true,` + rest + `}`,
		`{"bind_address":"","allow_all_interfaces":true,` + rest + `}`,
		`{"bind_address":"0.0.0.0",` + rest + `}`,
		`{"bind_address":"::",` + rest + `}`,
		`{"bind_address":"::ffff:0.0.0.0",` + rest + `}`,
		`{"bind_address":"radius.example.com",` + rest + `}`,
		`{"bind_address":"192.0.2.10:1812",` + rest + `}`,
		`{"bind_address":"224.0.0.1",` + rest + `}`,
		`{"bind_address":"255.255.255.255",` + rest + `}`,
		`{"bind_address":"192.0.2.10","port":70000,` + rest + `}`,
		`{"bind_address":"192.0.2.10","port":-1,` + rest + `}`,
		`{"bind_address":"192.0.2.10","workers":257,` + rest + `}`,
		`{"bind_address":"192.0.2.10","rate_per_minute":6001,` + rest + `}`,
		`{"bind_address":"192.0.2.10","shared_secret":"x",` + rest + `}`,
		`{"bind_address":"192.0.2.10",` + rest + `} {}`,
		`{"bind_address":"192.0.2.10","issuer":"https://acme.example.com"}`,
		`{"bind_address":"192.0.2.10","issuer":"http://acme.example.com","connector_id":"conn_1"}`,
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestSecrets(t *testing.T) {
	s := OpenSecrets(t.TempDir())
	if ids, err := s.List(); err != nil || len(ids) != 0 {
		t.Fatalf("no folder yet: %v %v", ids, err)
	}
	if _, err := s.Add("dev-1", true); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("rotate without a secret: %v", err)
	}
	first, err := s.Add("dev-1", false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(first.Text)
	sum := sha256.Sum256(raw)
	if err != nil || len(raw) != 32 || first.Fingerprint() != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatalf("secret of %d bytes, %v", len(raw), err)
	}
	if err := localfile.CheckOwnerOnly(s.Path("dev-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("dev-1", false); !errors.Is(err, ErrSecretExists) {
		t.Fatalf("overwrote: %v", err)
	}
	if got, err := s.Load("dev-1"); err != nil || got.Text != first.Text || got.Fingerprint() != first.Fingerprint() {
		t.Fatalf("Load: %v", err)
	}
	second, err := s.Add("dev-1", true)
	if err != nil || second.Text == first.Text {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := s.Add("a.b_c", false); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.List(); err != nil || !reflect.DeepEqual(ids, []string{"a.b_c", "dev-1"}) {
		t.Fatalf("List: %v %v", ids, err)
	}
	for _, id := range []string{"", "..", "../x", `a\b`, "a/b", "a:b", "-x", strings.Repeat("a", 129)} {
		if _, err := s.Add(id, false); !errors.Is(err, ErrBadDeviceID) {
			t.Errorf("Add(%q): %v", id, err)
		}
		if err := s.Remove(id); !errors.Is(err, ErrBadDeviceID) {
			t.Errorf("Remove(%q): %v", id, err)
		}
	}
	if err := s.Remove("dev-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove("dev-1"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("second Remove: %v", err)
	}

	// A file of another device, a damaged one and one that others can read
	// are refused.
	data, err := os.ReadFile(s.Path("a.b_c"))
	if err != nil {
		t.Fatal(err)
	}
	if err := localfile.WriteOwnerOnly(s.Path("dev-9"), data); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("dev-9"); err == nil {
		t.Error("loaded another device's file")
	}
	if err := localfile.WriteOwnerOnly(s.Path("dev-9"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("dev-9"); err == nil {
		t.Error("loaded an empty file")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(s.Path("a.b_c"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load("a.b_c"); err == nil {
			t.Error("loaded a file that others can read")
		}
	}
}

func TestAnswersAreBoundedAndExpire(t *testing.T) {
	a, now := newAnswers(), time.Now()
	key := func(i int) requestKey { return requestKey{device: "d", authenticator: [16]byte{byte(i), byte(i >> 8)}} }
	for i := range maxAnswers {
		if !a.begin(key(i), now) {
			t.Fatalf("full at %d", i)
		}
	}
	if a.begin(key(maxAnswers), now) {
		t.Fatal("took more than maxAnswers")
	}
	a.finish(key(0), []byte("x"))
	if got, done, seen := a.find(key(0), now.Add(answerTTL-1)); !seen || !done || string(got) != "x" {
		t.Fatal("lost an answer before its time")
	}
	if _, _, seen := a.find(key(0), now.Add(answerTTL)); seen || len(a.m) != 0 || len(a.order) != 0 {
		t.Fatal("kept an answer past its time")
	}
	if !a.begin(key(0), now.Add(answerTTL)) {
		t.Fatal("still full")
	}
}
