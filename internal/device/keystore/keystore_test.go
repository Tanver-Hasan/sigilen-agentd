package keystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

func TestSoftwareKeyLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	s, err := Open(BindingSoftware, dir)
	if err != nil || s.Binding() != "software" {
		t.Fatalf("%v %v", s, err)
	}
	if got, err := s.List(); err != nil || len(got) != 0 {
		t.Fatalf("empty list = %v, %v", got, err)
	}
	k, err := s.Create("device-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("device-1"); !errors.Is(err, ErrExists) {
		t.Fatalf("second create = %v", err)
	}
	if _, err := s.Create("a-user"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.List(); !slices.Equal(got, []string{"a-user", "device-1"}) {
		t.Fatalf("list = %v", got)
	}
	again, err := s.Open("device-1")
	if err != nil || again.KID() != k.KID() || len(k.KID()) != 43 {
		t.Fatalf("reopened key differs: %v", err)
	}
	if err := localfile.CheckOwnerOnly(filepath.Join(dir, "device-1.key")); err != nil {
		t.Fatal(err)
	}

	// The handle signs through go-jose and verifies with the public half.
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: cryptosigner.Opaque(again)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obj.Verify(k.Public()); err != nil {
		t.Fatal(err)
	}

	if err := s.Delete("device-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("device-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("open deleted = %v", err)
	}
	if err := s.Delete("device-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice = %v", err)
	}
}

func TestPublicJWKHoldsOnlyThePublicMembers(t *testing.T) {
	s, _ := Open(BindingSoftware, t.TempDir())
	k, err := s.Create("device")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(k.PublicJWK())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 4 || m["kty"] != "EC" || m["crv"] != "P-256" || m["x"] == "" || m["y"] == "" {
		t.Fatalf("jwk members = %v", m)
	}
}

func TestPrintingAKeyDoesNotShowThePrivateHalf(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(BindingSoftware, dir)
	k, err := s.Create("device")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "device.key"))
	var f keyFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	asJSON, _ := json.Marshal(k)
	if strings.Contains(fmt.Sprintf("%+v %#v %s", k, k, asJSON), f.PrivateKey) {
		t.Fatal("the private key was printed")
	}
}

func TestHardwareBackendsAreRefusedNotReplaced(t *testing.T) {
	for _, b := range []Binding{BindingTPM, BindingSecureEnclave} {
		if s, err := Open(b, t.TempDir()); s != nil || !errors.Is(err, ErrNotImplemented) {
			t.Errorf("%s: %v %v", b, s, err)
		}
	}
	if s, err := Open("other", t.TempDir()); s != nil || !errors.Is(err, ErrUnknownBackend) {
		t.Errorf("other: %v %v", s, err)
	}
}

func TestLabelsCannotLeaveTheFolder(t *testing.T) {
	s, _ := Open(BindingSoftware, t.TempDir())
	for _, l := range []string{"", "../x", "a/b", `a\b`, "A", "-a", "a.b", strings.Repeat("a", 65)} {
		if _, err := s.Create(l); !errors.Is(err, ErrBadLabel) {
			t.Errorf("create %q = %v", l, err)
		}
		if _, err := s.Open(l); !errors.Is(err, ErrBadLabel) {
			t.Errorf("open %q = %v", l, err)
		}
		if err := s.Delete(l); !errors.Is(err, ErrBadLabel) {
			t.Errorf("delete %q = %v", l, err)
		}
	}
}

func TestDamagedOrOpenKeyFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(BindingSoftware, dir)
	for name, content := range map[string]string{
		"garbage": `FAKE-SECRET`, "short": `{"version":1,"alg":"ES256","private_key":"AAAA","created_at":"2026-01-01T00:00:00Z"}`,
		"alg":  `{"version":1,"alg":"HS256","private_key":"AAAA","created_at":"2026-01-01T00:00:00Z"}`,
		"zero": `{"version":1,"alg":"ES256","private_key":"` + strings.Repeat("A", 43) + `","created_at":"2026-01-01T00:00:00Z"}`,
	} {
		if err := localfile.WriteOwnerOnly(filepath.Join(dir, name+".key"), []byte(content)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Open(name); err == nil || strings.Contains(err.Error(), "FAKE") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if runtime.GOOS == "windows" {
		return // localfile's own Windows tests cover the access list
	}
	if _, err := s.Create("wide"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "wide.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("wide"); !errors.Is(err, localfile.ErrNotOwnerOnly) {
		t.Fatalf("world-readable key = %v", err)
	}
}
