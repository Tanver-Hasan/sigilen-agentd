package ifkey_test

import (
	"crypto/ecdsa"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/ifkey"
)

// The published key of RFC 7515 appendix A.3 and its RFC 7638 thumbprint.
const (
	vecScalar = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
	vecKID    = "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// signedBy signs and returns the kid of the key in keys that verifies the
// result, which must also be the header's kid and SigningKID.
func signedBy(t *testing.T, r *ifkey.Ring, keys ...ifkey.PublicKey) string {
	t.Helper()
	jws, err := r.Sign([]byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := jose.ParseSignedCompact(jws, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	h := obj.Signatures[0].Protected
	if h.ExtraHeaders[jose.HeaderType] != "sigilen-netauth+jwt" || h.JSONWebKey != nil || h.KeyID != r.SigningKID() {
		t.Fatalf("header %+v", h)
	}
	for _, k := range keys {
		var pub *ecdsa.PublicKey
		if pub, err = k.ECDSA(); err != nil {
			t.Fatal(err)
		}
		if payload, err := obj.Verify(pub); err == nil && string(payload) == `{"a":1}` && k.KID == h.KeyID {
			return k.KID
		}
	}
	t.Fatal("signed with no known key")
	return ""
}

func TestKnownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), ifkey.FileName)
	doc := `{"version":1,"alg":"ES256","current":{"private_key":"` + vecScalar + `","created_at":"2026-12-01T00:00:00Z"}}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := ifkey.Load(path, ifkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := signedBy(t, r, r.Current()); got != vecKID {
		t.Fatalf("kid = %s", got)
	}
}

func TestPersistenceAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), ifkey.FileName)
	if _, err := ifkey.Load(path, ifkey.Options{}); !errors.Is(err, ifkey.ErrNoKey) {
		t.Fatalf("missing file: %v", err)
	}
	if exists, err := ifkey.Stat(path); exists || err != nil {
		t.Fatalf("Stat missing: %v %v", exists, err)
	}
	r, err := ifkey.LoadOrCreate(path, ifkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := ifkey.LoadOrCreate(path, ifkey.Options{})
	if err != nil || again.Current().KID != r.Current().KID {
		t.Fatalf("reload: %v", err)
	}
	if exists, err := ifkey.Stat(path); !exists || err != nil {
		t.Fatalf("Stat: %v %v", exists, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o", fi.Mode().Perm())
		}
		_ = os.Chmod(path, 0o640)
		if _, err := ifkey.LoadOrCreate(path, ifkey.Options{}); err == nil {
			t.Fatal("a group-readable key file was accepted or replaced")
		}
		if _, err := ifkey.Rotate(path, ifkey.Options{}); err == nil {
			t.Fatal("a group-readable key file was rotated")
		}
	}
	for name, doc := range map[string]string{
		"not json":      "nope",
		"other alg":     `{"version":1,"alg":"RS256","current":{"private_key":"` + vecScalar + `","created_at":"2026-12-01T00:00:00Z"}}`,
		"unknown field": `{"version":1,"alg":"ES256","extra":1,"current":{"private_key":"` + vecScalar + `","created_at":"2026-12-01T00:00:00Z"}}`,
		"short key":     `{"version":1,"alg":"ES256","current":{"private_key":"AAAA","created_at":"2026-12-01T00:00:00Z"}}`,
	} {
		p := filepath.Join(t.TempDir(), ifkey.FileName)
		_ = os.WriteFile(p, []byte(doc), 0o600)
		if _, err := ifkey.Load(p, ifkey.Options{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// After a rotation the old key signs until the control plane confirms the
// new one, and it is dropped after the grace period.
func TestRotationAndConfirmation(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), ifkey.FileName)
	running, err := ifkey.LoadOrCreate(path, ifkey.Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	old := running.Current()
	running.Confirm([]string{old.KID})
	c.t = c.t.Add(time.Hour)
	if _, err := ifkey.Rotate(path, ifkey.Options{Now: c.now}); err != nil {
		t.Fatal(err)
	}
	if err := running.Refresh(); err != nil {
		t.Fatal(err)
	}
	keys := running.Keys()
	if len(keys) != 2 || keys[0].KID == old.KID || keys[1].KID != old.KID || keys[1].NotAfter == nil {
		t.Fatalf("keys = %+v", keys)
	}
	if got := signedBy(t, running, keys...); got != old.KID {
		t.Fatalf("before confirmation signed with %s", got)
	}
	running.Confirm([]string{keys[0].KID, old.KID})
	if got := signedBy(t, running, keys...); got != keys[0].KID {
		t.Fatalf("after confirmation signed with %s", got)
	}
	c.t = c.t.Add(ifkey.DefaultPreviousKeyGrace)
	if err := running.Refresh(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if len(running.Keys()) != 1 || strings.Contains(string(raw), "previous") {
		t.Fatal("the previous key outlived its grace period")
	}
}

func TestConcurrentFirstStarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), ifkey.FileName)
	kids := make([]string, 8)
	var wg sync.WaitGroup
	for i := range kids {
		wg.Go(func() {
			r, err := ifkey.LoadOrCreate(path, ifkey.Options{})
			if err != nil {
				t.Error(err)
				return
			}
			kids[i] = r.Current().KID
		})
	}
	wg.Wait()
	for _, k := range kids {
		if k != kids[0] {
			t.Fatalf("kids %v", kids)
		}
	}
}
