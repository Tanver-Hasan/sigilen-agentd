package state

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/config"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

func example() *State {
	return &State{Issuer: "https://tenant.example", DeviceID: "dev_1", Binding: "software",
		DeviceKeyLabel: "device-1", DeviceKeyID: "kid", HeartbeatSeconds: 60}
}

func TestCreateLoadUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d", "state.json")
	if _, err := Load(path); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("missing = %v", err)
	}
	if err := Update(path, func(*State) error { t.Error("called without a state"); return nil }); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("update missing = %v", err)
	}
	if err := Create(path, example()); err != nil {
		t.Fatal(err)
	}
	if err := localfile.CheckOwnerOnly(path); err != nil {
		t.Fatal(err)
	}
	other := example()
	other.DeviceID = "dev_2"
	if err := Create(path, other); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("second create = %v", err)
	}
	// Concurrent updates all survive.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			err := Update(path, func(s *State) error {
				id := strconv.Itoa(i)
				s.Users = append(s.Users, User{UserKeyID: "uk_" + id, UserID: "u" + id, KeyLabel: "user-" + id, KeyID: "k" + id})
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	s, err := Load(path)
	if err != nil || s.DeviceID != "dev_1" || len(s.Users) != 8 {
		t.Fatalf("%+v %v", s, err)
	}
	if u := s.User("uk_3"); u == nil || u.UserID != "u3" || s.User("uk_9") != nil {
		t.Fatalf("user = %+v", u)
	}
	// A refused or invalid change writes nothing.
	want := errors.New("no")
	if err := Update(path, func(s *State) error { s.DeviceID = "x"; return want }); !errors.Is(err, want) {
		t.Fatal(err)
	}
	if err := Update(path, func(s *State) error { s.Issuer = "http://tenant.example"; return nil }); err == nil {
		t.Fatal("an insecure issuer was stored")
	}
	if s, _ := Load(path); s.DeviceID != "dev_1" || s.Issuer != "https://tenant.example" {
		t.Fatalf("%+v", s)
	}
}

// A state file written before wire format 1.1 loads as it is, and a changed
// one loads again.
func TestVersion10StateIsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := `{"version":1,"issuer":"https://tenant.example","device_id":"dev_1","binding":"software","device_key_label":"device-1",` +
		`"device_key_id":"kid","heartbeat_seconds":600,"device_state":"active","last_heartbeat_at":"2025-12-23T00:00:00Z",` +
		`"users":[{"user_key_id":"uk_1","user_id":"u1","key_label":"user-1","key_id":"k1"}]}`
	if err := localfile.WriteOwnerOnly(path, []byte(old)); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil || s.HeartbeatSeconds != 600 || s.User("uk_1") == nil || s.Backoff != nil {
		t.Fatalf("%+v %v", s, err)
	}
	until := time.Unix(1766448000, 0).UTC()
	if err := Update(path, func(s *State) error { s.Backoff = &Backoff{Failures: 2, Until: until}; return nil }); err != nil {
		t.Fatal(err)
	}
	if s, err = Load(path); err != nil || s.Backoff == nil || s.Backoff.Failures != 2 || !s.Backoff.Until.Equal(until) || s.User("uk_1") == nil {
		t.Fatalf("%+v %v", s, err)
	}
	if err := Update(path, func(s *State) error { s.Backoff.Failures = 0; return nil }); err == nil {
		t.Fatal("an invalid back-off was stored")
	}
}

func TestDamagedOrOpenStateIsRefused(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"garbage": "x", "empty": "{}",
		"http":    `{"version":1,"issuer":"http://tenant.example","device_id":"d","binding":"software","device_key_label":"l","device_key_id":"k","heartbeat_seconds":60}`,
		"unknown": `{"version":1,"issuer":"https://tenant.example","device_id":"d","binding":"software","device_key_label":"l","device_key_id":"k","heartbeat_seconds":60,"x":1}`,
	} {
		path := filepath.Join(dir, name)
		if err := localfile.WriteOwnerOnly(path, []byte(content)); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	path := filepath.Join(dir, "state.json")
	if err := Create(path, example()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, localfile.ErrNotOwnerOnly) {
		t.Fatalf("group-readable state = %v", err)
	}
}

func TestStateIsSeparateFromTheConnector(t *testing.T) {
	t.Setenv(EnvPath, "")
	t.Setenv("SIGILEN_AGENTD_STATE", "")
	ours, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := config.DefaultStatePath()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(ours) == filepath.Dir(theirs) {
		t.Fatalf("shared folder %s", filepath.Dir(ours))
	}
	t.Setenv(EnvPath, "/x/state.json")
	if got, _ := DefaultPath(); got != "/x/state.json" {
		t.Fatal(got)
	}
}
