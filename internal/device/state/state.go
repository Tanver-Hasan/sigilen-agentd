// Package state keeps what a computer remembers about its enrollment: the
// tenant, the device id, which key signs, and which people set the computer
// up. It holds no key and no code; keys are in package keystore.
//
// The file (state.json in ~/.sigilen-desktop) is separate from
// sigilen-agentd's state and folder, owner-only, written atomically, and
// refused on load when anyone else can read or change it.
package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/filelock"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/keystore"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

// EnvPath overrides the default state file path.
const EnvPath = "SIGILEN_DESKTOP_STATE"

const maxFileBytes = 1 << 20

// Errors.
var (
	ErrNotEnrolled     = errors.New("this computer is not enrolled (run \"sigilen-desktop enroll\" first)")
	ErrAlreadyEnrolled = errors.New("this computer is already enrolled")
	errInvalid         = errors.New("the state file is not valid")
)

// State is the file's content.
type State struct {
	Version          int              `json:"version"`
	Issuer           string           `json:"issuer"`
	DeviceID         string           `json:"device_id"`
	Binding          keystore.Binding `json:"binding"`
	DeviceKeyLabel   string           `json:"device_key_label"`
	DeviceKeyID      string           `json:"device_key_id"`
	HeartbeatSeconds int              `json:"heartbeat_seconds"`
	// DeviceState is what the tenant last said in a heartbeat.
	DeviceState     client.DeviceState `json:"device_state,omitempty"`
	LastHeartbeatAt *time.Time         `json:"last_heartbeat_at,omitempty"`
	Users           []User             `json:"users,omitempty"`
	// Backoff is set while the tenant asks this computer to wait (429, 503).
	Backoff *Backoff `json:"backoff,omitempty"`
}

// Backoff says when background calls may start again.
type Backoff struct {
	// Failures counts the 429 and 503 answers in a row.
	Failures int       `json:"failures"`
	Until    time.Time `json:"until"`
}

// User is a person's key on this computer. The login is not kept.
type User struct {
	UserKeyID string `json:"user_key_id"`
	UserID    string `json:"user_id"`
	KeyLabel  string `json:"key_label"`
	KeyID     string `json:"key_id"`
}

// User returns the entry for a user key id, or nil.
func (s *State) User(userKeyID string) *User {
	for i := range s.Users {
		if s.Users[i].UserKeyID == userKeyID {
			return &s.Users[i]
		}
	}
	return nil
}

func (s *State) valid() bool {
	if s.Version != 1 || client.CheckIssuer(s.Issuer) != nil || s.DeviceID == "" || s.Binding == "" ||
		s.DeviceKeyLabel == "" || s.DeviceKeyID == "" || s.HeartbeatSeconds <= 0 {
		return false
	}
	if s.Backoff != nil && (s.Backoff.Failures < 1 || s.Backoff.Until.IsZero()) {
		return false
	}
	for _, u := range s.Users {
		if u.UserKeyID == "" || u.UserID == "" || u.KeyLabel == "" || u.KeyID == "" {
			return false
		}
	}
	return true
}

// DefaultPath returns SIGILEN_DESKTOP_STATE or ~/.sigilen-desktop/state.json.
func DefaultPath() (string, error) {
	if p := os.Getenv(EnvPath); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("home dir: %w", err)
	}
	return filepath.Join(home, ".sigilen-desktop", "state.json"), nil
}

// Load reads the state file. A missing file is ErrNotEnrolled.
func Load(path string) (*State, error) {
	if err := localfile.CheckOwnerOnly(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotEnrolled
		}
		return nil, fmt.Errorf("state: %w", err)
	}
	fh, err := localfile.OpenRead(path)
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	defer fh.Close()
	raw, err := io.ReadAll(io.LimitReader(fh, maxFileBytes+1))
	if err != nil || len(raw) > maxFileBytes {
		return nil, errInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s State
	if err := dec.Decode(&s); err != nil || !s.valid() {
		return nil, errInvalid
	}
	return &s, nil
}

// Create writes the state of a new enrollment. It never replaces a file.
func Create(path string, s *State) error {
	raw, err := encode(s)
	if err != nil {
		return err
	}
	if err := localfile.CreateOwnerOnly(path, raw); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrAlreadyEnrolled
		}
		return err
	}
	return nil
}

// Update changes the state file under a lock, so two commands never undo
// each other's change. f sees the current content.
func Update(path string, f func(*State) error) error {
	return filelock.With(path+".lock", func() error {
		s, err := Load(path)
		if err != nil {
			return err
		}
		if err := f(s); err != nil {
			return err
		}
		raw, err := encode(s)
		if err != nil {
			return err
		}
		return localfile.WriteOwnerOnly(path, raw)
	})
}

func encode(s *State) ([]byte, error) {
	s.Version = 1
	if !s.valid() {
		return nil, errInvalid
	}
	return json.MarshalIndent(s, "", "  ")
}
