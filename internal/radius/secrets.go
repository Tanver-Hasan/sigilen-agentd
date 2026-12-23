package radius

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
)

// SecretsDirName is the folder beside the agent's state file that holds one
// owner-only file for each network device.
const SecretsDirName = "radius-clients"

const (
	secretBytes        = 32
	secretPrefix       = "client-"
	secretSuffix       = ".key"
	maxSecretFileBytes = 4 << 10
)

// Errors of the secrets folder.
var (
	ErrSecretExists  = errors.New("this device already has a shared secret on this host")
	ErrNoSecret      = errors.New("this device has no shared secret on this host")
	ErrBadDeviceID   = errors.New("a device id has letters, digits, dot, underscore and hyphen only, at most 128, and starts with a letter or digit")
	errOtherDevice   = errors.New("the file belongs to a device whose id differs only in upper and lower case")
	errSecretInvalid = errors.New("the shared secret file is not valid; make a new secret with \"radius client add --rotate\"")
)

// Secret is a device's RADIUS shared secret: 32 random bytes. The secret that
// both sides of RADIUS use is its text form (base64url without padding, 43
// characters), because that is what an administrator types into the device.
type Secret struct {
	Text      string
	CreatedAt time.Time

	raw [secretBytes]byte
}

// Fingerprint is the base64url SHA-256 of the 32 bytes. It is the only thing
// about the secret that Sigilen ever learns.
func (s *Secret) Fingerprint() string {
	sum := sha256.Sum256(s.raw[:])
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type secretFile struct {
	Version   int       `json:"version"`
	DeviceID  string    `json:"device_id"`
	Secret    string    `json:"secret"`
	CreatedAt time.Time `json:"created_at"`
}

// Secrets is the folder of shared secrets. The command line writes it; the
// running agent only reads it.
type Secrets struct{ dir string }

// OpenSecrets returns the folder in the agent's state directory.
func OpenSecrets(stateDir string) Secrets { return Secrets{filepath.Join(stateDir, SecretsDirName)} }

// Path is the file of a device's secret.
func (s Secrets) Path(deviceID string) string {
	return filepath.Join(s.dir, secretPrefix+deviceID+secretSuffix)
}

// Add makes and stores a new secret. It never replaces one, unless rotate is
// set, and then there must be one.
func (s Secrets) Add(deviceID string, rotate bool) (*Secret, error) {
	if !netauth.ValidDeviceID(deviceID) {
		return nil, ErrBadDeviceID
	}
	put := localfile.CreateOwnerOnly
	if rotate {
		if _, err := s.Load(deviceID); errors.Is(err, ErrNoSecret) || errors.Is(err, errOtherDevice) {
			return nil, err
		}
		put = localfile.WriteOwnerOnly
	}
	sec := &Secret{CreatedAt: time.Now().UTC().Truncate(time.Second)}
	if _, err := rand.Read(sec.raw[:]); err != nil {
		return nil, err
	}
	sec.Text = base64.RawURLEncoding.EncodeToString(sec.raw[:])
	data, err := json.MarshalIndent(secretFile{1, deviceID, sec.Text, sec.CreatedAt}, "", "  ")
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if err := put(s.Path(deviceID), data); err != nil {
		if errors.Is(err, fs.ErrExist) {
			// A file system that ignores case keeps one file for two ids that
			// differ only in case: say so, rather than "already has a secret".
			if _, lerr := s.Load(deviceID); errors.Is(lerr, errOtherDevice) {
				return nil, errOtherDevice
			}
			return nil, ErrSecretExists
		}
		return nil, err
	}
	return sec, nil
}

// Load reads a device's secret. A file that anyone but its owner can use is
// refused, never repaired.
func (s Secrets) Load(deviceID string) (*Secret, error) {
	if !netauth.ValidDeviceID(deviceID) {
		return nil, ErrBadDeviceID
	}
	path := s.Path(deviceID)
	if err := localfile.CheckOwnerOnly(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNoSecret
		}
		return nil, err
	}
	fh, err := localfile.OpenRead(path)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(fh, maxSecretFileBytes))
	_ = fh.Close()
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var f secretFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Version != 1 {
		return nil, errSecretInvalid
	}
	if f.DeviceID != deviceID {
		if strings.EqualFold(f.DeviceID, deviceID) {
			return nil, errOtherDevice
		}
		return nil, errSecretInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(f.Secret)
	if err != nil || len(raw) != secretBytes {
		return nil, errSecretInvalid
	}
	defer clear(raw)
	return &Secret{Text: f.Secret, CreatedAt: f.CreatedAt, raw: [secretBytes]byte(raw)}, nil
}

// List returns the ids of the devices that have a file, sorted. It opens
// none of them.
func (s Secrets) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("shared secrets: %w", err)
	}
	var ids []string
	for _, e := range entries {
		id, ok := strings.CutPrefix(e.Name(), secretPrefix)
		if !ok {
			continue
		}
		if id, ok = strings.CutSuffix(id, secretSuffix); ok && netauth.ValidDeviceID(id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// Remove deletes a device's secret.
func (s Secrets) Remove(deviceID string) error {
	if !netauth.ValidDeviceID(deviceID) {
		return ErrBadDeviceID
	}
	if _, err := s.Load(deviceID); errors.Is(err, errOtherDevice) {
		return err
	}
	err := os.Remove(s.Path(deviceID))
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNoSecret
	}
	return err
}
