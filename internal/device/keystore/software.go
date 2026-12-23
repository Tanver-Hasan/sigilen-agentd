package keystore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

const (
	keySuffix       = ".key"
	scalarSize      = 32
	maxKeyFileBytes = 4 << 10
)

// software keeps each key in <dir>/<label>.key, written owner-only and
// exclusively through localfile and refused on load (never repaired) when
// anyone but its owner can use it.
type software struct{ dir string }

func newSoftware(dir string) *software { return &software{dir: dir} }

type keyFile struct {
	Version    int       `json:"version"`
	Alg        string    `json:"alg"`
	PrivateKey string    `json:"private_key"`
	CreatedAt  time.Time `json:"created_at"`
}

// softwareKey does not embed the private key, so printing or marshalling a
// Key never shows it.
type softwareKey struct {
	label, kid string
	sign       func(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
	pub        *ecdsa.PublicKey
}

func (k *softwareKey) Label() string              { return k.label }
func (k *softwareKey) KID() string                { return k.kid }
func (k *softwareKey) Public() crypto.PublicKey   { return k.pub }
func (k *softwareKey) PublicJWK() jose.JSONWebKey { return jose.JSONWebKey{Key: k.pub} }

func (k *softwareKey) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != crypto.SHA256.Size() {
		return nil, errors.New("keystore: only SHA-256 digests are signed")
	}
	return k.sign(r, digest, opts)
}

func newSoftwareKey(label string, priv *ecdsa.PrivateKey) (*softwareKey, error) {
	kid, err := Thumbprint(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &softwareKey{label: label, kid: kid, sign: priv.Sign, pub: &priv.PublicKey}, nil
}

func (s *software) Binding() Binding { return BindingSoftware }

func (s *software) path(label string) string { return filepath.Join(s.dir, label+keySuffix) }

func (s *software) Create(label string) (Key, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := priv.Bytes()
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	data, err := json.MarshalIndent(keyFile{Version: 1, Alg: string(jose.ES256),
		PrivateKey: base64.RawURLEncoding.EncodeToString(raw), CreatedAt: time.Now().UTC()}, "", "  ")
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if err := localfile.CreateOwnerOnly(s.path(label), data); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, ErrExists
		}
		return nil, fmt.Errorf("signing key: %w", err)
	}
	return newSoftwareKey(label, priv)
}

func (s *software) Open(label string) (Key, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	path := s.path(label)
	if err := localfile.CheckOwnerOnly(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("signing key: %w", err)
	}
	fh, err := localfile.OpenRead(path)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(fh, maxKeyFileBytes+1))
	_ = fh.Close()
	defer clear(data)
	if err != nil || len(data) > maxKeyFileBytes {
		return nil, errors.New("signing key: the key file could not be read")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f keyFile
	// The decoder's error is not passed on: it may quote the file.
	if err := dec.Decode(&f); err != nil || f.Version != 1 || f.Alg != string(jose.ES256) {
		return nil, errors.New("signing key: the key file is not valid")
	}
	raw, err := base64.RawURLEncoding.DecodeString(f.PrivateKey)
	defer clear(raw)
	if err != nil || len(raw) != scalarSize {
		return nil, errors.New("signing key: the key file is not valid")
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, errors.New("signing key: the key file is not valid")
	}
	return newSoftwareKey(label, priv)
}

func (s *software) Delete(label string) error {
	if err := checkLabel(label); err != nil {
		return err
	}
	err := os.Remove(s.path(label))
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

func (s *software) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		label, ok := strings.CutSuffix(e.Name(), keySuffix)
		if ok && !e.IsDir() && checkLabel(label) == nil {
			out = append(out, label)
		}
	}
	slices.Sort(out)
	return out, nil
}
