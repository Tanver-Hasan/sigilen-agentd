// Package keystore holds the signing keys of a computer that uses Sigilen
// computer login: one device key and one key for each person who set the
// computer up. Every key is ECDSA P-256 and signs ES256 only.
//
// Callers see a Key: a crypto.Signer that go-jose uses through its
// cryptosigner package, with the public half and the RFC 7638 thumbprint.
// No method returns a private key, so a backend whose keys cannot leave a
// chip fits the same interface.
//
// # Backends
//
//   - software (this file's only implemented backend, software.go): the
//     private key is a file that only its owner can read
//     (internal/localfile). Whoever can read that file, an administrator or
//     a stolen unencrypted disk included, can copy the key to another
//     computer. It is for development, virtual machines and servers without
//     a security chip, and it is reported to the tenant as the binding
//     "software", the weaker one, so a tenant policy can refuse it.
//   - tpm (TPM 2.0 on Windows and Linux): NOT IMPLEMENTED.
//   - secure_enclave (Apple Secure Enclave): NOT IMPLEMENTED.
//
// Selecting a backend that is not implemented returns ErrNotImplemented.
// There is no fallback to software: a caller that asked for a chip never
// gets a file key by surprise.
package keystore

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"regexp"

	jose "github.com/go-jose/go-jose/v4"
)

// Binding names where a key lives. The values are the wire format's.
type Binding string

// Bindings.
const (
	BindingSoftware      Binding = "software"
	BindingTPM           Binding = "tpm"
	BindingSecureEnclave Binding = "secure_enclave"
)

// Errors.
var (
	ErrNotImplemented = errors.New("this key store is not implemented yet; only \"software\" is available")
	ErrUnknownBackend = errors.New("unknown key store")
	ErrNotFound       = errors.New("the signing key does not exist on this computer")
	ErrExists         = errors.New("a signing key with this label already exists")
	ErrBadLabel       = errors.New("invalid key label")
)

// Key is a handle to one signing key. Sign follows crypto.Signer for ECDSA:
// it takes a SHA-256 digest and returns an ASN.1 signature.
type Key interface {
	crypto.Signer
	// Label is the name the key was created with.
	Label() string
	// KID is the RFC 7638 SHA-256 thumbprint, base64url without padding.
	KID() string
	// PublicJWK is the public key with kty, crv, x and y only.
	PublicJWK() jose.JSONWebKey
}

// Store creates and finds keys. Create never replaces a key. Delete of a
// missing key returns ErrNotFound. List returns labels in order.
type Store interface {
	Binding() Binding
	Create(label string) (Key, error)
	Open(label string) (Key, error)
	Delete(label string) error
	List() ([]string, error)
}

// Open returns the store for binding. dir is where a backend keeps its
// files; a hardware backend may keep key handles there.
func Open(binding Binding, dir string) (Store, error) {
	switch binding {
	case BindingSoftware:
		return newSoftware(dir), nil
	case BindingTPM, BindingSecureEnclave:
		// Not implemented: each backend gets its own file and a case here.
		return nil, ErrNotImplemented
	}
	return nil, ErrUnknownBackend
}

// labelPattern keeps a label usable as a file name on every system.
var labelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

func checkLabel(label string) error {
	if !labelPattern.MatchString(label) {
		return ErrBadLabel
	}
	return nil
}

// Thumbprint returns the key id of a P-256 public key.
func Thumbprint(pub *ecdsa.PublicKey) (string, error) {
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}
