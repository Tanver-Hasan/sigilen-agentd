package ldapserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

// Codes of a certificate that cannot be used.
const (
	CertificateUnreadable  = "certificate_unreadable"
	CertificateKeyAccess   = "key_file_access"
	CertificateKeyError    = "key_unreadable"
	CertificateMismatch    = "certificate_key_mismatch"
	CertificateNotYetValid = "certificate_not_yet_valid"
	CertificateExpired     = "certificate_expired"
)

const maxCertificateBytes = 1 << 20

// CertificateError says why a certificate cannot be used.
type CertificateError struct {
	Kind string
	err  error
}

func (e *CertificateError) Error() string { return e.err.Error() }
func (e *CertificateError) Unwrap() error { return e.err }

func readPEM(path string) ([]byte, error) {
	f, err := localfile.OpenRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCertificateBytes+1))
	if err == nil && len(raw) > maxCertificateBytes {
		err = errors.New("file is too large")
	}
	return raw, err
}

// LoadCertificate reads the certificate with its chain and its key, which
// must be owner-only and belong together. It does not look at the dates.
func LoadCertificate(files TLSConfig) (*tls.Certificate, *CertificateError) {
	chain, err := readPEM(files.CertificateFile)
	if err != nil {
		return nil, &CertificateError{CertificateUnreadable, fmt.Errorf("certificate file: %w", err)}
	}
	if err := localfile.CheckOwnerOnly(files.KeyFile); err != nil {
		kind := CertificateKeyError
		if errors.Is(err, localfile.ErrNotOwnerOnly) {
			kind = CertificateKeyAccess
		}
		return nil, &CertificateError{kind, fmt.Errorf("certificate key file: %w", err)}
	}
	key, err := readPEM(files.KeyFile)
	if err != nil {
		return nil, &CertificateError{CertificateKeyError, fmt.Errorf("certificate key file: %w", err)}
	}
	defer clear(key)
	cert, err := tls.X509KeyPair(chain, key)
	if err != nil {
		// The library's text does not hold any part of the files.
		return nil, &CertificateError{CertificateMismatch, fmt.Errorf("certificate and key: %w", err)}
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, &CertificateError{CertificateMismatch, fmt.Errorf("certificate: %w", err)}
		}
	}
	return &cert, nil
}

// ParseLeaf returns the first certificate of a PEM file.
func ParseLeaf(chain []byte) (*x509.Certificate, error) {
	for block, rest := pem.Decode(chain); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
	return nil, errors.New("the certificate file holds no PEM certificate")
}

// CheckDates returns an error when leaf is not valid at now.
func CheckDates(leaf *x509.Certificate, now time.Time) *CertificateError {
	switch {
	case now.Before(leaf.NotBefore):
		return &CertificateError{CertificateNotYetValid, errors.New("the certificate is not valid yet")}
	case !now.Before(leaf.NotAfter):
		return &CertificateError{CertificateExpired, errors.New("the certificate has expired")}
	}
	return nil
}

// certificates holds the certificate in use.
type certificates struct {
	files TLSConfig
	now   func() time.Time
	cur   atomic.Pointer[tls.Certificate]
}

// reload reads the files. A pair that cannot be used now leaves the current
// one in place, unless there is none.
func (c *certificates) reload() *CertificateError {
	cert, err := LoadCertificate(c.files)
	if err != nil {
		return err
	}
	err = CheckDates(cert.Leaf, c.now())
	if cur := c.cur.Load(); cur == nil || err == nil && !bytes.Equal(bytes.Join(cur.Certificate, nil), bytes.Join(cert.Certificate, nil)) {
		c.cur.Store(cert)
	}
	return err
}

// valid reports whether the certificate in use can be shown to a client.
func (c *certificates) valid() bool {
	cur := c.cur.Load()
	return cur != nil && CheckDates(cur.Leaf, c.now()) == nil
}

// notAfter is the end of the certificate in use, zero without one.
func (c *certificates) notAfter() time.Time {
	if cur := c.cur.Load(); cur != nil {
		return cur.Leaf.NotAfter
	}
	return time.Time{}
}

// tlsConfig is the listener's TLS configuration. Everything that is not
// named here is the default of crypto/tls. A client certificate is asked for
// but not checked against any authority: only its fingerprint counts, for an
// application that pins one.
func (c *certificates) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequestClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !c.valid() {
				return nil, errors.New("ldapserver: no valid certificate")
			}
			return c.cur.Load(), nil
		},
	}
}

// Fingerprint returns the SHA-256 of a certificate as pairs of hex digits
// and in base64url, the form of the Sigilen console.
func Fingerprint(der []byte) (hex, b64 string) {
	sum := sha256.Sum256(der)
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(pairs, ":"), base64.RawURLEncoding.EncodeToString(sum[:])
}

// TrialCertificateLife is the life of a certificate of MakeCertificate.
const TrialCertificateLife = 90 * 24 * time.Hour

var dnsNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// MakeCertificate returns a new P-256 key and a self-signed certificate for
// one DNS name, for trials. It is a server certificate and not a CA.
func MakeCertificate(name string, now time.Time) (certPEM, keyPEM []byte, err error) {
	name = strings.ToLower(name)
	if len(name) > 253 || !dnsNamePattern.MatchString(name) {
		return nil, nil, errors.New("the name must be a DNS name, such as ldap.corp.example.com")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now = now.UTC().Truncate(time.Second)
	template := &x509.Certificate{
		Subject:               pkix.Name{Organization: []string{"Sigilen trial certificate"}},
		DNSNames:              []string{name},
		NotBefore:             now.Add(-time.Minute), // the application's clock may be a little behind
		NotAfter:              now.Add(TrialCertificateLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	// The library picks a random serial number and signs with
	// ECDSA-SHA-256.
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(raw)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), nil
}
