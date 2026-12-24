// Package ldapserver is the agent's LDAP interface (preview): an LDAPS server
// for applications on the customer network that can only sign people in and
// look them up over LDAP. The Sigilen tenant decides every bind and answers
// every search (package netauth). It is off unless "run" gets an LDAP config.
//
// # What it answers
//
// TLS connections from a source address of an application that the tenant
// lists. Every other connection is closed before the TLS handshake, and so
// is every one while the tenant has not confirmed the list for MaxListAge.
// There is no clear-text port and no StartTLS.
//
// A simple bind as the application's service account or as a person, a
// search below the application's base DN, and "Who am I". A person's
// connection reads that person's own entry only. Before a bind only the root
// DSE can be read. Writes, compare, password changes, SASL, anonymous binds
// and LDAPv2 are refused.
//
// # What it decides
//
// Nothing about people. A bind succeeds only on the tenant's verified "allow"
// for exactly this bind, and every entry comes from an answer the tenant
// signed for exactly this search. There is no copy of the directory, no
// cached bind and no retry: without a verified answer the result is
// unavailable (52). The agent alone parses DNs and turns them into typed
// references; the tenant alone evaluates filters.
//
// # Exception to the loopback rule
//
// This and package radius are the only listeners of the agent that may bind a
// non-loopback address (owner decision, 23 December 2026). The config must
// name the exact address; an unspecified one needs allow_all_interfaces.
//
// # Certificate
//
// TLS is crypto/tls with a minimum of TLS 1.2 and its defaults otherwise. The
// operator supplies the certificate and its owner-only key file; both are
// read again every minute. The listener stops when the certificate expires.
//
// # Secrets
//
// A password is held only while its bind is decided. Logs and status carry
// the application id, codes, counts and durations: never a DN, a uid, a
// filter, an attribute value, a password, a session, a cursor, a certificate
// subject or a client address.
package ldapserver

import (
	"errors"
	"net/netip"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/listener"
)

// Defaults and limits of the config.
const (
	DefaultPort = 636
	// MaxConnections is the default as well: a config can only lower it.
	MaxConnections = 256
	// DefaultRatePerMinute keeps one application below what the tenant takes
	// from the whole connector, 600 binds and 1,200 searches a minute. The
	// gate also lets a minute's worth through at once, so that an application
	// can reach twice this number in one minute.
	DefaultRatePerMinute = 200
	MaxRatePerMinute     = 6000
)

// EnvConfig names the config file when --ldap-config is not given.
const EnvConfig = "SIGILEN_LDAP_CONFIG"

// RefreshInterval is how often the list of applications is refreshed,
// MaxListAge how long a list that the tenant did not confirm stays in force,
// CertificateInterval how often the certificate files are read again.
const (
	RefreshInterval     = 60 * time.Second
	MaxListAge          = 10 * time.Minute
	CertificateInterval = 60 * time.Second
)

// Config is the LDAP config file (JSON, strict). It holds no secret.
type Config struct {
	// BindAddress is the IP address to listen on.
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	// AllowAllInterfaces permits the unspecified address (0.0.0.0 or ::).
	AllowAllInterfaces bool      `json:"allow_all_interfaces"`
	Issuer             string    `json:"issuer"`
	ConnectorID        string    `json:"connector_id"`
	TLS                TLSConfig `json:"tls"`
	MaxConnections     int       `json:"max_connections"`
	// RatePerMinute bounds the tenant calls of one application.
	RatePerMinute int `json:"rate_per_minute"`

	addr netip.AddrPort
}

// TLSConfig names the PEM files of the listener's certificate.
type TLSConfig struct {
	CertificateFile string `json:"certificate_file"`
	// KeyFile must be owner-only.
	KeyFile string `json:"key_file"`
}

// LoadConfig reads and validates a config file.
func LoadConfig(path string) (*Config, error) {
	raw, err := listener.ReadConfig(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(raw)
}

// ParseConfig validates a config and fills its defaults.
func ParseConfig(raw []byte) (*Config, error) {
	var c Config
	if err := listener.DecodeConfig(raw, &c); err != nil {
		return nil, err
	}
	ip, err := listener.BindAddress(c.BindAddress, c.AllowAllInterfaces)
	if err != nil {
		return nil, err
	}
	if err := listener.InRange("port", &c.Port, DefaultPort, 65535); err != nil {
		return nil, err
	}
	if err := listener.InRange("max_connections", &c.MaxConnections, MaxConnections, MaxConnections); err != nil {
		return nil, err
	}
	if err := listener.InRange("rate_per_minute", &c.RatePerMinute, DefaultRatePerMinute, MaxRatePerMinute); err != nil {
		return nil, err
	}
	if err := listener.CheckTenant(c.Issuer, c.ConnectorID); err != nil {
		return nil, err
	}
	if c.TLS.CertificateFile == "" || c.TLS.KeyFile == "" {
		return nil, errors.New("tls.certificate_file and tls.key_file are required")
	}
	c.addr = netip.AddrPortFrom(ip, uint16(c.Port))
	return &c, nil
}

// Addr is the address to listen on.
func (c *Config) Addr() netip.AddrPort { return c.addr }
