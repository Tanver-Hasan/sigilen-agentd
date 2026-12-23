// Package radius is the agent's RADIUS interface (preview): a UDP server for
// network devices on the customer network (VPN gateways, firewalls) whose
// sign-ins the Sigilen tenant decides (package netauth). It is off unless
// "run" gets a RADIUS config.
//
// # What it answers
//
// An Access-Request with a User-Password (PAP) and a valid
// Message-Authenticator, from a source address of a device that the tenant
// lists as enabled and for which this host holds the shared secret. CHAP,
// MS-CHAP and EAP are answered with Access-Reject.
//
// It drops everything else without an answer: an unknown source, a missing
// or wrong Message-Authenticator, a malformed packet, a device over its rate,
// and everything at all while the tenant has not confirmed the device list
// for MaxListAge.
//
// # What it decides
//
// Nothing. Only a verified "allow" of the tenant for exactly this request
// becomes Access-Accept, "deny" Access-Reject and "challenge"
// Access-Challenge. Without a verified decision there is no answer, so the
// device can try another agent host. There is no cached or offline decision.
//
// An Access-Challenge asks for a code, or shows a number to type into the
// Sigilen app. Every request is answered at once: none waits for a phone.
// The challenge's State belongs to the tenant, which spends it once, binds
// it to device and user and limits how often it asks again. This package
// only carries it, so any agent host can carry any step.
//
// Attributes that give a session privileges (VLAN, Service-Type, vendor
// attributes) need the consent of this host's config
// (Config.ReturnedAttributes) besides the tenant's. An allow with an
// attribute that is unknown or not permitted gets no answer, never an
// Access-Accept without it.
//
// A retransmitted request gets the stored answer; it never causes a second
// decision (see answers).
//
// # Exception to the loopback rule
//
// This is the only listener of the agent that may bind a non-loopback
// address (owner decision, 23 December 2026). The config must name the exact
// address; an unspecified one needs allow_all_interfaces.
//
// # Secrets
//
// The device's shared secret lives in an owner-only file (Secrets). A user's
// password is held only while its request is decided, and is never logged or
// stored. Logs and status carry the device id, codes, counts and durations:
// never a user name, password, State, secret, challenge number, attribute
// value or client address.
package radius

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
)

// Defaults and limits of the config.
const (
	DefaultPort          = 1812
	DefaultWorkers       = 32
	MaxWorkers           = 256
	DefaultRatePerMinute = 300
	MaxRatePerMinute     = 6000
	maxConfigBytes       = 64 << 10
)

// EnvConfig names the config file when --radius-config is not given.
const EnvConfig = "SIGILEN_RADIUS_CONFIG"

// RefreshInterval is how often the device list is refreshed, MaxListAge how
// long a list that the tenant did not confirm stays in force.
const (
	RefreshInterval = 60 * time.Second
	MaxListAge      = 10 * time.Minute
)

// Config is the RADIUS config file (JSON, strict). It holds no secret.
type Config struct {
	// BindAddress is the IP address to listen on.
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	// AllowAllInterfaces permits the unspecified address (0.0.0.0 or ::).
	AllowAllInterfaces bool   `json:"allow_all_interfaces"`
	Issuer             string `json:"issuer"`
	ConnectorID        string `json:"connector_id"`
	// Workers bounds the requests decided at the same time.
	Workers int `json:"workers"`
	// RatePerMinute bounds the requests of one device.
	RatePerMinute int `json:"rate_per_minute"`
	// ReturnedAttributes permits the tenant to return privileged attributes
	// in an Access-Accept. An allow that carries another one gets no answer.
	ReturnedAttributes netauth.Permits `json:"returned_attributes"`

	addr netip.AddrPort
}

var connectorIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// LoadConfig reads and validates a config file.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxConfigBytes {
		return nil, errors.New("file is too large")
	}
	return ParseConfig(raw)
}

// ParseConfig validates a config and fills its defaults.
func ParseConfig(raw []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid JSON: data after the object")
	}
	if c.BindAddress == "" {
		return nil, errors.New("bind_address is required: name the exact address of this host that the devices use")
	}
	ip, err := netip.ParseAddr(c.BindAddress)
	if err != nil {
		return nil, fmt.Errorf("bind_address %q must be an IP address", c.BindAddress)
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() && !c.AllowAllInterfaces {
		return nil, errors.New("bind_address is every interface of this host: name one address, or set allow_all_interfaces to true")
	}
	if ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return nil, fmt.Errorf("bind_address %q must be an address of this host", c.BindAddress)
	}
	if err := inRange("port", &c.Port, DefaultPort, 65535); err != nil {
		return nil, err
	}
	if err := inRange("workers", &c.Workers, DefaultWorkers, MaxWorkers); err != nil {
		return nil, err
	}
	if err := inRange("rate_per_minute", &c.RatePerMinute, DefaultRatePerMinute, MaxRatePerMinute); err != nil {
		return nil, err
	}
	if err := netauth.CheckIssuer(c.Issuer); err != nil {
		return nil, err
	}
	if !connectorIDPattern.MatchString(c.ConnectorID) {
		return nil, errors.New("connector_id is missing or not a connector id")
	}
	if c.ReturnedAttributes, err = c.ReturnedAttributes.Normalize(); err != nil {
		return nil, fmt.Errorf("returned_attributes: %w", err)
	}
	c.addr = netip.AddrPortFrom(ip, uint16(c.Port))
	return &c, nil
}

func inRange(name string, v *int, def, most int) error {
	if *v == 0 {
		*v = def
	}
	if *v < 1 || *v > most {
		return fmt.Errorf("%s must be between 1 and %d", name, most)
	}
	return nil
}

// Addr is the address to listen on.
func (c *Config) Addr() netip.AddrPort { return c.addr }

// Listen opens the UDP socket at addr.
func Listen(ctx context.Context, addr netip.AddrPort) (*net.UDPConn, error) {
	network := "udp"
	if addr.Addr().Is4() {
		network = "udp4"
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, network, addr.String())
	if err != nil {
		return nil, fmt.Errorf("radius: %w", err)
	}
	return pc.(*net.UDPConn), nil
}
