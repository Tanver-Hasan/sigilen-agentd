// Package netauth is the agent's side of network login: the signed calls to
// the Sigilen tenant that decide whether a person may sign in to a network
// device (package radius) or to an application that speaks LDAP (package
// ldapserver), the directory searches of such an application, and the checks
// on the tenant's signed answers.
//
// It is wire format 1.2, a contract with the Sigilen service: change it only
// together with the service. testdata/vectors.json holds worked examples.
// There is no fallback to an older format: a tenant that does not know 1.2
// answers 400 (and 404 on the LDAP routes), and an answer without wire "1.2"
// is refused, so no device and no application is answered until the tenant
// is up to date. On the RADIUS routes 1.2 has the fields and the meaning of
// 1.1.
//
// # Request
//
// Every call is a POST to https://<issuer host>/netauth/v1/... with a JSON
// body of at most MaxBodyBytes and "Authorization: NetAuth <JWT>". The JWT is
// an ES256 compact JWS signed with the agent's interface key (package ifkey);
// its header is alg, kid and typ "sigilen-netauth+jwt". Claims:
//
//	iss          "urn:sigilen:connector:<connector id>"
//	aud          the tenant issuer, byte for byte
//	iat, exp     60 s apart (the tenant accepts at most 120 s)
//	jti          random, new for every request
//	htm          "POST"
//	htu_path     the request path (there is never a query string)
//	body_sha256  base64url without padding, SHA-256 of the exact body
//
// # Answer
//
// 200 with {"decision": "<compact JWS>"} or {"config": "<compact JWS>"},
// signed by the tenant's token signing key (<issuer>/.well-known/jwks.json,
// the issuer comes from the agent's config and never from a token). Common
// claims: iss is the issuer, aud exactly "urn:sigilen:connector:<id>", iat
// and exp at most 60 s apart (30 s clock skew), jti, and req_jti, the jti of
// the request token that asked.
//
// Every answer also carries wire "1.2".
//
// A decision (typ "sigilen-netauth-decision+jwt") also echoes request_id and
// device_id, and decision is exactly "allow", "deny" or "challenge". A
// config (typ "sigilen-netauth-config+jwt") has devices.
//
// Each request says in permits which privileged attributes this host's own
// config lets the tenant return. An allow with a member of attributes that
// this package does not know, that is outside its limits, or that this host
// does not permit is unusable as a whole: without the attribute, the device
// might give more access, not less. Attributes that RADIUS would have to
// encrypt (Tunnel-Password, MPPE keys) and everything of vendor 311 have no
// place in the format.
//
// The state of a challenge is the tenant's: this package passes it on
// unchanged, keeps no memory of it and never decides from it. The tenant
// spends it once and binds it to connector, device and user.
//
// Everything else is an *Error, and the caller then sends no RADIUS answer:
// there is no fallback, no cached decision and no retry. The LDAP calls are
// in ldap.go; they follow the same rules.
package netauth

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Wire format constants.
const (
	// Wire is the format's version.
	Wire = "1.2"
	// Scheme is the Authorization scheme of a request token.
	Scheme = "NetAuth"
	// ConnectorPrefix precedes the connector id in iss and aud.
	ConnectorPrefix = "urn:sigilen:connector:"
	// TypeDecision and TypeConfig are the typ of the tenant's answers.
	TypeDecision = "sigilen-netauth-decision+jwt"
	TypeConfig   = "sigilen-netauth-config+jwt"

	PathDecide = "/netauth/v1/radius/decide"
	PathConfig = "/netauth/v1/config"

	// MaxBodyBytes is the largest request body the tenant accepts.
	MaxBodyBytes = 16 << 10
	// MaxDevices is the most devices a config may list.
	MaxDevices = 200
	// Timeout bounds one call.
	Timeout = 10 * time.Second

	requestLifetime = 60 * time.Second
	answerLifetime  = 60 * time.Second
	clockSkew       = 30 * time.Second

	maxUsername      = 256
	maxPassword      = 128
	maxState         = 200
	maxOptional      = 64
	maxJTI           = 256
	maxClass         = 128
	maxFilterIDs     = 4
	maxFilterID      = 64
	maxClassExtra    = 2
	maxVLAN          = 32
	maxVLANNumber    = 4094
	maxVendorAttrs   = 8
	maxVendorString  = 247
	maxDecisionBytes = 64 << 10
	maxConfigBytes   = 1 << 20
)

// Error is a call without a usable answer. Reason is a stable snake_case
// code, safe to log: it never holds an address, a name or server text.
type Error struct{ Reason string }

func (e *Error) Error() string { return "netauth: " + e.Reason }

// Reasons that say that the tenant and this agent do not speak the same wire
// format.
const (
	// ReasonBadRequest: the tenant answered 400, as one that knows only an
	// older wire format does.
	ReasonBadRequest = "bad_request"
	// ReasonWireMismatch: the signed answer is not of format Wire.
	ReasonWireMismatch = "wire_mismatch"
)

func fail(reason string) error { return &Error{Reason: reason} }

// Reason returns err's code, or "internal".
func Reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return "internal"
}

// MFA modes of a device. The agent only names the mode in its log: the tenant
// alone acts on it.
const (
	MFAChallenge       = "challenge_totp"
	MFAAppended        = "appended_totp"
	MFAPasswordOnly    = "password_only"
	MFAChallengePush   = "challenge_push"
	MFAChallengeEither = "challenge_push_or_totp"
	MFAArmedCode       = "armed_code"
	MFAArmed           = "armed"
)

func knownMFAMode(m string) bool {
	switch m {
	case MFAChallenge, MFAAppended, MFAPasswordOnly, MFAChallengePush, MFAChallengeEither, MFAArmedCode, MFAArmed:
		return true
	}
	return false
}

// Vendor ids (IANA enterprise numbers).
const (
	// VendorMicrosoft is never permitted: its attributes are MS-CHAP and key
	// material.
	VendorMicrosoft = 311
	maxVendorID     = 1<<24 - 1
	maxVendorIDs    = 16
)

// Permits says which privileged attributes this host lets the tenant return.
// The zero value permits none.
type Permits struct {
	VLAN        bool `json:"vlan"`
	ServiceType bool `json:"service_type"`
	// VendorIDs lists vendors whose attributes may be returned.
	VendorIDs []uint32 `json:"vendor_ids"`
}

// Normalize returns p as the wire format wants it, with the vendor ids in
// ascending order and never nil, or an error that names the fault.
func (p Permits) Normalize() (Permits, error) {
	ids := append([]uint32{}, p.VendorIDs...)
	slices.Sort(ids)
	if len(ids) > maxVendorIDs {
		return Permits{}, fmt.Errorf("vendor_ids may list at most %d vendors", maxVendorIDs)
	}
	for i, id := range ids {
		switch {
		case id == VendorMicrosoft:
			return Permits{}, errors.New("vendor_ids must not list 311 (Microsoft): its attributes carry MS-CHAP and key material and are never returned")
		case id < 1 || id > maxVendorID:
			return Permits{}, fmt.Errorf("vendor_ids must be between 1 and %d", maxVendorID)
		case i > 0 && ids[i-1] == id:
			return Permits{}, fmt.Errorf("vendor_ids lists %d twice", id)
		}
	}
	p.VendorIDs = ids
	return p, nil
}

// Device is one network device the tenant lets this agent serve.
type Device struct {
	ID string
	// SecretFingerprint is the base64url SHA-256 of the device's shared
	// secret.
	SecretFingerprint string
	Sources           []netip.Prefix
	MFAMode           string
	Enabled           bool
}

// Matches reports whether addr is one of the device's source addresses.
func (d *Device) Matches(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	for _, p := range d.Sources {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Request is one question to the tenant.
type Request struct {
	DeviceID string
	Username string
	// Password is the user's password, or the answer to a challenge when
	// State is set; only then may it be empty. The caller zeroes it.
	Password []byte
	// State is the state of an earlier challenge, "" for none.
	State string
	// CallingStationID and NASIdentifier are what the device said, "" when it
	// said nothing. They are left out when they do not fit the format.
	CallingStationID string
	NASIdentifier    string
}

// Check returns why the request cannot be sent, or "". A value that is not
// UTF-8 is refused, never altered: JSON could not carry it as sent.
func (r *Request) Check() string {
	switch {
	case r.Username == "":
		return "missing_user_name"
	case len(r.Username) > maxUsername || !utf8.ValidString(r.Username):
		return "invalid_user_name"
	case len(r.Password) == 0 && r.State == "":
		return "missing_password"
	case len(r.Password) > maxPassword || !utf8.Valid(r.Password):
		return "invalid_password"
	case len(r.State) > maxState || !visibleASCII(r.State):
		return "invalid_state"
	}
	return ""
}

// optional returns s when it can be sent as an untrusted hint, else "".
func optional(s string) string {
	if len(s) > maxOptional || !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ""
	}
	return s
}

// printableASCII reports whether s holds only 0x20 to 0x7E.
func printableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// visibleASCII is printableASCII without the space.
func visibleASCII(s string) bool { return printableASCII(s) && !strings.Contains(s, " ") }

// ValidDeviceID reports whether id can name a device on this host: letters,
// digits, dot, underscore and hyphen, at most 128, starting with a letter or
// digit. It becomes part of a file name.
func ValidDeviceID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '_' && c != '-') {
			return false
		}
	}
	return true
}

// ErrIssuer is returned for an issuer that cannot be used.
var ErrIssuer = errors.New("issuer must be an https URL without a user name, query or fragment (http only for a loopback address)")

// checkIssuer returns scheme://host of issuer.
func checkIssuer(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(issuer, "#") {
		return "", ErrIssuer
	}
	loopback := u.Hostname() == "localhost"
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		loopback = ip.IsLoopback()
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback) {
		return "", ErrIssuer
	}
	return u.Scheme + "://" + u.Host, nil
}

// CheckIssuer reports whether issuer can be used.
func CheckIssuer(issuer string) error {
	_, err := checkIssuer(issuer)
	return err
}
