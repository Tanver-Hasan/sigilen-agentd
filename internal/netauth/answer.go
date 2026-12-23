package netauth

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	josejson "github.com/go-jose/go-jose/v4/json"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/reqauth"
)

// Result is a decision's value.
type Result string

// The three decisions.
const (
	Allow     Result = "allow"
	Deny      Result = "deny"
	Challenge Result = "challenge"
)

// Decision is a verified decision.
type Decision struct {
	Result Result
	// Attributes come with an Allow only.
	Attributes Attributes
	// Prompt and State come with a Challenge: the tenant's prompt code, and
	// what the device sends back.
	Prompt string
	State  string
	// Text is what the person sees, with a Challenge or a Deny.
	Text string
}

// Attributes are what an allow hands to the device. Every value is within
// the limits of the format, and the privileged ones (VLAN, ServiceType,
// Vendor) are permitted by this host.
type Attributes struct {
	Class      string
	ClassExtra []string
	FilterIDs  []string
	// SessionTimeout and IdleTimeout are seconds, 0 for none.
	SessionTimeout uint32
	IdleTimeout    uint32
	// ServiceType is one of the ServiceType constants, "" for none.
	ServiceType string
	// VLAN is a VLAN number or name, "" for none.
	VLAN   string
	Vendor []VendorAttribute
}

// Service types.
const (
	ServiceTypeLogin          = "login"
	ServiceTypeFramed         = "framed"
	ServiceTypeAdministrative = "administrative"
	ServiceTypeNASPrompt      = "nas_prompt"
)

// VendorAttribute is one vendor-specific attribute.
type VendorAttribute struct {
	Vendor uint32
	Type   byte
	// Integer says that the value is Number, not Text.
	Integer bool
	Text    string
	Number  uint32
}

// numberMark is where a prompt's text has the number.
const numberMark = "{number}"

// The texts a person may see at the device. The tenant sends a code; no text
// of its own ever reaches the device. The one variable part is a push
// prompt's number, and only as exactly six digits.
var prompts = map[string]string{
	"totp_code":    "Enter the code from your authenticator app",
	"push_number":  "Open the Sigilen app on your phone and enter " + numberMark + " there. Then type ok here.",
	"push_waiting": "Not approved yet. Enter " + numberMark + " in the Sigilen app, then type ok here.",
}

// RefusedText goes with an Access-Reject, TryLaterText with one that the
// tenant marked try_later.
const (
	RefusedText  = "Sign-in refused"
	TryLaterText = "Sign-in is not possible right now. Try again in a minute."
)

// Asked identifies the call an answer must belong to.
type Asked struct {
	RequestID string
	DeviceID  string
	// JTI is the request token's jti.
	JTI string
	// Permits is what the request said this host permits.
	Permits Permits
}

// decisionClaims keeps the members with their own rules as raw JSON, so that
// null, or a value of another type, is told apart from an absent member. The
// decoder is go-jose's: names are case-sensitive and must not repeat.
type decisionClaims struct {
	Wire       string              `json:"wire"`
	RequestID  string              `json:"request_id"`
	DeviceID   string              `json:"device_id"`
	ReqJTI     string              `json:"req_jti"`
	Decision   string              `json:"decision"`
	Reply      josejson.RawMessage `json:"reply"`
	Attributes josejson.RawMessage `json:"attributes"`
	Challenge  josejson.RawMessage `json:"challenge"`
}

// VerifyDecision checks a decision against the call it must answer. A value
// outside the format makes the whole decision unusable: an allow without a
// VLAN or a Filter-Id that the tenant meant to send could give more access,
// not less.
func (c *Client) VerifyDecision(ctx context.Context, token string, asked Asked) (*Decision, error) {
	var d decisionClaims
	if err := c.open(ctx, token, TypeDecision, &d); err != nil {
		return nil, err
	}
	switch {
	case d.ReqJTI == "" || d.ReqJTI != asked.JTI:
		return nil, fail("req_jti_mismatch")
	case d.RequestID == "" || d.RequestID != asked.RequestID:
		return nil, fail("request_id_mismatch")
	case d.DeviceID == "" || d.DeviceID != asked.DeviceID:
		return nil, fail("device_id_mismatch")
	case d.Wire != Wire:
		return nil, fail(ReasonWireMismatch)
	}
	out := &Decision{Result: Result(d.Decision)}
	switch out.Result {
	case Allow:
		if d.Challenge != nil {
			return nil, fail("bad_decision")
		}
		if d.Attributes == nil {
			return out, nil
		}
		if !out.Attributes.parse(d.Attributes) {
			return nil, fail("bad_attributes")
		}
		if !out.Attributes.permitted(asked.Permits) {
			return nil, fail("attribute_not_permitted")
		}
		return out, nil
	case Deny:
		out.Text = RefusedText
		if d.Reply == nil {
			return out, nil
		}
		reply, ok := value[string](d.Reply)
		switch {
		case ok && reply == "denied":
		case ok && reply == "try_later":
			out.Text = TryLaterText
		default:
			return nil, fail("bad_reply")
		}
		return out, nil
	case Challenge:
		if !out.challenge(d.Challenge) {
			return nil, fail("bad_challenge")
		}
		return out, nil
	}
	return nil, fail("bad_decision")
}

// value decodes one JSON value of exactly type T; null is none.
func value[T any](raw josejson.RawMessage) (v T, ok bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return v, false
	}
	return v, josejson.Unmarshal(raw, &v) == nil
}

// member returns the member name of a JSON object, with ok false when it is
// not of type T.
func member[T any](object map[string]josejson.RawMessage, name string) (T, bool) {
	return value[T](object[name])
}

func (d *Decision) challenge(raw josejson.RawMessage) bool {
	object, ok := value[map[string]josejson.RawMessage](raw)
	if !ok {
		return false
	}
	state, okState := member[string](object, "state")
	prompt, okPrompt := member[string](object, "prompt")
	text, known := prompts[prompt]
	if !okState || state == "" || len(state) > maxState || !visibleASCII(state) || !okPrompt || !known {
		return false
	}
	if _, sent := object["number"]; sent != strings.Contains(text, numberMark) {
		return false
	} else if sent {
		number, ok := member[string](object, "number")
		if !ok || !sixDigits(number) {
			return false
		}
		text = strings.Replace(text, numberMark, number, 1)
	}
	d.Prompt, d.State, d.Text = prompt, state, text
	return true
}

func sixDigits(s string) bool { return len(s) == 6 && digits(s) }

func digits(s string) bool { return strings.Trim(s, "0123456789") == "" }

// text reads a string of 1 to most printable ASCII characters.
func text(raw josejson.RawMessage, most int) (string, bool) {
	s, ok := value[string](raw)
	return s, ok && s != "" && len(s) <= most && printableASCII(s)
}

// texts reads a list of at most count such strings.
func texts(raw josejson.RawMessage, count, most int) ([]string, bool) {
	list, ok := value[[]josejson.RawMessage](raw)
	if !ok || len(list) > count {
		return nil, false
	}
	var out []string
	for _, item := range list {
		s, ok := text(item, most)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// integer reads a whole number from least to most.
func integer(raw josejson.RawMessage, least, most int64) (uint32, bool) {
	n, ok := value[int64](raw)
	return uint32(n), ok && n >= least && n <= most
}

// parse reads the attributes claim. It is false for an unknown member, a
// member of another type and a value outside its limits.
func (a *Attributes) parse(raw josejson.RawMessage) bool {
	object, ok := value[map[string]josejson.RawMessage](raw)
	if !ok {
		return false
	}
	for name, raw := range object {
		ok := false
		switch name {
		case "class":
			a.Class, ok = text(raw, maxClass)
		case "class_extra":
			a.ClassExtra, ok = texts(raw, maxClassExtra, maxClass)
		case "filter_id":
			a.FilterIDs, ok = texts(raw, maxFilterIDs, maxFilterID)
		case "session_timeout":
			a.SessionTimeout, ok = integer(raw, 1, math.MaxUint32)
		case "idle_timeout":
			a.IdleTimeout, ok = integer(raw, 1, math.MaxUint32)
		case "service_type":
			a.ServiceType, ok = value[string](raw)
			switch a.ServiceType {
			case ServiceTypeLogin, ServiceTypeFramed, ServiceTypeAdministrative, ServiceTypeNASPrompt:
			default:
				ok = false
			}
		case "vlan":
			a.VLAN, ok = text(raw, maxVLAN)
			ok = ok && validVLAN(a.VLAN)
		case "vsa":
			a.Vendor, ok = vendorAttributes(raw)
		}
		if !ok {
			return false
		}
	}
	return true
}

// validVLAN takes a name without a space, or a number from 1 to 4094.
func validVLAN(s string) bool {
	if !visibleASCII(s) {
		return false
	}
	if !digits(s) {
		return true
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return err == nil && n >= 1 && n <= maxVLANNumber
}

func vendorAttributes(raw josejson.RawMessage) ([]VendorAttribute, bool) {
	list, ok := value[[]josejson.RawMessage](raw)
	if !ok || len(list) > maxVendorAttrs {
		return nil, false
	}
	var out []VendorAttribute
	for _, item := range list {
		// Exactly the four members that are read here.
		object, ok := value[map[string]josejson.RawMessage](item)
		if !ok || len(object) != 4 {
			return nil, false
		}
		vendor, okVendor := integer(object["vendor"], 1, maxVendorID)
		kind, okKind := integer(object["type"], 1, math.MaxUint8)
		format, okFormat := member[string](object, "format")
		if !okVendor || vendor == VendorMicrosoft || !okKind || !okFormat {
			return nil, false
		}
		v := VendorAttribute{Vendor: vendor, Type: byte(kind)}
		switch format {
		case "string":
			v.Text, ok = text(object["value"], maxVendorString)
		case "integer":
			v.Integer = true
			v.Number, ok = integer(object["value"], 0, math.MaxUint32)
		default:
			ok = false
		}
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

// permitted reports whether this host lets the tenant return every
// privileged attribute in a.
func (a *Attributes) permitted(p Permits) bool {
	if a.VLAN != "" && !p.VLAN || a.ServiceType != "" && !p.ServiceType {
		return false
	}
	for _, v := range a.Vendor {
		if v.Vendor == VendorMicrosoft || !slices.Contains(p.VendorIDs, v.Vendor) {
			return false
		}
	}
	return true
}

type configClaims struct {
	Wire    string `json:"wire"`
	ReqJTI  string `json:"req_jti"`
	Devices *[]struct {
		ID                string   `json:"id"`
		SecretFingerprint string   `json:"secret_fingerprint"`
		SourceAddresses   []string `json:"source_addresses"`
		MFAMode           string   `json:"mfa_mode"`
		Enabled           bool     `json:"enabled"`
	} `json:"devices"`
}

// VerifyConfig checks a device list against the request token that asked for
// it. A list that is too long or names a device twice is refused whole. An
// entry with another fault is left out, so one bad entry does not stop the
// other devices.
func (c *Client) VerifyConfig(ctx context.Context, token, reqJTI string) (devices []Device, invalid int, err error) {
	var cc configClaims
	if err := c.open(ctx, token, TypeConfig, &cc); err != nil {
		return nil, 0, err
	}
	if cc.ReqJTI == "" || cc.ReqJTI != reqJTI {
		return nil, 0, fail("req_jti_mismatch")
	}
	if cc.Wire != Wire {
		return nil, 0, fail(ReasonWireMismatch)
	}
	if cc.Devices == nil || len(*cc.Devices) > MaxDevices {
		return nil, 0, fail("bad_device_list")
	}
	seen := map[string]bool{}
	for _, e := range *cc.Devices {
		if seen[e.ID] {
			return nil, 0, fail("bad_device_list")
		}
		seen[e.ID] = true
		d := Device{ID: e.ID, SecretFingerprint: e.SecretFingerprint, MFAMode: e.MFAMode, Enabled: e.Enabled}
		ok := ValidDeviceID(e.ID) && knownMFAMode(e.MFAMode)
		if fp, err := base64.RawURLEncoding.Strict().DecodeString(e.SecretFingerprint); err != nil || len(fp) != 32 {
			ok = false
		}
		for _, s := range e.SourceAddresses {
			p, valid := parseSource(s)
			ok = ok && valid
			d.Sources = append(d.Sources, p)
		}
		if !ok {
			invalid++
			continue
		}
		devices = append(devices, d)
	}
	return devices, invalid, nil
}

// parseSource reads an IP address or a CIDR range.
func parseSource(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	return p.Masked(), !p.Addr().Is4In6()
}

// open verifies a signed answer's header, signature and common claims and
// decodes the others into claims.
func (c *Client) open(ctx context.Context, token, typ string, claims any) error {
	var std jwt.Claims
	if err := c.keys.Verify(ctx, token, typ, &std, claims); err != nil {
		var re *reqauth.Error
		if errors.As(err, &re) {
			return fail(re.Reason)
		}
		return fail("bad_signature")
	}
	now := c.now()
	switch {
	case std.Issuer != c.issuer:
		return fail("bad_iss")
	case len(std.Audience) != 1 || std.Audience[0] != c.connector:
		return fail("bad_aud")
	case std.Expiry == nil || std.IssuedAt == nil:
		return fail("missing_exp_or_iat")
	}
	iat, exp := std.IssuedAt.Time(), std.Expiry.Time()
	switch life := exp.Sub(iat); {
	case life <= 0 || life > answerLifetime:
		return fail("lifetime_too_long")
	case now.After(exp.Add(clockSkew)):
		return fail("expired")
	case iat.After(now.Add(clockSkew)):
		return fail("iat_in_future")
	case std.NotBefore != nil && now.Add(clockSkew).Before(std.NotBefore.Time()):
		return fail("not_yet_valid")
	case std.ID == "" || len(std.ID) > maxJTI:
		return fail("missing_jti")
	}
	return nil
}
