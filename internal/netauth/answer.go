package netauth

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"net/netip"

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
	// Class, FilterIDs and SessionTimeout (seconds, 0 for none) come with an
	// Allow only.
	Class          string
	FilterIDs      []string
	SessionTimeout uint32
	// State and Text come with a Challenge: what the device sends back, and
	// what the person sees.
	State string
	Text  string
}

// The texts a person may see at the device. The tenant sends a code; no text
// of its own ever reaches the device.
var prompts = map[string]string{"totp_code": "Enter the code from your authenticator app"}

// RefusedText goes with every Access-Reject.
const RefusedText = "Sign-in refused"

// Asked identifies the call an answer must belong to.
type Asked struct {
	RequestID string
	DeviceID  string
	// JTI is the request token's jti.
	JTI string
}

type decisionClaims struct {
	RequestID  string `json:"request_id"`
	DeviceID   string `json:"device_id"`
	ReqJTI     string `json:"req_jti"`
	Decision   string `json:"decision"`
	Attributes *struct {
		Class          *string  `json:"class"`
		FilterID       []string `json:"filter_id"`
		SessionTimeout *int64   `json:"session_timeout"`
	} `json:"attributes"`
	Challenge *struct {
		State  string `json:"state"`
		Prompt string `json:"prompt"`
	} `json:"challenge"`
}

// VerifyDecision checks a decision against the call it must answer. A value
// outside the format makes the whole decision unusable: an allow without a
// Filter-Id that the tenant meant to send could give more access, not less.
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
	}
	switch out := (&Decision{Result: Result(d.Decision)}); out.Result {
	case Allow:
		if d.Challenge != nil {
			return nil, fail("bad_decision")
		}
		if a := d.Attributes; a != nil {
			if a.Class != nil {
				out.Class = *a.Class
				if out.Class == "" || len(out.Class) > maxClass || !printableASCII(out.Class) {
					return nil, fail("bad_attributes")
				}
			}
			if len(a.FilterID) > maxFilterIDs {
				return nil, fail("bad_attributes")
			}
			for _, f := range a.FilterID {
				if f == "" || len(f) > maxFilterID || !printableASCII(f) {
					return nil, fail("bad_attributes")
				}
			}
			out.FilterIDs = a.FilterID
			if s := a.SessionTimeout; s != nil {
				if *s < 1 || *s > math.MaxUint32 {
					return nil, fail("bad_attributes")
				}
				out.SessionTimeout = uint32(*s)
			}
		}
		return out, nil
	case Deny:
		return out, nil
	case Challenge:
		if d.Challenge == nil || d.Challenge.State == "" || len(d.Challenge.State) > maxState || !printableASCII(d.Challenge.State) {
			return nil, fail("bad_challenge")
		}
		text, ok := prompts[d.Challenge.Prompt]
		if !ok {
			return nil, fail("bad_challenge")
		}
		out.State, out.Text = d.Challenge.State, text
		return out, nil
	}
	return nil, fail("bad_decision")
}

type configClaims struct {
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
		ok := ValidDeviceID(e.ID) && (e.MFAMode == MFAChallenge || e.MFAMode == MFAAppended || e.MFAMode == MFAPasswordOnly)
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
