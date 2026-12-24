package netauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	josejson "github.com/go-jose/go-jose/v4/json"
)

// LDAP routes and answer types (wire format 1.2). The tenant answers every
// bind and every part of a search; the agent keeps neither a password nor an
// entry.
const (
	PathLDAPConfig = "/netauth/v1/ldap/config"
	PathLDAPBind   = "/netauth/v1/ldap/bind"
	PathLDAPSearch = "/netauth/v1/ldap/search"

	TypeLDAPBind   = "sigilen-netauth-ldap-bind+jwt"
	TypeLDAPResult = "sigilen-netauth-ldap-result+jwt"

	// MaxLDAPApps is the most applications a list may have.
	MaxLDAPApps = 50
	// MaxLDAPEntries is the most entries one search call may return.
	MaxLDAPEntries = 100
	// MaxLDAPPassword is the most bytes a bind's password may have.
	MaxLDAPPassword = 256
	// MaxLDAPMembers is the most members a group entry may list.
	MaxLDAPMembers = 2000

	maxLDAPSources    = 16
	maxLDAPName       = 256
	maxLDAPText       = 1024
	maxLDAPCursor     = 200
	maxLDAPSession    = 8 * time.Hour
	maxLDAPAnswer     = 512 << 10
	maxLDAPBindAnswer = 64 << 10
)

// ReasonRateLimited is the tenant's 429.
const ReasonRateLimited = "tenant_busy"

// ReasonRequestTooLarge is a request over MaxBodyBytes, which was not sent.
const ReasonRequestTooLarge = "request_too_large"

var (
	appIDPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	digestPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	groupCNPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
)

// How an application's people bind. The agent only checks that it knows the
// mode; the tenant alone acts on it.
var ldapUserBinds = []string{"app_password", "password_totp", "password_only", "none"}

// LDAPApp is one application the tenant lets this agent serve.
type LDAPApp struct {
	ID string
	// BaseDN is not checked here: package dn owns its form.
	BaseDN   string
	Sources  []netip.Prefix
	UserBind string
	// ClientCertificate is the base64url SHA-256 of the one client
	// certificate the application must present, "" for no pin.
	ClientCertificate string
	Enabled           bool
}

// LDAPReport is what the agent tells the tenant about its LDAP interface.
type LDAPReport struct {
	Listening bool
	// CertificateNotAfter is zero when no certificate is loaded.
	CertificateNotAfter time.Time
	// NotServed has a code for each listed application that this host does
	// not serve.
	NotServed map[string]string
}

// NewUUID returns a random id for one connection.
func NewUUID() string { return newUUID() }

// CertificateSHA256 is the wire form of a certificate's fingerprint.
func CertificateSHA256(der []byte) string { return BodySHA256(der) }

// LDAPApps fetches the applications this agent may serve. An entry this
// agent cannot use is left out; its id, when it has a usable one, is in
// invalidIDs, and invalid counts them all.
func (c *Client) LDAPApps(ctx context.Context, report LDAPReport) (apps []LDAPApp, invalidIDs []string, invalid int, err error) {
	type ldap struct {
		Listening bool              `json:"listening"`
		NotAfter  *int64            `json:"certificate_not_after"`
		NotServed map[string]string `json:"not_served"`
	}
	in := struct {
		Wire string `json:"wire"`
		LDAP ldap   `json:"ldap"`
	}{Wire, ldap{Listening: report.Listening, NotServed: map[string]string{}}}
	if !report.CertificateNotAfter.IsZero() {
		at := report.CertificateNotAfter.Unix()
		in.LDAP.NotAfter = &at
	}
	for _, id := range slices.Sorted(maps.Keys(report.NotServed)) {
		if appIDPattern.MatchString(id) && len(in.LDAP.NotServed) < MaxLDAPApps {
			in.LDAP.NotServed[id] = report.NotServed[id]
		}
	}
	body, err := json.Marshal(in)
	if err != nil {
		return nil, nil, 0, fail("internal")
	}
	var out struct {
		Config string `json:"config"`
	}
	jti, err := c.post(ctx, PathLDAPConfig, body, maxConfigBytes, &out)
	if err != nil {
		return nil, nil, 0, err
	}
	return c.VerifyLDAPConfig(ctx, out.Config, jti)
}

// VerifyLDAPConfig checks a list of applications against the request token
// that asked for it. A list that is too long or names an application twice is
// refused whole; an entry with another fault is left out.
func (c *Client) VerifyLDAPConfig(ctx context.Context, token, reqJTI string) (apps []LDAPApp, invalidIDs []string, invalid int, err error) {
	var cc struct {
		Wire   string              `json:"wire"`
		ReqJTI string              `json:"req_jti"`
		Apps   josejson.RawMessage `json:"ldap_apps"`
	}
	if err := c.open(ctx, token, TypeConfig, &cc); err != nil {
		return nil, nil, 0, err
	}
	if cc.ReqJTI == "" || cc.ReqJTI != reqJTI {
		return nil, nil, 0, fail("req_jti_mismatch")
	}
	if cc.Wire != Wire {
		return nil, nil, 0, fail(ReasonWireMismatch)
	}
	list, ok := value[[]josejson.RawMessage](cc.Apps)
	if !ok || len(list) > MaxLDAPApps {
		return nil, nil, 0, fail("bad_app_list")
	}
	seen := map[string]bool{}
	for _, raw := range list {
		app, ok := parseLDAPApp(raw)
		if app.ID != "" {
			if seen[app.ID] {
				return nil, nil, 0, fail("bad_app_list")
			}
			seen[app.ID] = true
		}
		if ok {
			apps = append(apps, app)
			continue
		}
		invalid++
		if app.ID != "" {
			invalidIDs = append(invalidIDs, app.ID)
		}
	}
	return apps, invalidIDs, invalid, nil
}

// parseLDAPApp reads one entry of the list. With ok false only ID counts,
// and it is "" when the entry has no usable one.
func parseLDAPApp(raw josejson.RawMessage) (a LDAPApp, ok bool) {
	object, ok := value[map[string]josejson.RawMessage](raw)
	if !ok {
		return a, false
	}
	id, ok := member[string](object, "id")
	if !ok || !appIDPattern.MatchString(id) {
		return a, false
	}
	a.ID = id
	members := 5
	if pin, set := object["client_certificate_sha256"]; set {
		members++
		if a.ClientCertificate, ok = value[string](pin); !ok || !validDigest(a.ClientCertificate) {
			return a, false
		}
	}
	base, okBase := member[string](object, "base_dn")
	bind, okBind := member[string](object, "user_bind")
	enabled, okEnabled := member[bool](object, "enabled")
	sources, okSources := member[[]string](object, "source_addresses")
	if len(object) != members || !okBase || !okBind || !slices.Contains(ldapUserBinds, bind) || !okEnabled || !okSources || len(sources) > maxLDAPSources {
		return a, false
	}
	for _, s := range sources {
		p, ok := parseSource(s)
		if !ok {
			return a, false
		}
		a.Sources = append(a.Sources, p)
	}
	a.BaseDN, a.UserBind, a.Enabled = base, bind, enabled
	return a, true
}

func validDigest(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32 && digestPattern.MatchString(s)
}

// Matches reports whether addr is one of the application's source addresses.
func (a *LDAPApp) Matches(addr netip.Addr) bool {
	return (&Device{Sources: a.Sources}).Matches(addr)
}

// Kinds of an LDAP bind.
const (
	LDAPService = "service"
	LDAPUser    = "user"
)

// LDAPBindRequest is one bind.
type LDAPBindRequest struct {
	ConnID string
	AppID  string
	// Kind is LDAPService, or LDAPUser with the UID as typed.
	Kind string
	UID  string
	// Password is not empty. The caller zeroes it.
	Password []byte
	// ClientCertificate is the fingerprint of the certificate the client
	// presented, "" for none.
	ClientCertificate string
}

// Check returns why the request cannot be sent, or "".
func (r *LDAPBindRequest) Check() string {
	switch {
	case r.Kind != LDAPService && r.Kind != LDAPUser:
		return "internal"
	case r.Kind == LDAPUser && !validLDAPName(r.UID):
		return "invalid_user_name"
	case len(r.Password) == 0:
		return "missing_password"
	case len(r.Password) > MaxLDAPPassword || !utf8.Valid(r.Password):
		return "invalid_password"
	}
	return ""
}

func validLDAPName(s string) bool {
	return s != "" && len(s) <= maxLDAPName && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 })
}

// LDAPBound is a verified answer to a bind.
type LDAPBound struct {
	// Allowed is the tenant's decision. The rest comes with it.
	Allowed bool
	// UID is the account's canonical uid, "" for a service account.
	UID string
	// Session proves to the tenant that this connection is bound.
	Session string
	Expires time.Time
}

type ldapBindBody struct {
	Wire      string       `json:"wire"`
	RequestID string       `json:"request_id"`
	ConnID    string       `json:"conn_id"`
	AppID     string       `json:"app_id"`
	Bind      ldapBindKind `json:"bind"`
	Cert      string       `json:"client_certificate_sha256,omitempty"`
}

type ldapBindKind struct {
	Kind string `json:"kind"`
	UID  string `json:"uid,omitempty"`
}

// LDAPBind asks the tenant about one bind, once. An error means that there
// is no decision.
func (c *Client) LDAPBind(ctx context.Context, r LDAPBindRequest) (*LDAPBound, error) {
	if why := r.Check(); why != "" {
		return nil, fail(why)
	}
	id := newUUID()
	head, err := json.Marshal(ldapBindBody{Wire, id, r.ConnID, r.AppID, ldapBindKind{r.Kind, r.UID}, r.ClientCertificate})
	if err != nil {
		return nil, fail("internal")
	}
	body := withPassword(head, r.Password)
	defer clear(body)
	var out struct {
		Decision string `json:"decision"`
	}
	jti, err := c.post(ctx, PathLDAPBind, body, maxLDAPBindAnswer, &out)
	if err != nil {
		return nil, err
	}
	return c.VerifyLDAPBind(ctx, out.Decision, LDAPAsked{RequestID: id, ConnID: r.ConnID, AppID: r.AppID, JTI: jti, Kind: r.Kind})
}

// LDAPAsked identifies the call an answer must belong to.
type LDAPAsked struct {
	RequestID, ConnID, AppID string
	// JTI is the request token's jti.
	JTI string
	// Kind is the kind of a bind; Limit, Members the limit and want.member
	// of a search.
	Kind    string
	Limit   int
	Members bool
}

// ldapEcho are the claims that tie an answer to its request.
type ldapEcho struct {
	Wire      string `json:"wire"`
	RequestID string `json:"request_id"`
	ConnID    string `json:"conn_id"`
	AppID     string `json:"app_id"`
	ReqJTI    string `json:"req_jti"`
}

func (e *ldapEcho) check(asked LDAPAsked) error {
	switch {
	case e.ReqJTI == "" || e.ReqJTI != asked.JTI:
		return fail("req_jti_mismatch")
	case e.RequestID == "" || e.RequestID != asked.RequestID:
		return fail("request_id_mismatch")
	case e.ConnID == "" || e.ConnID != asked.ConnID:
		return fail("conn_id_mismatch")
	case e.AppID == "" || e.AppID != asked.AppID:
		return fail("app_id_mismatch")
	case e.Wire != Wire:
		return fail(ReasonWireMismatch)
	}
	return nil
}

// VerifyLDAPBind checks the answer to a bind against the call it must
// answer.
func (c *Client) VerifyLDAPBind(ctx context.Context, token string, asked LDAPAsked) (*LDAPBound, error) {
	var d struct {
		ldapEcho
		Iat        int64               `json:"iat"`
		Decision   string              `json:"decision"`
		Bound      josejson.RawMessage `json:"bound"`
		Session    josejson.RawMessage `json:"session"`
		SessionExp josejson.RawMessage `json:"session_exp"`
	}
	if err := c.open(ctx, token, TypeLDAPBind, &d); err != nil {
		return nil, err
	}
	if err := d.check(asked); err != nil {
		return nil, err
	}
	switch d.Decision {
	case string(Deny):
		if d.Bound != nil || d.Session != nil || d.SessionExp != nil {
			return nil, fail("bad_decision")
		}
		return &LDAPBound{}, nil
	case string(Allow):
	default:
		return nil, fail("bad_decision")
	}
	bound, ok := value[map[string]josejson.RawMessage](d.Bound)
	kind, okKind := member[string](bound, "kind")
	out := &LDAPBound{Allowed: true}
	members := 1
	if kind == LDAPUser {
		members = 2
		uid, okUID := member[string](bound, "uid")
		out.UID, okKind = uid, okKind && okUID && validLDAPName(uid)
	}
	if !ok || !okKind || kind != asked.Kind || len(bound) != members {
		return nil, fail("bad_bound")
	}
	session, okSession := value[string](d.Session)
	exp, okExp := value[int64](d.SessionExp)
	if !okSession || !validDigest(session) || !okExp || exp <= d.Iat || exp-d.Iat > int64(maxLDAPSession/time.Second) {
		return nil, fail("bad_session")
	}
	out.Session, out.Expires = session, time.Unix(exp, 0)
	return out, nil
}

// LDAPBase is a search's base: Kind is "app", "people", "groups", "user"
// (with UID) or "group" (with CN).
type LDAPBase struct {
	Kind string `json:"kind"`
	UID  string `json:"uid,omitempty"`
	CN   string `json:"cn,omitempty"`
}

// LDAPFilter is one node of a filter; exactly one member is set. The tenant
// evaluates it.
type LDAPFilter struct {
	And   []LDAPFilter   `json:"and,omitempty"`
	Or    []LDAPFilter   `json:"or,omitempty"`
	Not   *LDAPFilter    `json:"not,omitempty"`
	Eq    *LDAPAssertion `json:"eq,omitempty"`
	Pre   *LDAPAssertion `json:"pre,omitempty"`
	Has   string         `json:"has,omitempty"`
	Undef bool           `json:"undef,omitempty"`
}

// LDAPAssertion is an attribute with a value, or with a reference for
// member and memberof.
type LDAPAssertion struct {
	Attribute string   `json:"a"`
	Value     string   `json:"v,omitempty"`
	Ref       *LDAPRef `json:"ref,omitempty"`
}

// LDAPRef is what a DN in a filter names; None is a DN outside the tree.
type LDAPRef struct {
	User  string `json:"user,omitempty"`
	Group string `json:"group,omitempty"`
	None  bool   `json:"none,omitempty"`
}

// LDAPWant says which of the costly attributes the client asked for.
type LDAPWant struct {
	Member   bool `json:"member"`
	MemberOf bool `json:"member_of"`
}

// LDAPSearchRequest is one call of a search.
type LDAPSearchRequest struct {
	ConnID  string
	AppID   string
	Session string
	Base    LDAPBase
	// Scope is "base", "one" or "sub".
	Scope  string
	Filter LDAPFilter
	Want   LDAPWant
	// Limit is 1 to MaxLDAPEntries.
	Limit int
	// Cursor continues an earlier call, "" for the first.
	Cursor string
}

// Statuses of a search call.
const (
	LDAPDone         = "done"
	LDAPMore         = "more"
	LDAPRefused      = "refused"
	LDAPNoSuchObject = "no_such_object"
	LDAPNotAllowed   = "not_allowed"
	LDAPAdminLimit   = "admin_limit"
	LDAPSessionEnded = "session_ended"
)

// LDAPResult is a verified answer to a search call.
type LDAPResult struct {
	Status  string
	Entries []LDAPEntry
	// Next is the cursor for the next call, with LDAPMore only.
	Next string
}

// LDAPEntry is one entry. Text that is absent is "".
type LDAPEntry struct {
	// Kind is "container", "user" or "group".
	Kind string
	// Which is a container's: "app", "people" or "groups".
	Which                               string
	UID, CN, SN, GivenName, DisplayName string
	Mail, Description, UUID             string
	// MemberOf holds the cn of groups, Members the uid of people.
	MemberOf, Members []string
}

// ValidLDAPCursor reports whether s can be a cursor.
func ValidLDAPCursor(s string) bool { return s != "" && len(s) <= maxLDAPCursor && visibleASCII(s) }

// LDAPSearch asks the tenant for a part of a search, once.
func (c *Client) LDAPSearch(ctx context.Context, r LDAPSearchRequest) (*LDAPResult, error) {
	if r.Limit < 1 || r.Limit > MaxLDAPEntries || r.Cursor != "" && !ValidLDAPCursor(r.Cursor) {
		return nil, fail("internal")
	}
	id := newUUID()
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // <, > and & would take six bytes each
	err := enc.Encode(struct {
		Wire      string     `json:"wire"`
		RequestID string     `json:"request_id"`
		ConnID    string     `json:"conn_id"`
		AppID     string     `json:"app_id"`
		Session   string     `json:"session"`
		Base      LDAPBase   `json:"base"`
		Scope     string     `json:"scope"`
		Filter    LDAPFilter `json:"filter"`
		Want      LDAPWant   `json:"want"`
		Limit     int        `json:"limit"`
		Cursor    string     `json:"cursor,omitempty"`
	}{Wire, id, r.ConnID, r.AppID, r.Session, r.Base, r.Scope, r.Filter, r.Want, r.Limit, r.Cursor})
	if err != nil {
		return nil, fail("internal")
	}
	body := []byte(strings.TrimSuffix(buf.String(), "\n"))
	var raw josejson.RawMessage
	jti, err := c.post(ctx, PathLDAPSearch, body, maxLDAPAnswer, (*json.RawMessage)(&raw))
	if err != nil {
		return nil, err
	}
	return c.VerifyLDAPResult(ctx, raw, LDAPAsked{RequestID: id, ConnID: r.ConnID, AppID: r.AppID, JTI: jti, Limit: r.Limit, Members: r.Want.Member})
}

// VerifyLDAPResult checks the answer to a search call, the whole response
// body, against the call it must answer. The entries are read only after
// their digest was found in the signed part.
func (c *Client) VerifyLDAPResult(ctx context.Context, body []byte, asked LDAPAsked) (*LDAPResult, error) {
	outer, ok := value[map[string]josejson.RawMessage](body)
	token, okToken := member[string](outer, "result")
	entries, okEntries := member[string](outer, "entries")
	if !ok || !okToken || !okEntries || len(outer) != 2 {
		return nil, fail("malformed_answer")
	}
	var d struct {
		ldapEcho
		Status string              `json:"status"`
		Count  *int                `json:"count"`
		Digest string              `json:"entries_sha256"`
		Next   josejson.RawMessage `json:"next"`
	}
	if err := c.open(ctx, token, TypeLDAPResult, &d); err != nil {
		return nil, err
	}
	if err := d.check(asked); err != nil {
		return nil, err
	}
	if d.Digest != BodySHA256([]byte(entries)) {
		return nil, fail("entries_digest_mismatch")
	}
	out := &LDAPResult{Status: d.Status}
	some := false
	switch d.Status {
	case LDAPDone, LDAPMore:
		some = true
	case LDAPRefused, LDAPNoSuchObject, LDAPNotAllowed, LDAPAdminLimit, LDAPSessionEnded:
	default:
		return nil, fail("bad_status")
	}
	if d.Status == LDAPMore {
		next, ok := value[string](d.Next)
		if !ok || !ValidLDAPCursor(next) {
			return nil, fail("bad_next")
		}
		out.Next = next
	} else if d.Next != nil {
		return nil, fail("bad_next")
	}
	if d.Count == nil || *d.Count < 0 || *d.Count > asked.Limit || !some && (*d.Count != 0 || entries != "[]") {
		return nil, fail("bad_count")
	}
	list, ok := value[[]josejson.RawMessage](josejson.RawMessage(entries))
	if !ok || len(list) != *d.Count {
		return nil, fail("bad_count")
	}
	for _, raw := range list {
		e, ok := parseLDAPEntry(raw, asked.Members)
		if !ok {
			return nil, fail("bad_entry")
		}
		out.Entries = append(out.Entries, e)
	}
	return out, nil
}

// parseLDAPEntry reads one entry strictly. members says that a group must
// list its members: an application could take a group without any as a reason
// to remove people.
func parseLDAPEntry(raw josejson.RawMessage, members bool) (e LDAPEntry, ok bool) {
	object, ok := value[map[string]josejson.RawMessage](raw)
	if !ok {
		return e, false
	}
	kind, ok := member[string](object, "kind")
	if !ok {
		return e, false
	}
	e.Kind = kind
	required := map[string][]string{"container": {"which"}, "user": {"uid", "uuid", "cn", "sn"}, "group": {"cn", "uuid"}}[kind]
	if kind == "group" && members {
		required = append(required, "member")
	}
	for _, name := range required {
		if object[name] == nil {
			return e, false
		}
	}
	for name, raw := range object {
		ok := false
		switch kind + "." + name {
		case "container.kind", "user.kind", "group.kind":
			ok = true
		case "container.which":
			e.Which, ok = value[string](raw)
			ok = ok && slices.Contains([]string{"app", "people", "groups"}, e.Which)
		case "user.uid":
			e.UID, ok = value[string](raw)
			ok = ok && validLDAPName(e.UID)
		case "group.cn":
			e.CN, ok = value[string](raw)
			ok = ok && groupCNPattern.MatchString(e.CN)
		case "user.cn":
			e.CN, ok = ldapText(raw, maxLDAPName)
		case "user.uuid", "group.uuid":
			e.UUID, ok = value[string](raw)
			ok = ok && uuidPattern.MatchString(e.UUID)
		case "user.sn":
			e.SN, ok = ldapText(raw, maxLDAPText)
		case "user.given_name":
			e.GivenName, ok = ldapText(raw, maxLDAPText)
		case "user.display_name":
			e.DisplayName, ok = ldapText(raw, maxLDAPText)
		case "user.mail":
			e.Mail, ok = ldapText(raw, maxLDAPText)
		case "group.description":
			e.Description, ok = ldapText(raw, maxLDAPText)
		case "user.member_of":
			e.MemberOf, ok = ldapNames(raw, groupCNPattern.MatchString)
		case "group.member":
			e.Members, ok = ldapNames(raw, validLDAPName)
		}
		if !ok {
			return e, false
		}
	}
	return e, true
}

func ldapText(raw josejson.RawMessage, most int) (string, bool) {
	s, ok := value[string](raw)
	return s, ok && s != "" && len(s) <= most && !strings.Contains(s, "\x00")
}

func ldapNames(raw josejson.RawMessage, valid func(string) bool) ([]string, bool) {
	list, ok := value[[]josejson.RawMessage](raw)
	if !ok || len(list) == 0 || len(list) > MaxLDAPMembers {
		return nil, false
	}
	out := make([]string, len(list))
	for i, item := range list {
		s, ok := value[string](item)
		if !ok || !valid(s) {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}
