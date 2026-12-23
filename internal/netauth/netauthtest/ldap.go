package netauthtest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// LDAPApp is one entry of the list of applications.
type LDAPApp struct {
	ID                string   `json:"id"`
	BaseDN            string   `json:"base_dn"`
	SourceAddresses   []string `json:"source_addresses"`
	UserBind          string   `json:"user_bind"`
	ClientCertificate string   `json:"client_certificate_sha256,omitempty"`
	Enabled           bool     `json:"enabled"`
}

// LDAPConfigBody is the body of a request for the list of applications.
type LDAPConfigBody struct {
	Wire string `json:"wire"`
	LDAP *struct {
		Listening *bool             `json:"listening"`
		NotAfter  json.RawMessage   `json:"certificate_not_after"`
		NotServed map[string]string `json:"not_served"`
	} `json:"ldap"`
}

func (c *LDAPConfigBody) valid() bool {
	if c.Wire != "1.2" || c.LDAP == nil || c.LDAP.Listening == nil || c.LDAP.NotServed == nil || len(c.LDAP.NotServed) > 50 {
		return false
	}
	at := int64(1)
	if string(c.LDAP.NotAfter) != "null" && (json.Unmarshal(c.LDAP.NotAfter, &at) != nil || at < 1) {
		return false
	}
	for id, reason := range c.LDAP.NotServed {
		if !appID.MatchString(id) || !slices.Contains([]string{"disabled", "no_source_address", "invalid"}, reason) {
			return false
		}
	}
	return true
}

// LDAPBindBody is the body of a bind.
type LDAPBindBody struct {
	Wire      string `json:"wire"`
	RequestID string `json:"request_id"`
	ConnID    string `json:"conn_id"`
	AppID     string `json:"app_id"`
	Bind      struct {
		Kind string  `json:"kind"`
		UID  *string `json:"uid"`
	} `json:"bind"`
	Password          string  `json:"password"`
	ClientCertificate *string `json:"client_certificate_sha256"`
}

var (
	appID  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	digest = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

func name(s *string) bool {
	return s != nil && *s != "" && len(*s) <= 256 && utf8.ValidString(*s) && !strings.ContainsFunc(*s, func(r rune) bool { return r < 0x20 })
}

func (b *LDAPBindBody) valid() bool {
	kind := b.Bind.Kind == "service" && b.Bind.UID == nil || b.Bind.Kind == "user" && name(b.Bind.UID)
	return b.Wire == "1.2" && uuid.MatchString(b.RequestID) && uuid.MatchString(b.ConnID) && appID.MatchString(b.AppID) && kind &&
		b.Password != "" && len(b.Password) <= 256 && (b.ClientCertificate == nil || digest.MatchString(*b.ClientCertificate))
}

// Filter is one node of a search filter.
type Filter struct {
	And   []Filter   `json:"and"`
	Or    []Filter   `json:"or"`
	Not   *Filter    `json:"not"`
	Eq    *Assertion `json:"eq"`
	Pre   *Assertion `json:"pre"`
	Has   *string    `json:"has"`
	Undef *bool      `json:"undef"`
}

// Assertion is an attribute with a value or a reference.
type Assertion struct {
	A   string  `json:"a"`
	V   *string `json:"v"`
	Ref *struct {
		User  *string `json:"user"`
		Group *string `json:"group"`
		None  *bool   `json:"none"`
	} `json:"ref"`
}

var textAttributes = []string{"objectclass", "uid", "cn", "sn", "givenname", "mail", "displayname", "entryuuid", "ou", "description"}

func (f *Filter) valid(nodes *int, depth int) bool {
	*nodes++
	set := 0
	for _, is := range []bool{f.And != nil, f.Or != nil, f.Not != nil, f.Eq != nil, f.Pre != nil, f.Has != nil, f.Undef != nil} {
		if is {
			set++
		}
	}
	if set != 1 || *nodes > 32 || depth > 6 {
		return false
	}
	dn := func(a string) bool { return a == "member" || a == "memberof" }
	switch {
	case f.Not != nil:
		return f.Not.valid(nodes, depth+1)
	case f.Eq != nil && dn(f.Eq.A):
		r := f.Eq.Ref
		if r == nil || f.Eq.V != nil {
			return false
		}
		return name(r.User) && r.Group == nil && r.None == nil || name(r.Group) && r.User == nil && r.None == nil ||
			r.None != nil && *r.None && r.User == nil && r.Group == nil
	case f.Eq != nil:
		return slices.Contains(textAttributes, f.Eq.A) && f.Eq.Ref == nil && name(f.Eq.V)
	case f.Pre != nil:
		return slices.Contains(textAttributes, f.Pre.A) && f.Pre.Ref == nil && name(f.Pre.V)
	case f.Has != nil:
		return slices.Contains(textAttributes, *f.Has) || dn(*f.Has)
	case f.Undef != nil:
		return *f.Undef
	}
	items := append(slices.Clone(f.And), f.Or...)
	return len(items) >= 1 && len(items) <= 16 && !slices.ContainsFunc(items, func(i Filter) bool { return !i.valid(nodes, depth+1) })
}

// LDAPSearchBody is the body of one call of a search.
type LDAPSearchBody struct {
	Wire      string `json:"wire"`
	RequestID string `json:"request_id"`
	ConnID    string `json:"conn_id"`
	AppID     string `json:"app_id"`
	Session   string `json:"session"`
	Base      struct {
		Kind string  `json:"kind"`
		UID  *string `json:"uid"`
		CN   *string `json:"cn"`
	} `json:"base"`
	Scope  string  `json:"scope"`
	Filter *Filter `json:"filter"`
	Want   struct {
		Member   *bool `json:"member"`
		MemberOf *bool `json:"member_of"`
	} `json:"want"`
	Limit  int     `json:"limit"`
	Cursor *string `json:"cursor"`
}

func (b *LDAPSearchBody) valid() bool {
	base := false
	switch b.Base.Kind {
	case "app", "people", "groups":
		base = b.Base.UID == nil && b.Base.CN == nil
	case "user":
		base = name(b.Base.UID) && b.Base.CN == nil
	case "group":
		base = name(b.Base.CN) && b.Base.UID == nil
	}
	nodes := 0
	return b.Wire == "1.2" && uuid.MatchString(b.RequestID) && uuid.MatchString(b.ConnID) && appID.MatchString(b.AppID) && digest.MatchString(b.Session) &&
		base && slices.Contains([]string{"base", "one", "sub"}, b.Scope) && b.Filter != nil && b.Filter.valid(&nodes, 1) &&
		b.Want.Member != nil && b.Want.MemberOf != nil && b.Limit >= 1 && b.Limit <= 100 && (b.Cursor == nil || visible(*b.Cursor))
}

// LDAPPage is the answer to one call of a search.
type LDAPPage struct {
	Status  string
	Entries []map[string]any
	Next    string
	// Invalid answers 400.
	Invalid bool
}

type ldapSeen struct {
	configs  []LDAPConfigBody
	binds    []LDAPBindBody
	searches []LDAPSearchBody
}

// LDAPConfigs, LDAPBinds and LDAPSearches return the bodies of the accepted
// requests of the LDAP routes.
func (f *Tenant) LDAPConfigs() []LDAPConfigBody {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ldap.configs)
}

// LDAPBinds is described at LDAPConfigs.
func (f *Tenant) LDAPBinds() []LDAPBindBody {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ldap.binds)
}

// LDAPSearches is described at LDAPConfigs.
func (f *Tenant) LDAPSearches() []LDAPSearchBody {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ldap.searches)
}

func (f *Tenant) answerLDAP(path string, body []byte, claims map[string]any, b Behavior) (*answer, error) {
	seen := func(record func(*ldapSeen)) {
		f.mu.Lock()
		record(&f.ldap)
		f.mu.Unlock()
		if b.LDAPHold != nil && path != "/netauth/v1/ldap/config" {
			<-b.LDAPHold
		}
	}
	switch path {
	case "/netauth/v1/ldap/config":
		var in LDAPConfigBody
		if err := strict(body, &in); err != nil || !in.valid() {
			return nil, errInvalid
		}
		seen(func(s *ldapSeen) { s.configs = append(s.configs, in) })
		claims["ldap_apps"] = append([]any{}, b.LDAPApps...)
		return &answer{"config", typConfig, claims, nil}, nil
	case "/netauth/v1/ldap/bind":
		var in LDAPBindBody
		if err := strict(body, &in); err != nil || !in.valid() {
			return nil, errInvalid
		}
		seen(func(s *ldapSeen) { s.binds = append(s.binds, in) })
		claims["request_id"], claims["conn_id"], claims["app_id"] = in.RequestID, in.ConnID, in.AppID
		what := map[string]any{"decision": "deny"}
		if b.LDAPBind != nil {
			what = b.LDAPBind(in)
		}
		maps.Copy(claims, what)
		return &answer{"decision", "sigilen-netauth-ldap-bind+jwt", claims, nil}, nil
	case "/netauth/v1/ldap/search":
		var in LDAPSearchBody
		if err := strict(body, &in); err != nil || !in.valid() {
			return nil, errInvalid
		}
		seen(func(s *ldapSeen) { s.searches = append(s.searches, in) })
		page := LDAPPage{Status: "session_ended"}
		if b.LDAPSearch != nil {
			page = b.LDAPSearch(in)
		}
		if page.Invalid {
			return nil, errInvalid
		}
		raw, err := json.Marshal(append([]map[string]any{}, page.Entries...))
		if err != nil {
			return nil, err
		}
		entries := string(raw)
		sum := sha256.Sum256(raw)
		claims["request_id"], claims["conn_id"], claims["app_id"] = in.RequestID, in.ConnID, in.AppID
		claims["status"], claims["count"], claims["entries_sha256"] = page.Status, len(page.Entries), base64.RawURLEncoding.EncodeToString(sum[:])
		if page.Next != "" {
			claims["next"] = page.Next
		}
		return &answer{"result", "sigilen-netauth-ldap-result+jwt", claims, &entries}, nil
	}
	return nil, errors.New("no such route")
}

// Person is one account of a Directory.
type Person struct {
	UID, Password           string
	CN, SN, GivenName, Mail string
	Gone                    bool
}

// Group is one group of a Directory.
type Group struct {
	CN, Description string
	Members         []string
}

// Directory is a small directory for one application: it answers binds and
// searches as section 6 of the wire format says. Its methods go into a
// Behavior.
type Directory struct {
	Secret string
	People []Person
	Groups []Group
	// PerCall is the most entries of one answer, 0 for the request's limit.
	PerCall int
	// SessionLife is the life of a session, 0 for an hour.
	SessionLife time.Duration
	// MaxMembers is the most members a group entry lists, 0 for 2,000.
	MaxMembers int

	mu       chan struct{}
	sessions map[string]dirSession
	cursors  map[string]dirCursor
}

type dirSession struct{ conn, app, uid string }

type dirCursor struct {
	session, query string
	at             int
}

// NewDirectory returns a directory with one service secret.
func NewDirectory(secret string) *Directory {
	return &Directory{Secret: secret, mu: make(chan struct{}, 1), sessions: map[string]dirSession{}, cursors: map[string]dirCursor{}}
}

func (d *Directory) lock() func() {
	d.mu <- struct{}{}
	return func() { <-d.mu }
}

// Change runs change while no request is answered.
func (d *Directory) Change(change func()) {
	defer d.lock()()
	change()
}

// EndSessions forgets every session.
func (d *Directory) EndSessions() { d.Change(func() { clear(d.sessions) }) }

func token() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (d *Directory) person(uid string) *Person {
	for i := range d.People {
		if strings.EqualFold(d.People[i].UID, uid) && !d.People[i].Gone {
			return &d.People[i]
		}
	}
	return nil
}

// Bind is a Behavior.LDAPBind.
func (d *Directory) Bind(in LDAPBindBody) map[string]any {
	defer d.lock()()
	s := dirSession{conn: in.ConnID, app: in.AppID}
	bound := map[string]any{"kind": in.Bind.Kind}
	if in.Bind.Kind == "service" {
		if in.Password != d.Secret {
			return map[string]any{"decision": "deny"}
		}
	} else {
		p := d.person(*in.Bind.UID)
		if p == nil || in.Password != p.Password {
			return map[string]any{"decision": "deny"}
		}
		s.uid = p.UID
		bound["uid"] = p.UID
	}
	id, life := token(), d.SessionLife
	if life == 0 {
		life = time.Hour
	}
	d.sessions[id] = s
	return map[string]any{"decision": "allow", "bound": bound, "session": id, "session_exp": time.Now().Add(life).Unix()}
}

// entryAt is an entry with its place in the tree and all of its attributes.
type entryAt struct {
	entry map[string]any
	under string // "", app, people or groups
	self  string // app, people, groups, user:<uid> or group:<cn>
	attrs map[string][]string
	refs  []string
}

func fakeUUID(s string) string {
	h := sha256.Sum256([]byte(s))
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80
	x := make([]byte, 0, 36)
	for i, b := range h[:16] {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			x = append(x, '-')
		}
		x = append(x, "0123456789abcdef"[b>>4], "0123456789abcdef"[b&15])
	}
	return string(x)
}

func (d *Directory) entries() []entryAt {
	var out []entryAt
	for _, which := range []string{"app", "people", "groups"} {
		under := "app"
		if which == "app" {
			under = ""
		}
		out = append(out, entryAt{map[string]any{"kind": "container", "which": which}, under, which,
			map[string][]string{"objectclass": {"top", "organizationalUnit"}, "ou": {which}}, nil})
	}
	for _, p := range d.People {
		if p.Gone {
			continue
		}
		e := map[string]any{"kind": "user", "uid": p.UID, "uuid": fakeUUID(p.UID), "cn": p.CN, "sn": p.SN}
		a := map[string][]string{"objectclass": {"top", "person", "organizationalPerson", "inetOrgPerson"}, "uid": {p.UID}, "cn": {p.CN}, "sn": {p.SN},
			"entryuuid": {fakeUUID(p.UID)}}
		for k, v := range map[string][2]string{"given_name": {"givenname", p.GivenName}, "mail": {"mail", p.Mail}} {
			if v[1] != "" {
				e[k], a[v[0]] = v[1], []string{v[1]}
			}
		}
		var in, refs []string
		for _, g := range d.Groups {
			if slices.Contains(g.Members, p.UID) {
				in, refs = append(in, g.CN), append(refs, "group:"+strings.ToLower(g.CN))
			}
		}
		if in != nil {
			e["member_of"] = in
		}
		out = append(out, entryAt{e, "people", "user:" + strings.ToLower(p.UID), a, refs})
	}
	for _, g := range d.Groups {
		var members, refs []string
		for _, m := range g.Members {
			if d.person(m) != nil {
				members, refs = append(members, m), append(refs, "user:"+strings.ToLower(m))
			}
		}
		if members == nil {
			continue
		}
		e := map[string]any{"kind": "group", "cn": g.CN, "uuid": fakeUUID("group " + g.CN), "member": members}
		a := map[string][]string{"objectclass": {"top", "groupOfNames"}, "cn": {g.CN}, "entryuuid": {fakeUUID("group " + g.CN)}}
		if g.Description != "" {
			e["description"], a["description"] = g.Description, []string{g.Description}
		}
		out = append(out, entryAt{e, "groups", "group:" + strings.ToLower(g.CN), a, refs})
	}
	return out
}

// Truth values of a filter (RFC 4511 section 4.5.1.7).
const (
	no = iota - 1
	undefined
	yes
)

func truth(b bool) int {
	if b {
		return yes
	}
	return no
}

func (e *entryAt) eval(f Filter) int {
	refs := map[string]string{"member": "groups", "memberof": "people"}
	switch {
	case f.And != nil:
		v := yes
		for _, i := range f.And {
			v = min(v, e.eval(i))
		}
		return v
	case f.Or != nil:
		v := no
		for _, i := range f.Or {
			v = max(v, e.eval(i))
		}
		return v
	case f.Not != nil:
		return -e.eval(*f.Not)
	case f.Has != nil:
		if under, isRef := refs[*f.Has]; isRef {
			return truth(e.under == under && len(e.refs) > 0)
		}
		return truth(len(e.attrs[*f.Has]) > 0)
	case f.Eq != nil && f.Eq.Ref != nil:
		want := ""
		if r := f.Eq.Ref; r.User != nil {
			want = "user:" + strings.ToLower(*r.User)
		} else if r.Group != nil {
			want = "group:" + strings.ToLower(*r.Group)
		}
		return truth(e.under == refs[f.Eq.A] && slices.Contains(e.refs, want))
	case f.Eq != nil:
		return truth(slices.ContainsFunc(e.attrs[f.Eq.A], func(v string) bool { return strings.ToLower(v) == strings.ToLower(*f.Eq.V) }))
	case f.Pre != nil:
		return truth(slices.ContainsFunc(e.attrs[f.Pre.A], func(v string) bool { return strings.HasPrefix(strings.ToLower(v), strings.ToLower(*f.Pre.V)) }))
	}
	return undefined
}

// Search is a Behavior.LDAPSearch.
func (d *Directory) Search(in LDAPSearchBody) LDAPPage {
	defer d.lock()()
	s, ok := d.sessions[in.Session]
	if !ok || s.conn != in.ConnID || s.app != in.AppID || s.uid != "" && d.person(s.uid) == nil {
		return LDAPPage{Status: "session_ended"}
	}
	base := in.Base.Kind
	switch base {
	case "user":
		base += ":" + strings.ToLower(*in.Base.UID)
	case "group":
		base += ":" + strings.ToLower(*in.Base.CN)
	}
	if s.uid != "" && (base != "user:"+strings.ToLower(s.uid) || in.Scope != "base") {
		return LDAPPage{Status: "not_allowed"}
	}
	query, err := json.Marshal([]any{in.Base, in.Scope, in.Filter, in.Want})
	if err != nil {
		return LDAPPage{Invalid: true}
	}
	at := 0
	if in.Cursor != nil {
		c, ok := d.cursors[*in.Cursor]
		delete(d.cursors, *in.Cursor)
		if !ok || c.session != in.Session || c.query != string(query) {
			return LDAPPage{Invalid: true}
		}
		at = c.at
	}
	all := d.entries()
	if !slices.ContainsFunc(all, func(e entryAt) bool { return e.self == base }) {
		return LDAPPage{Status: "no_such_object"}
	}
	limit := in.Limit
	if d.PerCall > 0 {
		limit = min(limit, d.PerCall)
	}
	most := d.MaxMembers
	if most == 0 {
		most = 2000
	}
	out := LDAPPage{Status: "done"}
	for i := at; i < len(all); i++ {
		e := all[i]
		inScope := e.self == base && in.Scope != "one" || e.under == base && in.Scope != "base" || base == "app" && in.Scope == "sub"
		if !inScope || e.eval(*in.Filter) != yes {
			continue
		}
		if len(out.Entries) == limit {
			out.Status, out.Next = "more", token()
			d.cursors[out.Next] = dirCursor{in.Session, string(query), i}
			break
		}
		if !*in.Want.MemberOf {
			delete(e.entry, "member_of")
		}
		if members, isGroup := e.entry["member"].([]string); isGroup && *in.Want.Member && len(members) > most {
			return LDAPPage{Status: "admin_limit"}
		}
		if !*in.Want.Member {
			delete(e.entry, "member")
		}
		out.Entries = append(out.Entries, e.entry)
	}
	return out
}
