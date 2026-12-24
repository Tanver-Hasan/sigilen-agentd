package ldapserver

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/dn"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/proto"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
)

const (
	// maxEntries bounds a search without paging, and one page.
	maxEntries = 500
	// flushAt is how many bytes of entries are gathered for one write.
	flushAt = 32 << 10
	// maxPagings bounds the paged searches with a size limit that one
	// connection can have open. More make it forget the oldest.
	maxPagings = 16
)

// paging is a paged search with a size limit that has more pages: the cookie
// of its next page and how many entries the client already has.
type paging struct {
	cookie string
	sent   int
}

// takePaging removes the paging that goes on with cookie, and reports whether
// there was one. A cookie is good for one page only.
func (n *conn) takePaging(cookie string) (sent int, ok bool) {
	i := slices.IndexFunc(n.pagings, func(p paging) bool { return p.cookie == cookie })
	if i < 0 {
		return 0, false
	}
	sent = n.pagings[i].sent
	n.pagings = slices.Delete(n.pagings, i, i+1)
	return sent, true
}

func (n *conn) keepPaging(cookie string, sent int) {
	if len(n.pagings) == maxPagings {
		n.pagings = slices.Delete(n.pagings, 0, 1)
	}
	n.pagings = append(n.pagings, paging{cookie, sent})
}

// found is the end of a search.
type found struct {
	code proto.ResultCode
	// cookie, when not nil, goes into the paged results control.
	cookie []byte
	// reason is for the log; sessionOver adds a Notice of Disconnection.
	reason         string
	sessionOver    bool
	entries, calls int
	// broken says that the connection failed while entries were sent.
	broken bool
}

func (n *conn) search(m *proto.Message) bool {
	start := time.Now()
	f := n.doSearch(m)
	args := []any{"event", "ldap_search", "scope", scopeName(m.Search.Scope), "result", f.code.String(), "entries", f.entries, "calls", f.calls,
		"nodes", m.Search.FilterNodes, "duration_ms", time.Since(start).Milliseconds()}
	if n.session != nil {
		args = append(args, "app_id", n.session.app.ID)
	}
	if f.reason != "" {
		args = append(args, "reason", f.reason)
	}
	n.s.log.Log(context.Background(), level(f.code), "LDAP search", args...)
	n.s.o.Reporter.LDAPSearch(f.code.String())
	if f.broken || !n.write(proto.SearchDone(m.ID, f.code, f.cookie)) {
		return false
	}
	if f.sessionOver {
		n.disconnect(proto.Unavailable)
	}
	return f.code != proto.Unavailable
}

func scopeName(s proto.Scope) string {
	switch s {
	case proto.ScopeBase:
		return "base"
	case proto.ScopeOne:
		return "one"
	case proto.ScopeSub:
		return "sub"
	}
	return "other"
}

func end(code proto.ResultCode, reason string) found { return found{code: code, reason: reason} }

func (n *conn) doSearch(m *proto.Message) found {
	q := m.Search
	if m.UnknownCritical {
		return end(proto.UnavailableCriticalExtension, "critical_control")
	}
	want := selectionOf(q.Attributes)
	if len(q.Base) == 0 {
		f := n.rootDSE(m, want)
		if m.Paged != nil && f.code == proto.Success {
			f.cookie = []byte{} // the first page is the last
		}
		return f
	}
	switch {
	case n.session == nil:
		return end(proto.InsufficientAccessRights, "not_bound")
	case n.over():
		return found{code: proto.Unavailable, reason: "session_over", sessionOver: true}
	case q.Unsupported:
		return end(proto.UnwillingToPerform, "unsupported_search")
	}
	app := n.session.app
	r := netauth.LDAPSearchRequest{ConnID: n.id, AppID: app.ID, Session: n.session.token, Scope: scopeName(q.Scope), Filter: filterOf(app.base, q.Filter),
		Want: netauth.LDAPWant{Member: want.has("member", false), MemberOf: want.has("memberOf", false) || want.operational}}
	name, err := dn.Parse(string(q.Base))
	if err != nil {
		return end(proto.NoSuchObject, "malformed_dn")
	}
	ref := app.base.Ref(name)
	switch ref.Kind {
	case dn.App:
		r.Base.Kind = "app"
	case dn.People:
		r.Base.Kind = "people"
	case dn.Groups:
		r.Base.Kind = "groups"
	case dn.User:
		r.Base.Kind, r.Base.UID = "user", ref.Name
	case dn.Group:
		r.Base.Kind, r.Base.CN = "group", ref.Name
	default: // the service account has no entry
		return end(proto.NoSuchObject, "outside_tree")
	}
	// The tenant checks that it is the person's own entry.
	if n.session.kind == netauth.LDAPUser && (ref.Kind != dn.User || q.Scope != proto.ScopeBase) {
		return end(proto.InsufficientAccessRights, "own_entry_only")
	}
	// left is how many entries the client's size limit still allows, which is
	// for all pages of a search together (RFC 4511 section 4.5.1.4).
	most, paged, left := maxEntries, false, int(q.SizeLimit)
	if p := m.Paged; p != nil {
		r.Cursor = string(p.Cookie)
		switch {
		case p.Size <= 0 && r.Cursor != "":
			// The client gives the rest up. The cursor expires by itself.
			n.takePaging(r.Cursor)
			return found{code: proto.Success, cookie: []byte{}, reason: "paging_ended"}
		case p.Size <= 0:
			return end(proto.UnwillingToPerform, "page_size")
		case r.Cursor != "" && !netauth.ValidLDAPCursor(r.Cursor):
			return end(proto.UnwillingToPerform, "cookie")
		}
		most, paged = min(most, int(p.Size)), true
		if sent, ok := n.takePaging(r.Cursor); ok {
			if left -= sent; q.SizeLimit > 0 && left <= 0 { // the client lowered it
				return found{code: proto.SizeLimitExceeded, cookie: []byte{}}
			}
		} else if left > 0 && r.Cursor != "" {
			// Without the count the limit could not be kept.
			return end(proto.UnwillingToPerform, "cookie")
		}
	}
	last := !paged
	if q.SizeLimit > 0 && left <= most {
		most, last = left, true
	}
	f := n.fill(m, r, want, most, paged, last)
	if q.SizeLimit > 0 {
		sent := int(q.SizeLimit) - left + f.entries
		switch {
		case len(f.cookie) > 0:
			n.keepPaging(string(f.cookie), sent)
		case f.code == proto.Busy && f.entries == 0 && r.Cursor != "":
			// The cookie may be unused: the client can try it again, and
			// the tenant decides.
			n.keepPaging(r.Cursor, sent)
		}
	}
	if m.Paged != nil && f.cookie == nil && (f.code == proto.Success || f.code == proto.SizeLimitExceeded) {
		f.cookie = []byte{}
	}
	return f
}

// fill asks the tenant for the entries of one search or page, up to most,
// and sends them. last says that the client gets no entry after those.
// Nothing is asked twice.
func (n *conn) fill(m *proto.Message, r netauth.LDAPSearchRequest, want selection, most int, paged, last bool) (f found) {
	limit, own := n.s.timeouts.search, false
	if t := time.Duration(m.Search.TimeLimit) * time.Second; t > 0 && t < limit {
		limit, own = t, true
	}
	ctx, cancel := n.call(limit)
	defer cancel()
	with := func(code proto.ResultCode, reason string) found {
		f.code, f.reason = code, reason
		return f
	}
	for {
		if !n.s.rate.Allow(r.AppID, n.s.now()) {
			return with(proto.Busy, "rate_limited")
		}
		r.Limit = min(netauth.MaxLDAPEntries, most-f.entries)
		f.calls++
		res, err := n.s.o.Tenant.LDAPSearch(ctx, r)
		if err != nil {
			reason := netauth.Reason(err)
			switch {
			case reason == netauth.ReasonBadRequest, reason == netauth.ReasonRequestTooLarge:
				return with(proto.UnwillingToPerform, reason)
			case reason == netauth.ReasonRateLimited:
				return with(proto.Busy, reason)
			case errors.Is(ctx.Err(), context.DeadlineExceeded) && (own || f.calls > 1):
				return with(proto.TimeLimitExceeded, reason)
			}
			return with(proto.Unavailable, reason)
		}
		switch res.Status {
		case netauth.LDAPDone, netauth.LDAPMore:
		case netauth.LDAPNoSuchObject:
			return with(proto.NoSuchObject, res.Status)
		case netauth.LDAPNotAllowed:
			return with(proto.InsufficientAccessRights, res.Status)
		case netauth.LDAPAdminLimit:
			return with(proto.AdminLimitExceeded, res.Status)
		case netauth.LDAPRefused:
			return with(proto.UnwillingToPerform, res.Status)
		case netauth.LDAPSessionEnded:
			f.sessionOver = true
			return with(proto.Unavailable, res.Status)
		default:
			return with(proto.Unavailable, "bad_status")
		}
		if !n.send(m, res.Entries, want) {
			f.broken = true
			return with(proto.Unavailable, "connection_lost")
		}
		f.entries += len(res.Entries)
		if res.Status == netauth.LDAPDone {
			return with(proto.Success, "")
		}
		full, late := f.entries >= most, ctx.Err() != nil
		switch {
		case full && last:
			return with(proto.SizeLimitExceeded, "")
		case (full || late) && paged:
			f.cookie = []byte(res.Next)
			return with(proto.Success, "")
		case late:
			return with(proto.TimeLimitExceeded, "")
		}
		r.Cursor = res.Next
	}
}

func (n *conn) send(m *proto.Message, entries []netauth.LDAPEntry, want selection) bool {
	var buf []byte
	for i := range entries {
		name, attributes := render(n.session.app.base, &entries[i])
		buf = append(buf, proto.Entry(m.ID, name, want.of(attributes, m.Search.TypesOnly))...)
		if len(buf) >= flushAt || i == len(entries)-1 {
			if !n.write(buf) {
				return false
			}
			buf = buf[:0]
		}
	}
	return true
}

// rootDSE answers a search with an empty base, without the tenant.
func (n *conn) rootDSE(m *proto.Message, want selection) found {
	q := m.Search
	switch {
	case q.Scope != proto.ScopeBase:
		return end(proto.NoSuchObject, "root_scope")
	case q.Unsupported:
		return end(proto.UnwillingToPerform, "unsupported_search")
	case m.Paged != nil && len(m.Paged.Cookie) > 0: // none was ever given out
		return end(proto.UnwillingToPerform, "cookie")
	case m.Paged != nil && m.Paged.Size <= 0:
		return end(proto.UnwillingToPerform, "page_size")
	case q.Filter.Kind != proto.Present || !strings.EqualFold(q.Filter.Attribute, "objectClass"):
		return end(proto.Success, "root_filter")
	}
	entry := []attribute{
		{Attribute: proto.Attribute{Name: "objectClass", Values: []string{"top"}}},
		{Attribute: proto.Attribute{Name: "supportedLDAPVersion", Values: []string{"3"}}, operational: true},
		{Attribute: proto.Attribute{Name: "supportedControl", Values: []string{proto.OIDPagedResults}}, operational: true},
		{Attribute: proto.Attribute{Name: "supportedExtension", Values: []string{proto.OIDWhoAmI}}, operational: true},
		{Attribute: proto.Attribute{Name: "vendorName", Values: []string{"Sigilen"}}, operational: true},
	}
	if n.session != nil && !n.over() {
		entry = append(entry, attribute{Attribute: proto.Attribute{Name: "namingContexts", Values: []string{n.session.app.BaseDN}}, operational: true})
	}
	if !n.write(proto.Entry(m.ID, "", want.of(entry, q.TypesOnly))) {
		return found{code: proto.Unavailable, reason: "connection_lost", broken: true}
	}
	return found{code: proto.Success, reason: "root_dse", entries: 1}
}

// attribute is one attribute an entry has. A user attribute is returned with
// "*", an operational one with "+"; memberOf is both.
type attribute struct {
	proto.Attribute
	operational bool
}

// selection is what a client asked for (RFC 4511 section 4.5.1.8).
type selection struct {
	user, operational bool
	names             []string // lower case
}

func selectionOf(asked []string) selection {
	w := selection{user: len(asked) == 0}
	for _, a := range asked {
		switch a {
		case "*":
			w.user = true
		case "+":
			w.operational = true
		default: // "1.1" and unknown names select nothing
			w.names = append(w.names, strings.ToLower(a))
		}
	}
	return w
}

func (w selection) has(name string, operational bool) bool {
	return !operational && w.user || operational && w.operational || slices.Contains(w.names, strings.ToLower(name))
}

func (w selection) of(entry []attribute, typesOnly bool) []proto.Attribute {
	var out []proto.Attribute
	for _, a := range entry {
		if !w.has(a.Name, a.operational) && !(a.Name == "memberOf" && w.operational) {
			continue
		}
		if typesOnly {
			a.Values = nil
		}
		out = append(out, a.Attribute)
	}
	return out
}

// render returns the DN and the attributes of an entry (section "Directory
// layout" of docs/network-login.md).
func render(base dn.Base, e *netauth.LDAPEntry) (name string, attributes []attribute) {
	add := func(operational bool, name string, values ...string) {
		if len(values) > 0 && values[0] != "" {
			attributes = append(attributes, attribute{proto.Attribute{Name: name, Values: values}, operational})
		}
	}
	names := func(kind dn.Kind, in []string) []string {
		out := make([]string, len(in))
		for i, v := range in {
			out[i] = base.Render(dn.Ref{Kind: kind, Name: v})
		}
		return out
	}
	switch e.Kind {
	case "user":
		add(false, "objectClass", "top", "person", "organizationalPerson", "inetOrgPerson")
		add(false, "uid", e.UID)
		add(false, "cn", e.CN)
		add(false, "sn", e.SN)
		add(false, "givenName", e.GivenName)
		add(false, "displayName", e.DisplayName)
		add(false, "mail", e.Mail)
		add(false, "memberOf", names(dn.Group, e.MemberOf)...)
		add(true, "entryUUID", e.UUID)
		return base.Render(dn.Ref{Kind: dn.User, Name: e.UID}), attributes
	case "group":
		add(false, "objectClass", "top", "groupOfNames")
		add(false, "cn", e.CN)
		add(false, "description", e.Description)
		add(false, "member", names(dn.User, e.Members)...)
		add(true, "entryUUID", e.UUID)
		return base.Render(dn.Ref{Kind: dn.Group, Name: e.CN}), attributes
	}
	add(false, "objectClass", "top", "organizationalUnit")
	switch e.Which {
	case "people":
		add(false, "ou", "people")
		return base.Render(dn.Ref{Kind: dn.People}), attributes
	case "groups":
		add(false, "ou", "groups")
		return base.Render(dn.Ref{Kind: dn.Groups}), attributes
	}
	add(false, "ou", base.OU())
	return base.String(), attributes
}

// textAttributes are the attributes a filter can compare as text. member and
// memberof hold DNs.
var textAttributes = []string{"objectclass", "uid", "cn", "sn", "givenname", "mail", "displayname", "entryuuid", "ou", "description"}

// filterOf writes a filter for the tenant. What cannot be true of any entry
// becomes "undef" (RFC 4511 section 4.5.1.7).
func filterOf(base dn.Base, f proto.Filter) netauth.LDAPFilter {
	undef := netauth.LDAPFilter{Undef: true}
	items := func() (out []netauth.LDAPFilter) {
		for _, i := range f.Items {
			out = append(out, filterOf(base, i))
		}
		return out
	}
	switch f.Kind {
	case proto.And:
		return netauth.LDAPFilter{And: items()}
	case proto.Or:
		return netauth.LDAPFilter{Or: items()}
	case proto.Not:
		not := filterOf(base, f.Items[0])
		return netauth.LDAPFilter{Not: &not}
	}
	name := strings.ToLower(f.Attribute)
	isDN := name == "member" || name == "memberof"
	if !isDN && !slices.Contains(textAttributes, name) {
		return undef
	}
	value := string(f.Value)
	switch {
	case f.Kind == proto.Present:
		return netauth.LDAPFilter{Has: name}
	case !dn.ValidValue(value) || isDN && f.Kind != proto.Equal:
		return undef
	case isDN:
		return netauth.LDAPFilter{Eq: &netauth.LDAPAssertion{Attribute: name, Ref: refOf(base, value)}}
	case f.Kind == proto.Prefix:
		return netauth.LDAPFilter{Pre: &netauth.LDAPAssertion{Attribute: name, Value: value}}
	case f.Kind == proto.Equal:
		return netauth.LDAPFilter{Eq: &netauth.LDAPAssertion{Attribute: name, Value: value}}
	}
	return undef
}

// refOf says which person or group a DN in a filter names.
func refOf(base dn.Base, value string) *netauth.LDAPRef {
	if name, err := dn.Parse(value); err == nil {
		switch ref := base.Ref(name); ref.Kind {
		case dn.User:
			return &netauth.LDAPRef{User: ref.Name}
		case dn.Group:
			return &netauth.LDAPRef{Group: ref.Name}
		}
	}
	return &netauth.LDAPRef{None: true}
}
