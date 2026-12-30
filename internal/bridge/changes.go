package bridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/reqauth"
)

// Kinds of a POST /v1/directory-changes request.
const (
	// ChangesPeople: people (ldap.base_dn and user_filter) in the order they
	// last changed.
	ChangesPeople = "people"
	// ChangesMembers: the ids of the people in one group, through nested
	// groups.
	ChangesMembers = "members"
	// ChangesConfirm: which of the given ids still exist.
	ChangesConfirm = "confirm"
	// ChangesGroups: groups by name or id, for the console's group picker.
	ChangesGroups = "groups"
)

// Results that only directory-changes has.
const (
	// ResultRestart: the cursor is from another domain controller (or from
	// before a restore). Change numbers are per controller, so the caller
	// starts again without a cursor.
	ResultRestart = "restart"
	// ResultGroupNotFound: no group with that id under the base DN.
	ResultGroupNotFound = "group_not_found"
)

// Presence of an id in a confirm answer.
const (
	PresencePresent    = "present"
	PresenceOutOfScope = "out_of_scope"
	PresenceNotFound   = "not_found"
)

const (
	defaultChangesPage = 200
	maxChangesPage     = 500
	maxConfirmIDs      = 200
	maxGroupPicks      = 50
	// syncConcurrent and syncPerMinute bound this route.
	syncConcurrent = 2
	syncPerMinute  = 240
	// maxWindowSearches bounds the searches of one people or members page.
	maxWindowSearches = 48
	// firstWindow is the change-number range of a read's first search.
	firstWindow = 1 << 14
	maxWindow   = 1 << 50
	// managerBatch is how many manager DNs one search resolves.
	managerBatch = 50
	// ridDomainUsers and ridDomainGuests are the primary groups Active
	// Directory gives accounts by default.
	ridDomainUsers  = 513
	ridDomainGuests = 514
)

type changesRequestBody struct {
	Kind        string   `json:"kind"`
	Cursor      string   `json:"cursor"`
	Limit       int      `json:"limit"`
	Attributes  []string `json:"attributes"`
	GroupGUID   string   `json:"group_guid"`
	ObjectGUIDs []string `json:"object_guids"`
	Query       string   `json:"query"`
}

// changedPerson is one person of a people page.
type changedPerson struct {
	ObjectGUID string `json:"object_guid"`
	// State is "active", "disabled", "expired" or "unknown" (unreadable;
	// the caller must treat it as neither active nor gone).
	State       string                    `json:"state"`
	Attributes  map[string]attributeValue `json:"attributes"`
	ManagerGUID string                    `json:"manager_guid,omitempty"`
}

type changesGroup struct {
	ObjectGUID string `json:"object_guid"`
	Name       string `json:"name"`
}

type changesResponseBody struct {
	Result string           `json:"result"`
	People *[]changedPerson `json:"people,omitempty"`
	// Members are object_guids.
	Members  *[]string         `json:"members,omitempty"`
	Presence map[string]string `json:"presence,omitempty"`
	Groups   *[]changesGroup   `json:"groups,omitempty"`
	// Cursor continues the read (More) or is where the next incremental read
	// starts (not More).
	Cursor string `json:"cursor,omitempty"`
	More   bool   `json:"more"`
	// AttributesRefused are requested names that ldap.allowed_attributes
	// does not list: left out, so the console can say what to add.
	AttributesRefused []string            `json:"attributes_refused,omitempty"`
	Directory         verifyDirectoryBody `json:"directory"`
}

// changeCursor is where a read is. It holds no secret, needs no state in
// the bridge (a page may come after a restart) and gives nothing the caller
// could not ask for with an empty cursor, so it is not signed.
type changeCursor struct {
	V int `json:"v"`
	// DC identifies the domain controller and its database.
	DC string `json:"dc"`
	// After is the highest change number read completely.
	After uint64 `json:"a"`
	// Width is the change-number range to try next (0: firstWindow).
	Width uint64 `json:"w,omitempty"`
}

func encodeCursor(c changeCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (changeCursor, bool) {
	var c changeCursor
	if s == "" {
		return c, true
	}
	b, ok := decodeB64(s, 256)
	if !ok || decodeStrict(b, &c) != "" || c.V != 1 || c.DC == "" || c.Width > maxWindow || c.After > 1<<62 {
		return c, false
	}
	return c, true
}

// changesDC returns the answering domain controller's id and its highest
// committed change number. invocationId changes when the controller's
// database is restored; without read access to it the server's name is
// used alone.
func changesDC(ctx context.Context, sess ldapconn.Session) (string, uint64, error) {
	e, err := sess.RootDSE(ctx, []string{"dsServiceName", "highestCommittedUSN"})
	if err != nil {
		return "", 0, err
	}
	name, ok1 := firstValue(&e, "dsServiceName")
	v, ok2 := firstValue(&e, "highestCommittedUSN")
	usn, err := strconv.ParseUint(v, 10, 62)
	if !ok1 || !ok2 || err != nil {
		return "", 0, fmt.Errorf("%w: no change number", ldapconn.ErrUnavailable)
	}
	h := sha256.New()
	h.Write([]byte(strings.ToLower(name)))
	if ds, err := readEntry(ctx, sess, name, []string{"invocationId"}); err == nil {
		if inv, ok := firstValue(ds, "invocationId"); ok {
			h.Write([]byte{0})
			h.Write([]byte(inv))
		}
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:12]), usn, nil
}

// window reads the next entries that match filter in the order of their
// change number, at least one search and at most about limit entries.
// Active Directory cannot sort cheaply, so it asks for a range of change
// numbers, halves it when more than limit entries match and widens it when
// few do. The last range has no upper end: an entry that changes during a
// read moves to a higher number and is met there (perhaps twice), so a
// complete read never misses one.
func (s *Server) window(ctx context.Context, sess ldapconn.Session, filter string, attrs []string, cur changeCursor, limit int) ([]ldapconn.Entry, changeCursor, bool, string, error) {
	dc, highest, err := changesDC(ctx, sess)
	if err != nil {
		return nil, cur, false, "", err
	}
	if cur.DC == "" {
		cur.DC = dc
	} else if cur.DC != dc || cur.After > highest {
		return nil, cur, false, ResultRestart, nil
	}
	cur.V = 1
	if cur.Width == 0 {
		cur.Width = firstWindow
	}
	attrs = append(slices.Clone(attrs), "objectGUID", "uSNChanged")
	for range maxWindowSearches {
		low, open := cur.After+1, cur.After+cur.Width >= highest
		rng := fmt.Sprintf("(uSNChanged>=%d)", low)
		if !open {
			rng += fmt.Sprintf("(uSNChanged<=%d)", cur.After+cur.Width)
		}
		entries, truncated, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
			BaseDN: s.cfg.LDAP.BaseDN, Scope: ldapconn.ScopeSub, Filter: "(&" + filter + rng + ")",
			Attributes: attrs, PageSize: uint32(limit + 1), MaxBytes: maxResponseBytes / 2,
		}, limit)
		tooLarge := errors.Is(err, ldapconn.ErrResultTooLarge)
		if err != nil && !tooLarge {
			return nil, cur, false, "", err
		}
		if truncated || tooLarge {
			if cur.Width == 1 {
				// One change number belongs to one object, so this is an
				// entry over the size limit, or a burst of changes since the
				// highest number was read. Never an empty "complete" page.
				return nil, cur, false, "", ldapconn.ErrResultTooLarge
			}
			if open {
				cur.Width = max(1, highest-cur.After)
			}
			cur.Width = max(1, cur.Width/2)
			continue
		}
		if open {
			cur.After, cur.Width = highest, 0
			for i := range entries {
				if v, ok := firstValue(&entries[i], "uSNChanged"); ok {
					if n, err := strconv.ParseUint(v, 10, 62); err == nil {
						cur.After = max(cur.After, n)
					}
				}
			}
			return entries, cur, false, "", nil
		}
		cur.After += cur.Width
		if len(entries) < limit/4 {
			cur.Width = min(maxWindow, cur.Width*4)
		}
		if len(entries) > 0 {
			return entries, cur, true, "", nil
		}
	}
	return nil, cur, true, "", nil
}

// personState is the account state of an Active Directory user.
func (s *Server) personState(e *ldapconn.Entry) string {
	switch s.passwordState(e) {
	case "":
		return "active"
	case ResultAccountDisabled:
		return "disabled"
	case ResultAccountExpired:
		return "expired"
	}
	return "unknown"
}

func (s *Server) changedPeople(ctx context.Context, sess ldapconn.Session, in changesRequestBody, cur changeCursor, out *changesResponseBody) error {
	requested := map[string]bool{}
	var attrs []string
	manager := false
	for _, a := range in.Attributes {
		canonical, ok := s.allow[strings.ToLower(a)]
		if !ok || isNeverReturned(a) {
			out.AttributesRefused = append(out.AttributesRefused, a)
			continue
		}
		if strings.EqualFold(canonical, "manager") {
			manager = true
		} else {
			requested[strings.ToLower(canonical)] = true
		}
		attrs = append(attrs, canonical)
	}
	entries, next, more, special, err := s.window(ctx, sess, s.cfg.UserFilter, append(attrs, resolveStateAttributes...), cur, in.Limit)
	if err != nil || special != "" {
		out.Result = special
		return err
	}
	managers := map[string]string{}
	if manager {
		if managers, err = s.managerIDs(ctx, sess, entries); err != nil {
			return err
		}
	}
	people := make([]changedPerson, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		id := entryUUID(*e, KindActiveDirectory)
		if id == "" {
			// Without an id the person cannot be followed, and leaving them
			// out would look like a deletion.
			return fmt.Errorf("%w: entry without an id", ldapconn.ErrSearchFailed)
		}
		p := changedPerson{ObjectGUID: id, State: s.personState(e), Attributes: s.formatEntry(*e, requested).Attributes}
		if v, ok := firstValue(e, "manager"); ok && manager {
			p.ManagerGUID = managers[strings.ToLower(v)]
		}
		people = append(people, p)
	}
	out.People, out.Cursor, out.More = &people, encodeCursor(next), more
	return nil
}

// managerIDs maps the lower-cased manager DNs of entries to object ids. A
// manager outside the base DN is left out.
func (s *Server) managerIDs(ctx context.Context, sess ldapconn.Session, entries []ldapconn.Entry) (map[string]string, error) {
	var dns []string
	for i := range entries {
		if v, ok := firstValue(&entries[i], "manager"); ok && !slices.Contains(dns, v) {
			dns = append(dns, v)
		}
	}
	out := map[string]string{}
	for batch := range slices.Chunk(dns, managerBatch) {
		var b strings.Builder
		b.WriteString("(|")
		for _, dn := range batch {
			b.WriteString("(distinguishedName=" + ldap.EscapeFilter(dn) + ")")
		}
		b.WriteString(")")
		found, _, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
			BaseDN: s.cfg.LDAP.BaseDN, Scope: ldapconn.ScopeSub, Filter: b.String(),
			Attributes: []string{"objectGUID"}, PageSize: managerBatch + 1, MaxBytes: verifyEntryMaxSize,
		}, managerBatch)
		if err != nil {
			return nil, err
		}
		for _, e := range found {
			if id := entryUUID(e, KindActiveDirectory); id != "" {
				out[strings.ToLower(e.DN)] = id
			}
		}
	}
	return out, nil
}

// groupMembers returns a page of the ids of the people in the group,
// directly or through nested groups. One in-chain search from the people's
// side (memberOf) replaces reading every member list, whatever the size of
// the group. A primary group is not in memberOf: the group's own, and
// Domain Users and Domain Guests nested in it, are matched by
// primaryGroupID.
func (s *Server) groupMembers(ctx context.Context, sess ldapconn.Session, guid string, limit int, cur changeCursor, out *changesResponseBody) error {
	idFilter, err := resolveIDFilter(guid, KindActiveDirectory)
	if err != nil {
		return err
	}
	groups, _, err := sess.SearchAll(ctx, s.groupRequest("(&(objectClass=group)"+idFilter+")"), 1)
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		out.Result = ResultGroupNotFound
		return nil
	}
	inGroup := "(memberOf:" + ruleInChain + ":=" + ldap.EscapeFilter(groups[0].DN) + ")"
	self, err := readEntry(ctx, sess, groups[0].DN, []string{"objectSid"})
	if err != nil {
		return err
	}
	filter := "(|" + inGroup
	if v := values(self, "objectSid"); len(v) == 1 {
		own, ok := sidRID(v[0])
		if ok {
			filter += fmt.Sprintf("(primaryGroupID=%d)", own)
		}
		for _, rid := range []uint32{ridDomainUsers, ridDomainGuests} {
			sid, ok := primaryGroupSID(v[0], rid)
			if !ok || rid == own {
				continue
			}
			nested, _, err := sess.SearchAll(ctx, s.groupRequest("(&(objectSid="+escapeBytes(sid)+")"+inGroup+")"), 1)
			if err != nil {
				return err
			}
			if len(nested) > 0 {
				filter += fmt.Sprintf("(primaryGroupID=%d)", rid)
			}
		}
	}
	entries, next, more, special, err := s.window(ctx, sess, s.cfg.UserFilter+filter+")", nil, cur, limit)
	if err != nil || special != "" {
		out.Result = special
		return err
	}
	members := make([]string, 0, len(entries))
	for _, e := range entries {
		id := entryUUID(e, KindActiveDirectory)
		if id == "" {
			return fmt.Errorf("%w: entry without an id", ldapconn.ErrSearchFailed)
		}
		members = append(members, id)
	}
	out.Members, out.Cursor, out.More = &members, encodeCursor(next), more
	return nil
}

// sidRID is the last sub-authority of a binary SID.
func sidRID(sid []byte) (uint32, bool) {
	if len(sid) < 12 || len(sid) != 8+4*int(sid[1]) {
		return 0, false
	}
	b := sid[len(sid)-4:]
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24, true
}

// confirm says for every id whether the person is there. Absent ones are
// looked up again in the whole naming context, so that a person who moved
// out of the base DN is not reported as deleted.
func (s *Server) confirm(ctx context.Context, sess ldapconn.Session, ri *rootInfo, ids []string, out *changesResponseBody) error {
	presence := make(map[string]string, len(ids))
	for _, id := range ids {
		presence[id] = PresenceNotFound
	}
	head := nearestNC(ri.ncs, s.cfg.LDAP.baseDN)
	if head == nil {
		return fmt.Errorf("%w: naming contexts unknown", ldapconn.ErrUnavailable)
	}
	look := func(base, extra, as string) error {
		var b strings.Builder
		n := 0
		for _, id := range ids {
			if presence[id] == PresenceNotFound {
				guid, err := ldapconn.UUIDToGUID(id)
				if err != nil {
					return err
				}
				b.WriteString("(objectGUID=" + escapeBytes(guid) + ")")
				n++
			}
		}
		if n == 0 {
			return nil
		}
		found, _, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
			BaseDN: base, Scope: ldapconn.ScopeSub, Filter: "(&" + extra + "(|" + b.String() + "))",
			Attributes: []string{"objectGUID"}, PageSize: maxConfirmIDs + 1, MaxBytes: maxResponseBytes / 2,
		}, maxConfirmIDs)
		if err != nil {
			return err
		}
		for _, e := range found {
			if id := entryUUID(e, KindActiveDirectory); presence[id] == PresenceNotFound {
				presence[id] = as
			}
		}
		return nil
	}
	if err := look(s.cfg.LDAP.BaseDN, s.cfg.UserFilter, PresencePresent); err != nil {
		return err
	}
	if err := look(head.String(), "", PresenceOutOfScope); err != nil {
		return err
	}
	out.Presence = presence
	return nil
}

// pickGroups finds groups whose name starts with the query, or by id.
func (s *Server) pickGroups(ctx context.Context, sess ldapconn.Session, in changesRequestBody, out *changesResponseBody) error {
	var b strings.Builder
	b.WriteString("(&(objectClass=group)")
	if len(in.ObjectGUIDs) > 0 {
		b.WriteString("(|")
		for _, id := range in.ObjectGUIDs {
			guid, err := ldapconn.UUIDToGUID(id)
			if err != nil {
				return err
			}
			b.WriteString("(objectGUID=" + escapeBytes(guid) + ")")
		}
		b.WriteString(")")
	} else {
		b.WriteString("(" + s.cfg.GroupNameAttribute + "=" + ldap.EscapeFilter(in.Query) + "*)")
	}
	b.WriteString(")")
	limit := maxGroupPicks
	if len(in.ObjectGUIDs) > 0 {
		limit = maxConfirmIDs
	}
	found, truncated, err := sess.SearchAll(ctx, s.groupRequest(b.String()), limit)
	if err != nil {
		return err
	}
	groups := make([]changesGroup, 0, len(found))
	for _, e := range found {
		if g := s.toGroup(e, KindActiveDirectory); g.ObjectGUID != "" {
			groups = append(groups, changesGroup{ObjectGUID: g.ObjectGUID, Name: g.Name})
		}
	}
	out.Groups, out.More = &groups, truncated
	return nil
}

// validateChanges checks the members a kind allows and canonicalises ids.
func validateChanges(in *changesRequestBody) (changeCursor, string) {
	cur, ok := decodeCursor(in.Cursor)
	if !ok {
		return cur, "bad_cursor"
	}
	if in.Limit == 0 {
		in.Limit = defaultChangesPage
	}
	if in.Limit < 1 || in.Limit > maxChangesPage {
		return cur, "bad_limit"
	}
	if len(in.Attributes) > maxAttributes || len(in.ObjectGUIDs) > maxConfirmIDs || len(in.Query) > maxLoginRunes || strings.ContainsRune(in.Query, 0) {
		return cur, "too_many"
	}
	for i, id := range in.ObjectGUIDs {
		if in.ObjectGUIDs[i], ok = ldapconn.CanonicalUUID(id); !ok {
			return cur, "bad_object_guid"
		}
	}
	switch in.Kind {
	case ChangesPeople:
	case ChangesMembers:
		if in.GroupGUID, ok = ldapconn.CanonicalUUID(in.GroupGUID); !ok {
			return cur, "bad_object_guid"
		}
	case ChangesConfirm:
		if len(in.ObjectGUIDs) == 0 {
			return cur, "bad_object_guid"
		}
	case ChangesGroups:
		if len(in.ObjectGUIDs) == 0 && in.Query == "" {
			return cur, "bad_query"
		}
	default:
		return cur, "bad_kind"
	}
	return cur, ""
}

func (s *Server) directoryChanges(ctx context.Context, in changesRequestBody, cur changeCursor) *changesResponseBody {
	down := func(kind string) *changesResponseBody {
		return &changesResponseBody{Result: ResultDirectoryDown, Directory: verifyDirectoryBody{Kind: kind}}
	}
	sess, err := s.cred.OpenSession(ctx)
	if err != nil {
		return down(KindUnknown)
	}
	defer sess.Close()
	ri, err := s.rootInfo(ctx, sess.RootDSE)
	if err != nil {
		return down(KindUnknown)
	}
	out := &changesResponseBody{Directory: verifyDirectoryBody{Kind: ri.kind}}
	if ri.kind != KindActiveDirectory {
		out.Result = ResultNotSupported
		return out
	}
	switch in.Kind {
	case ChangesPeople:
		err = s.changedPeople(ctx, sess, in, cur, out)
	case ChangesMembers:
		err = s.groupMembers(ctx, sess, in.GroupGUID, in.Limit, cur, out)
	case ChangesConfirm:
		err = s.confirm(ctx, sess, ri, in.ObjectGUIDs, out)
	case ChangesGroups:
		err = s.pickGroups(ctx, sess, in, out)
	}
	if err != nil {
		// Never a partial answer: the caller would read an absence into it.
		return down(ri.kind)
	}
	if out.Result == "" {
		out.Result = ResultOK
	}
	return out
}

func (s *Server) handleDirectoryChanges(ctx context.Context, w http.ResponseWriter, log *slog.Logger, reqID string, verified *reqauth.Verified) {
	const event = "bridge_directory_changes"
	if s.cred == nil {
		routeReply(w, log, reqID, event, "", ErrVerifyNotConfigured, nil)
		return
	}
	var in changesRequestBody
	reason := decodeStrict(bytes.TrimSpace(verified.Body), &in)
	var cur changeCursor
	if reason == "" {
		cur, reason = validateChanges(&in)
	}
	if reason != "" {
		routeReply(w, log, reqID, event, reason, nil, nil)
		return
	}
	// A gate of its own: a long read must never use up what people need to
	// sign in.
	release, err := acquire(s.syncGate)
	if err != nil {
		routeReply(w, log, reqID, event, "", err, nil)
		return
	}
	defer release()
	start := s.now()
	out := s.directoryChanges(ctx, in, cur)
	count := len(out.Presence)
	if out.People != nil {
		count = len(*out.People)
	} else if out.Members != nil {
		count = len(*out.Members)
	} else if out.Groups != nil {
		count = len(*out.Groups)
	}
	// Counts and codes only: never an id, a DN, a name, a query or a value.
	log.Info(event, "kind", in.Kind, "result", out.Result, "count", count, "more", out.More,
		"duration_ms", s.now().Sub(start).Milliseconds(), "directory_kind", out.Directory.Kind)
	routeReply(w, log, reqID, event, "", nil, out)
}
