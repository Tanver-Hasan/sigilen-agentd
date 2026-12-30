package bridge

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/testclient"
)

var updateContract = flag.Bool("update-contract", false, "rewrite testdata/workforce-contract.json")

const newPass = "Brand-New-Pass-77"

// withReset turns on password_reset with the fixture's reset account.
func withReset(t *testing.T) func(map[string]any) {
	return func(m map[string]any) {
		m["password_reset"] = map[string]any{"bind_dn": ldaptest.ResetDN, "bind_password_file": writeFile(t, t.TempDir(), "reset.pw", ldaptest.ResetPass)}
	}
}

func workforceHarness(t *testing.T, mutate func(map[string]any)) *verifyHarness {
	h := newVerifyHarness(t, vhOptions{mutate: mutate})
	h.ldap.Add(&ldaptest.Entry{DN: ldaptest.ResetDN, Password: ldaptest.ResetPass, Attrs: map[string][][]byte{"objectClass": {[]byte("user")}}})
	for dn, attrs := range map[string]map[string]string{
		ldaptest.BaseDN:  {"minPwdLength": "14", "pwdHistoryLength": "24", "minPwdAge": "-864000000000", "pwdProperties": "1"},
		ldaptest.AdaDN:   {"userAccountControl": "512", "accountExpires": "0", "pwdLastSet": "0"},
		ldaptest.StaffDN: {"groupType": "-2147483646"},
	} {
		for k, v := range attrs {
			h.ldap.SetAttr(dn, k, v)
		}
	}
	for _, st := range ldaptest.StateUsers {
		h.ldap.SetAttr("CN="+st.Login+",OU=People,"+ldaptest.BaseDN, "userAccountControl", "512")
	}
	return h
}

type pwResp struct {
	Result     string          `json:"result"`
	Reason     string          `json:"reason"`
	Policy     *PasswordPolicy `json:"policy"`
	AccountRef string          `json:"account_ref"`
	Retry      int             `json:"retry_after_seconds"`
	Error      string          `json:"error"`
}

func (h *verifyHarness) change(login, oldPw, newPw string) (int, pwResp) {
	h.t.Helper()
	status, body, err := h.client.ChangePassword(context.Background(), h.ring.Current(), login, oldPw, newPw)
	return h.pw(status, body, err)
}

func (h *verifyHarness) resetPw(guid, newPw string) (int, pwResp) {
	h.t.Helper()
	status, body, err := h.client.ResetPassword(context.Background(), h.ring.Current(), guid, newPw)
	return h.pw(status, body, err)
}

func (h *verifyHarness) pw(status int, body []byte, err error) (int, pwResp) {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
	var r pwResp
	if err := json.Unmarshal(body, &r); err != nil {
		h.t.Fatal(err)
	}
	return status, r
}

func modifies(h *verifyHarness) (n int) {
	for _, op := range h.ldap.Ops() {
		if op.Kind == "modify" {
			n++
		}
	}
	return n
}

func guidOf(t *testing.T, b []byte) string {
	t.Helper()
	u, err := ldapconn.GUIDToUUID(b)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestHealthListsAbilities(t *testing.T) {
	for name, c := range map[string]struct {
		o    vhOptions
		want []string
	}{
		"active directory": {vhOptions{}, []string{"directory_sync", "password_change"}},
		"everything on": {vhOptions{mutate: func(m map[string]any) {
			withReset(t)(m)
			m["nested_groups_method"] = "token_groups"
		}}, []string{"directory_sync", "password_change", "password_reset", "token_groups"}},
		"no key":        {vhOptions{noKeys: true}, []string{"directory_sync"}},
		"not directory": {vhOptions{nonAD: true}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newVerifyHarness(t, c.o)
			status, body, err := h.client.Get(context.Background(), "/v1/health")
			var r struct{ Abilities []string }
			if err != nil || status != http.StatusOK || json.Unmarshal(body, &r) != nil || !reflect.DeepEqual(r.Abilities, c.want) {
				t.Fatalf("status %d err %v abilities %v, want %v", status, err, r.Abilities, c.want)
			}
		})
	}
}

// StartTLS never gets a password ability, and the client itself refuses the
// write.
func TestPasswordAbilitiesNeedLDAPS(t *testing.T) {
	h := workforceHarness(t, withReset(t))
	h.srv.cfg.LDAP.tlsMode = ldapconn.ModeStartTLS
	if got := h.srv.abilities(context.Background()); !reflect.DeepEqual(got, []string{"directory_sync"}) {
		t.Fatalf("abilities over StartTLS: %v", got)
	}
	if _, r := h.change("ada", ldaptest.AdaPass, newPass); r.Result != ResultNotSupported {
		t.Fatalf("change over StartTLS: %+v", r)
	}
	if n := modifies(h); n != 0 {
		t.Fatalf("%d writes", n)
	}
	m := baseConfig(t)
	ldapSection(m)["url"], ldapSection(m)["start_tls"] = "ldap://dc.example.test", true
	withReset(t)(m)
	if _, err := parse(t, m); err == nil || !strings.Contains(err.Error(), "ldaps") {
		t.Fatalf("password_reset over StartTLS: %v", err)
	}
}

func TestChangeExpiredPassword(t *testing.T) {
	for _, login := range []string{"pwexpired", "mustchange"} {
		h := workforceHarness(t, nil)
		dn := "CN=" + login + ",OU=People," + ldaptest.BaseDN
		status, r := h.change(login, ldaptest.StatePass, newPass)
		if status != http.StatusOK || r.Result != ResultOK || r.AccountRef != "" {
			t.Fatalf("%s: %d %+v", login, status, r)
		}
		if got := h.ldap.PasswordOf(dn); got != newPass {
			t.Fatalf("%s: directory has another password", login)
		}
		// The user's own change: one modify on the service account's
		// connection, whose account has no reset right in the double.
		for _, op := range h.ldap.Ops() {
			if op.Kind == "modify" && op.BindDN != ldaptest.ServiceDN {
				t.Fatalf("%s: modify as another account", login)
			}
		}
		if n := modifies(h); n != 1 {
			t.Fatalf("%s: %d writes", login, n)
		}
		if v := h.ok(testclient.Input{Login: login, Password: newPass}); v.Result != ResultOK {
			t.Fatalf("%s: sign-in after change: %+v", login, v)
		}
	}
}

func TestChangePasswordRefusals(t *testing.T) {
	recent := "134110000000000000" // 2025-12
	for _, c := range []struct {
		name, old, new string
		rules          ldaptest.PasswordRules
		attrs          map[string]string
		result, reason string
		writes         int
	}{
		{name: "wrong old password", old: "Wrong-Pass-9", new: newPass, result: ResultInvalidCredentials, writes: 1},
		{name: "too short", new: "Short-1", rules: ldaptest.PasswordRules{MinLength: 14}, result: ResultPasswordRejected, reason: RejectTooShort, writes: 1},
		{name: "in the history", new: newPass, rules: ldaptest.PasswordRules{Used: []string{newPass}}, result: ResultPasswordRejected, reason: RejectUsedOrBanned, writes: 1},
		{name: "changed today", new: newPass, rules: ldaptest.PasswordRules{MinLength: 99}, attrs: map[string]string{"pwdLastSet": "now"}, result: ResultPasswordRejected, reason: RejectTooRecent, writes: 1},
		{name: "changed long ago", new: newPass, rules: ldaptest.PasswordRules{MinLength: 99}, attrs: map[string]string{"pwdLastSet": recent}, result: ResultPasswordRejected, reason: RejectUsedOrBanned, writes: 1},
		{name: "one kind of character", new: "aaaaaaaaaaaaaaaaaaaa", rules: ldaptest.PasswordRules{MinLength: 99}, result: ResultPasswordRejected, reason: RejectTooSimple, writes: 1},
		{name: "has the name", new: "Lovelace-2027-Spring", rules: ldaptest.PasswordRules{MinLength: 99}, result: ResultPasswordRejected, reason: RejectTooSimple, writes: 1},
		{name: "cannot change", new: newPass, rules: ldaptest.PasswordRules{Denied: true}, result: ResultNotPermitted, writes: 1},
		{name: "locked", new: newPass, rules: ldaptest.PasswordRules{Locked: true}, result: ResultAccountLocked, writes: 1},
		{name: "no answer", new: newPass, rules: ldaptest.PasswordRules{Drop: true}, result: ResultOutcomeUnknown, writes: 1},
		{name: "disabled", new: newPass, attrs: map[string]string{"userAccountControl": "514"}, result: ResultAccountDisabled},
		{name: "account expired", new: newPass, attrs: map[string]string{"accountExpires": recent}, result: ResultAccountExpired},
		{name: "state unreadable", new: newPass, attrs: map[string]string{"userAccountControl": "x"}, result: ResultNotPermitted},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := workforceHarness(t, nil)
			h.ldap.SetPasswordRules(ldaptest.AdaDN, c.rules)
			for k, v := range c.attrs {
				if v == "now" {
					v = fmt.Sprint(h.srv.now().Unix()*10_000_000 + fileTimeUnixEpoch)
				}
				h.ldap.SetAttr(ldaptest.AdaDN, k, v)
			}
			old := c.old
			if old == "" {
				old = ldaptest.AdaPass
			}
			status, r := h.change("ada", old, c.new)
			if status != http.StatusOK || r.Result != c.result || r.Reason != c.reason {
				t.Fatalf("got %d %+v, want %s %s", status, r, c.result, c.reason)
			}
			if c.reason != "" && (r.Policy == nil || r.Policy.MinLength != 14 || r.Policy.History != 24 || !r.Policy.Complexity || r.Policy.MinAgeSeconds != 86400) {
				t.Fatalf("policy %+v", r.Policy)
			}
			if h.ldap.PasswordOf(ldaptest.AdaDN) != ldaptest.AdaPass {
				t.Fatal("the password changed")
			}
			if r.AccountRef == "" {
				t.Fatal("no account_ref to count the failure by")
			}
			if n := modifies(h); n != c.writes {
				t.Fatalf("%d writes, want %d (nothing is retried)", n, c.writes)
			}
			logs := h.logs.String()
			for _, secret := range []string{old, c.new, `"ada"`, "Lovelace", "CN=", "0000052D"} {
				if strings.Contains(logs, secret) {
					t.Fatalf("log contains %q", secret)
				}
			}
		})
	}
}

// Guessing the old password on this route uses the same budget as sign-in.
func TestChangePasswordCountsInTheSignInBudget(t *testing.T) {
	h := workforceHarness(t, func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 3} })
	for range 2 {
		if _, r := h.change("ada", "Wrong-Pass-9", newPass); r.Result != ResultInvalidCredentials {
			t.Fatalf("%+v", r)
		}
	}
	if r := h.ok(testclient.Input{Login: "ada", Password: "Wrong-Pass-8"}); r.Result != ResultInvalidCredentials {
		t.Fatalf("%+v", r)
	}
	n := modifies(h)
	if _, r := h.change("ada@corp.example", ldaptest.AdaPass, newPass); r.Result != ResultThrottled || r.Retry < 1 {
		t.Fatalf("after three wrong passwords: %+v", r)
	}
	if modifies(h) != n {
		t.Fatal("a throttled change reached the directory")
	}
}

func TestChangePasswordRequestRules(t *testing.T) {
	h := workforceHarness(t, nil)
	for name, c := range map[string]struct{ old, new string }{
		"same password": {ldaptest.AdaPass, ldaptest.AdaPass}, "control character": {ldaptest.AdaPass, "New-Pass\n-123456"},
	} {
		if status, _ := h.change("ada", c.old, c.new); status != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, status)
		}
	}
	// Two passwords sealed for another login do not open.
	jti := testclient.NewJTI()
	p, _ := h.client.Seal(h.ring.Current(), jti, "somebody", ldaptest.AdaPass)
	body, _ := json.Marshal(map[string]any{"login": "ada", "old_password": p, "new_password": p})
	if status, _, _ := h.client.Post(context.Background(), "/v1/change-password", body, jti); status != http.StatusBadRequest {
		t.Fatalf("status %d", status)
	}
	if modifies(h) != 0 {
		t.Fatal("a refused request reached the directory")
	}
}

func TestResetPassword(t *testing.T) {
	ada := guidOf(t, ldaptest.GUID(0xa1))
	t.Run("off by default", func(t *testing.T) {
		h := workforceHarness(t, nil)
		if status, r := h.resetPw(ada, newPass); status != http.StatusServiceUnavailable || r.Error != "not_configured" {
			t.Fatalf("%d %+v", status, r)
		}
	})
	t.Run("with its own account", func(t *testing.T) {
		h := workforceHarness(t, withReset(t))
		if _, r := h.resetPw(ada, newPass); r.Result != ResultOK || h.ldap.PasswordOf(ldaptest.AdaDN) != newPass {
			t.Fatalf("%+v", r)
		}
		for _, op := range h.ldap.Ops() {
			if op.Kind == "modify" && op.BindDN != ldaptest.ResetDN {
				t.Fatal("reset with the sign-in account")
			}
		}
	})
	t.Run("the history still applies", func(t *testing.T) {
		h := workforceHarness(t, withReset(t))
		h.ldap.SetPasswordRules(ldaptest.AdaDN, ldaptest.PasswordRules{Used: []string{newPass}})
		if _, r := h.resetPw(ada, newPass); r.Result != ResultPasswordRejected || r.Reason != RejectUsedOrBanned {
			t.Fatalf("%+v", r)
		}
	})
	for name, c := range map[string]struct{ attr, value, want string }{
		"protected administrator": {"adminCount", "1", ResultNotPermitted},
		"disabled":                {"userAccountControl", "514", ResultAccountDisabled},
		"smart card only":         {"userAccountControl", "262656", ResultLogonNotPermitted},
	} {
		t.Run(name, func(t *testing.T) {
			h := workforceHarness(t, withReset(t))
			h.ldap.SetAttr(ldaptest.AdaDN, c.attr, c.value)
			if _, r := h.resetPw(ada, newPass); r.Result != c.want || modifies(h) != 0 {
				t.Fatalf("%+v, %d writes", r, modifies(h))
			}
		})
	}
	t.Run("not the sign-in account", func(t *testing.T) {
		m := baseConfig(t)
		withReset(t)(m)
		m["password_reset"].(map[string]any)["bind_dn"] = ldapSection(m)["bind_dn"]
		if _, err := parse(t, m); err == nil {
			t.Fatal("accepted ldap.bind_dn as the reset account")
		}
	})
}

type changesResp struct {
	Result   string          `json:"result"`
	People   []changedPerson `json:"people"`
	Members  []string        `json:"members"`
	Presence map[string]string
	Groups   []changesGroup `json:"groups"`
	Cursor   string         `json:"cursor"`
	More     bool           `json:"more"`
	Refused  []string       `json:"attributes_refused"`
}

func (h *verifyHarness) changes(in map[string]any) changesResp {
	h.t.Helper()
	status, body, err := h.client.DirectoryChanges(context.Background(), in)
	if err != nil || status != http.StatusOK {
		h.t.Fatalf("status %d: %v %s", status, err, body)
	}
	var r changesResp
	if err := json.Unmarshal(body, &r); err != nil {
		h.t.Fatal(err)
	}
	return r
}

// readAll follows the cursor to the end; each page may run a hook.
func (h *verifyHarness) readAll(in map[string]any, page func(n int)) (changesResp, int) {
	h.t.Helper()
	all := changesResp{}
	in = maps.Clone(in)
	for n := 1; ; n++ {
		r := h.changes(in)
		if r.Result != ResultOK || n > 500 {
			h.t.Fatalf("page %d: %+v", n, r)
		}
		all.People, all.Members, all.Cursor = append(all.People, r.People...), append(all.Members, r.Members...), r.Cursor
		if !r.More {
			return all, n
		}
		if page != nil {
			page(n)
		}
		in["cursor"] = r.Cursor
	}
}

func TestDirectoryChangesPeople(t *testing.T) {
	h := workforceHarness(t, func(m map[string]any) {
		ldapSection(m)["allowed_attributes"] = append(slices.Clone(DefaultAllowedAttributes), "department", "manager")
	})
	for i := range 130 {
		u := ldaptest.NewUser(fmt.Sprintf("CN=u%03d,OU=People,%s", i, ldaptest.BaseDN), fmt.Sprintf("u%03d", i), uint32(i))
		u.Attrs["manager"] = [][]byte{[]byte(ldaptest.AdaDN)}
		h.ldap.Add(u)
	}
	req := map[string]any{"kind": "people", "limit": 20, "attributes": []string{"mail", "department", "manager", "unicodePwd", "title"}}
	first := "CN=u000,OU=People," + ldaptest.BaseDN
	// u000 changes after its page was read: it moves up and is met again.
	all, pages := h.readAll(req, func(n int) {
		if n == 3 {
			h.ldap.SetAttr(first, "department", "Finance")
			h.ldap.SetAttr("CN=u001,OU=People,"+ldaptest.BaseDN, "userAccountControl", "514")
		}
	})
	last := map[string]changedPerson{}
	for _, p := range all.People {
		last[p.ObjectGUID] = p
	}
	if pages < 7 {
		t.Fatalf("%d pages for 130 people at 20 a page", pages)
	}
	id := func(n uint32) string { return guidOf(t, ldaptest.NewUser("CN=x", "x", n).Attrs["objectGUID"][0]) }
	for i := range uint32(130) {
		p, ok := last[id(i)]
		if !ok || p.ManagerGUID != guidOf(t, ldaptest.GUID(0xa1)) {
			t.Fatalf("person %d: %v %+v", i, ok, p)
		}
	}
	if got := last[id(0)].Attributes["department"].Values; len(got) != 1 || got[0] != "Finance" {
		t.Fatalf("a change during the read was lost: %v", got)
	}
	if last[id(1)].State != "disabled" || last[id(2)].State != "active" {
		t.Fatalf("states %q %q", last[id(1)].State, last[id(2)].State)
	}
	if r := h.changes(req); !slices.Equal(r.Refused, []string{"unicodePwd", "title"}) {
		t.Fatalf("refused %v", r.Refused)
	}

	// Incremental: nothing, then exactly the changed person.
	req["cursor"] = all.Cursor
	if r, _ := h.readAll(req, nil); len(r.People) != 0 {
		t.Fatalf("%d people without a change", len(r.People))
	}
	h.ldap.SetAttr(first, "department", "Sales")
	if r, _ := h.readAll(req, nil); len(r.People) != 1 || r.People[0].ObjectGUID != id(0) {
		t.Fatalf("incremental: %+v", r.People)
	}

	// Another domain controller counts changes on its own.
	h.ldap.Invocation = "-other"
	if r := h.changes(req); r.Result != ResultRestart || r.People != nil {
		t.Fatalf("other controller: %+v", r)
	}
	if strings.Contains(h.logs.String(), "u001") || strings.Contains(h.logs.String(), "CN=") {
		t.Fatal("log contains directory data")
	}
}

func TestDirectoryChangesMembers(t *testing.T) {
	h := workforceHarness(t, nil)
	var members []string
	for i := range 90 {
		u := ldaptest.NewUser(fmt.Sprintf("CN=m%03d,OU=People,%s", i, ldaptest.BaseDN), fmt.Sprintf("m%03d", i), uint32(i))
		u.Attrs["primaryGroupID"] = [][]byte{[]byte("514")}
		h.ldap.Add(u)
		members = append(members, u.DN)
	}
	h.ldap.SetAttr(ldaptest.StaffDN, "member", append(members, ldaptest.AdaDN)...)
	all := map[string]any{"kind": "members", "group_guid": guidOf(t, ldaptest.GUID(0xb2)), "limit": 25}
	// All Staff contains Staff: nested members, in pages.
	r, pages := h.readAll(all, nil)
	slices.Sort(r.Members)
	if got := len(slices.Compact(r.Members)); got != 91 || pages < 4 {
		t.Fatalf("%d members in %d pages", got, pages)
	}
	// Domain Users has no member values for its primary members.
	r, _ = h.readAll(map[string]any{"kind": "members", "group_guid": guidOf(t, ldaptest.GUID(0xb3))}, nil)
	if !slices.Contains(r.Members, guidOf(t, ldaptest.GUID(0xa1))) {
		t.Fatal("primary group members are missing")
	}
	// Domain Users nested in Staff brings its primary members along.
	h.ldap.SetAttr(ldaptest.StaffDN, "member", ldaptest.DomUsersDN)
	r, _ = h.readAll(all, nil)
	if !slices.Contains(r.Members, guidOf(t, ldaptest.GUID(0xa1))) {
		t.Fatal("primary members of a nested group are missing")
	}
	if r := h.changes(map[string]any{"kind": "members", "group_guid": guidOf(t, ldaptest.GUID(0x01))}); r.Result != ResultGroupNotFound || r.Members != nil {
		t.Fatalf("missing group: %+v", r)
	}
}

func TestDirectoryChangesConfirmAndGroups(t *testing.T) {
	h := workforceHarness(t, func(m map[string]any) { ldapSection(m)["base_dn"] = "OU=People," + ldaptest.BaseDN })
	out := ldaptest.NewUser("CN=moved,OU=Elsewhere,"+ldaptest.BaseDN, "moved", 1)
	h.ldap.Add(out)
	ada, moved, gone := guidOf(t, ldaptest.GUID(0xa1)), guidOf(t, out.Attrs["objectGUID"][0]), guidOf(t, ldaptest.GUID(0x02))
	r := h.changes(map[string]any{"kind": "confirm", "object_guids": []string{ada, moved, gone}})
	want := map[string]string{ada: PresencePresent, moved: PresenceOutOfScope, gone: PresenceNotFound}
	if !maps.Equal(r.Presence, want) {
		t.Fatalf("%v", r.Presence)
	}
	h = workforceHarness(t, nil)
	if r := h.changes(map[string]any{"kind": "groups", "query": "all"}); len(r.Groups) != 1 || r.Groups[0].Name != "All Staff" {
		t.Fatalf("%+v", r.Groups)
	}
}

// A directory that fails gives no partial answer.
func TestDirectoryChangesFailClosed(t *testing.T) {
	h := workforceHarness(t, nil)
	_ = h.ldap.Close()
	r := h.changes(map[string]any{"kind": "people"})
	if r.Result != ResultDirectoryDown || r.People != nil || r.Cursor != "" {
		t.Fatalf("%+v", r)
	}
}

func TestDirectoryChangesRejectsBadInput(t *testing.T) {
	h := workforceHarness(t, nil)
	for _, in := range []map[string]any{
		{"kind": "everything"}, {"kind": "people", "limit": 501}, {"kind": "people", "cursor": "e30"},
		{"kind": "members"}, {"kind": "confirm"}, {"kind": "groups"}, {"kind": "people", "filter": "(cn=*)"},
	} {
		if status, _, err := h.client.DirectoryChanges(context.Background(), in); err != nil || status != http.StatusBadRequest {
			t.Errorf("%v: %d %v", in, status, err)
		}
	}
}

func TestTokenGroupsReplaceTheChainSearch(t *testing.T) {
	h := workforceHarness(t, func(m map[string]any) { m["nested_groups_method"], m["nested_group_limit"] = "token_groups", 100 })
	sids := [][]byte{ldaptest.SID(32, 545)} // built in: no group under the base
	for i := range uint32(70) {
		dn := fmt.Sprintf("CN=t%02d,OU=Groups,%s", i, ldaptest.BaseDN)
		sid := ldaptest.SID(21, 1001, 2002, 3003, 5000+i)
		h.ldap.Add(&ldaptest.Entry{DN: dn, Attrs: map[string][][]byte{"objectClass": {[]byte("group")}, "cn": {[]byte(dn[3:6])}, "objectGUID": {ldaptest.GUID(byte(i + 3))}, "objectSid": {sid}}})
		sids = append(sids, sid)
	}
	raw := make([]string, len(sids))
	for i, s := range sids {
		raw[i] = string(s)
	}
	h.ldap.SetAttr(ldaptest.AdaDN, "tokenGroups", raw...)
	h.ldap.ResetOps()
	_, body, err := h.client.VerifyCredentials(context.Background(), testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "nested", BridgeKey: h.ring.Current()})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := testclient.DecodeResult(body)
	// 70 token groups, memberOf's Staff and one outside, Domain Users.
	if r.Result != ResultOK || r.GroupsMechanism != MechanismTokenGroups || len(r.Groups) != 73 || r.GroupsTruncated {
		t.Fatalf("%s %s %d groups", r.Result, r.GroupsMechanism, len(r.Groups))
	}
	bySID := 0
	for _, op := range h.ldap.Ops() {
		if strings.Contains(op.Filter, ruleInChain) {
			t.Fatal("chain search used")
		}
		if strings.Contains(op.Filter, "(|(objectSid=") {
			bySID++
		}
	}
	if bySID != 2 {
		t.Fatalf("%d searches for 71 ids", bySID)
	}
}

// TestWorkforceContract records what the bridge answers on the newer
// routes. The Sigilen service tests its client against a copy of this file.
func TestWorkforceContract(t *testing.T) {
	h := workforceHarness(t, func(m map[string]any) {
		withReset(t)(m)
		ldapSection(m)["allowed_attributes"] = append(slices.Clone(DefaultAllowedAttributes), "department", "manager")
	})
	h.ldap.SetAttr(ldaptest.AdaDN, "department", "Research")
	h.ldap.SetPasswordRules(ldaptest.AdaDN, ldaptest.PasswordRules{MinLength: 14})
	ada, staff := guidOf(t, ldaptest.GUID(0xa1)), guidOf(t, ldaptest.GUID(0xb1))
	got := map[string]json.RawMessage{}
	rec := func(name string, status int, body []byte, err error) {
		t.Helper()
		if err != nil || status != http.StatusOK {
			t.Fatalf("%s: %d %v %s", name, status, err, body)
		}
		// account_ref comes from a key made for this run.
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		if _, ok := m["account_ref"]; ok {
			m["account_ref"] = strings.Repeat("A", 43)
			body, _ = json.Marshal(m)
		}
		got[name] = body
	}
	ctx, key := context.Background(), h.ring.Current()
	status, body, err := h.client.Get(ctx, "/v1/health")
	rec("health", status, []byte(strings.ReplaceAll(string(body), h.cfg.LDAP.serverName, "dc.corp.example")), err)
	status, body, err = h.client.ChangePassword(ctx, key, "ada", "Wrong-Pass-9", newPass)
	rec("change_wrong_old", status, body, err)
	status, body, err = h.client.ChangePassword(ctx, key, "ada", ldaptest.AdaPass, "Short-1")
	rec("change_too_short", status, body, err)
	status, body, err = h.client.ChangePassword(ctx, key, "ada", ldaptest.AdaPass, newPass)
	rec("change_ok", status, body, err)
	status, body, err = h.client.ResetPassword(ctx, key, ada, newPass+"-2")
	rec("reset_ok", status, body, err)
	for name, in := range map[string]map[string]any{
		"people":        {"kind": "people", "limit": 500, "attributes": []string{"mail", "department", "manager", "title"}},
		"members":       {"kind": "members", "group_guid": staff},
		"group_missing": {"kind": "members", "group_guid": guidOf(t, ldaptest.GUID(1))},
		"confirm":       {"kind": "confirm", "object_guids": []string{ada, guidOf(t, ldaptest.GUID(2))}},
		"groups":        {"kind": "groups", "query": "staff"},
	} {
		status, body, err = h.client.DirectoryChanges(ctx, in)
		rec(name, status, body, err)
	}
	r := h.changes(map[string]any{"kind": "people"})
	h.ldap.Invocation = "-other"
	status, body, err = h.client.DirectoryChanges(ctx, map[string]any{"kind": "people", "cursor": r.Cursor})
	rec("restart", status, body, err)

	out, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	path := filepath.Join("testdata", "workforce-contract.json")
	if *updateContract {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(out) {
		t.Fatalf("the contract changed; run go test ./internal/bridge -run TestWorkforceContract -update-contract\n%s", out)
	}
}
