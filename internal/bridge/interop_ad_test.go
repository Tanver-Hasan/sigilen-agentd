package bridge

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldapconn"
)

// TestInteropDirectory runs the password and sync code against a real
// directory server that speaks Active Directory's LDAP: a throwaway Samba AD
// domain controller (measured with 4.19.5), never a production directory,
// because it changes passwords. It runs only with SIGILEN_BRIDGE_AD_CONFIG,
// a bridge configuration with password_reset for DC=corp,DC=example, and
// needs these fixtures, all with the password Old-Horse-Pass-1 and
// department Research, under OU=Staff: ada and grace (members of the group
// team, itself a member of dept), linus, and must (must change at next
// logon); minimum password length 12, history 5, minimum age 0. The
// password_reset account needs Reset Password on OU=Staff.
func TestInteropDirectory(t *testing.T) {
	path := os.Getenv("SIGILEN_BRIDGE_AD_CONFIG")
	if path == "" {
		t.Skip("SIGILEN_BRIDGE_AD_CONFIG is not set")
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, Deps{Keys: noKeys{}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if got := s.abilities(ctx); !slices.Equal(got, []string{AbilityDirectorySync, AbilityPasswordChange, AbilityPasswordReset}) {
		t.Fatalf("abilities %v", got)
	}
	const old, fresh = "Old-Horse-Pass-1", "New-Horse-Pass-2"
	verify := func(login, pw string) *VerifyResult {
		t.Helper()
		r, err := s.VerifyCredentials(ctx, VerifyRequest{Login: login, Password: []byte(pw), Groups: GroupsNested})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	change := func(login, o, n string) *PasswordResult {
		t.Helper()
		nv, err := s.normalizeVerify(VerifyRequest{Login: login, Password: []byte(o), Attributes: []string{}})
		if err != nil {
			t.Fatal(err)
		}
		return s.changePassword(ctx, changeRequest{n: nv, old: []byte(o), new: []byte(n)})
	}

	// Sync reads before anything changes.
	read := func(in changesRequestBody) (people []changedPerson, members []string, cursor string) {
		t.Helper()
		for range 200 {
			cur, reason := validateChanges(&in)
			if reason != "" {
				t.Fatal(reason)
			}
			out := s.directoryChanges(ctx, in, cur)
			if out.Result != ResultOK {
				t.Fatalf("%s: %s", in.Kind, out.Result)
			}
			if out.People != nil {
				people = append(people, *out.People...)
			}
			if out.Members != nil {
				members = append(members, *out.Members...)
			}
			if in.Cursor = out.Cursor; !out.More {
				return people, members, in.Cursor
			}
		}
		t.Fatal("the read does not end")
		return
	}
	people, _, cursor := read(changesRequestBody{Kind: ChangesPeople, Limit: 2, Attributes: []string{"sAMAccountName", "mail"}})
	ids, states := map[string]string{}, map[string]string{}
	for _, p := range people {
		name := p.Attributes["sAMAccountName"].Values[0]
		ids[name], states[name] = p.ObjectGUID, p.State
	}
	for _, name := range []string{"ada", "grace", "linus", "must"} {
		if ids[name] == "" || states[name] != "active" {
			t.Fatalf("%s is %q in %d people", name, states[name], len(people))
		}
	}
	if states["Guest"] != "disabled" {
		t.Errorf("Guest is %q", states["Guest"])
	}
	picked := s.directoryChanges(ctx, changesRequestBody{Kind: ChangesGroups, Query: "dept"}, changeCursor{})
	if picked.Result != ResultOK || len(*picked.Groups) != 1 {
		t.Fatalf("groups: %+v", picked)
	}
	_, members, _ := read(changesRequestBody{Kind: ChangesMembers, GroupGUID: (*picked.Groups)[0].ObjectGUID})
	slices.Sort(members)
	want := []string{ids["ada"], ids["grace"]}
	slices.Sort(want)
	if !slices.Equal(slices.Compact(members), want) {
		t.Fatalf("nested members: %d", len(members))
	}
	gone := "00000000-0000-4000-8000-000000000001"
	c := s.directoryChanges(ctx, changesRequestBody{Kind: ChangesConfirm, ObjectGUIDs: []string{ids["ada"], gone}}, changeCursor{})
	if c.Result != ResultOK || c.Presence[ids["ada"]] != PresencePresent || c.Presence[gone] != PresenceNotFound {
		t.Fatalf("confirm: %+v", c)
	}

	// The user's own change.
	if r := verify("must", old); r.Result != ResultMustChangePassword {
		t.Logf("must-change sign-in: %s", r.Result)
	}
	if r := change("must", "Wrong-Horse-Pass-9", fresh); r.Result != ResultInvalidCredentials {
		t.Errorf("wrong old password: %+v", r)
	}
	if r := change("must", old, "Short-1"); r.Result != ResultPasswordRejected || r.Reason != RejectTooShort || r.Policy == nil {
		t.Errorf("short: %+v", r)
	}
	if r := change("must", old, "aaaaaaaaaaaaaaaaaa"); r.Result != ResultPasswordRejected || r.Reason != RejectTooSimple {
		t.Errorf("simple: %+v", r)
	}
	if r := change("must", old, fresh); r.Result != ResultOK {
		t.Fatalf("change: %+v", r)
	}
	if r := verify("must", fresh); r.Result != ResultOK {
		t.Fatalf("sign-in with the new password: %s", r.Result)
	}
	if r := change("must", fresh, old); r.Result != ResultPasswordRejected || r.Reason != RejectUsedOrBanned {
		t.Errorf("history: %+v", r)
	}
	changed, _, _ := read(changesRequestBody{Kind: ChangesPeople, Cursor: cursor, Attributes: []string{}})
	if len(changed) != 1 || changed[0].ObjectGUID != ids["must"] {
		t.Errorf("incremental read: %d people", len(changed))
	}

	// The reset with its own account; the sign-in account has no such right.
	if r := s.resetPassword(ctx, ids["linus"], []byte("Third-Horse-Pass-3")); r.Result != ResultOK {
		t.Errorf("reset: %+v", r)
	} else if r := verify("linus", "Third-Horse-Pass-3"); r.Result != ResultOK {
		t.Errorf("sign-in after reset: %s", r.Result)
	}
	if r := s.resetPassword(ctx, ids["linus"], []byte("Third-Horse-Pass-3")); r.Result != ResultPasswordRejected {
		// Active Directory documents that the policy hints control applies the
		// history to a reset; Samba 4.19.5 accepts the control and does not.
		t.Logf("reset to the current password: %s", r.Result)
	}
	s.reset, _ = ldapconn.New(cfg.DirectoryConfig(nil))
	if r := s.resetPassword(ctx, ids["linus"], []byte("Fourth-Horse-Pass-4")); r.Result != ResultNotPermitted {
		t.Errorf("reset with the sign-in account: %+v", r)
	}

	// tokenGroups holds what the chain search finds, and also the groups the
	// primary group is nested in.
	chain := verify("ada", old)
	cfg.NestedGroupsMethod = NestedTokenGroups
	token := verify("ada", old)
	names := func(r *VerifyResult) []string {
		var out []string
		for _, g := range r.Groups {
			out = append(out, g.Name)
		}
		slices.Sort(out)
		return out
	}
	if token.GroupsMechanism != MechanismTokenGroups || !slices.Contains(names(token), "dept") ||
		slices.ContainsFunc(names(chain), func(n string) bool { return !slices.Contains(names(token), n) }) {
		t.Errorf("chain %v, token %v (%s)", names(chain), names(token), token.GroupsMechanism)
	}
}

type noKeys struct{}

func (noKeys) Open(string, []byte, []byte, []byte, []byte) ([]byte, error) {
	return nil, os.ErrInvalid
}
