package netauth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
)

const (
	vecConnID   = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
	vecApp      = "la_01EXAMPLE"
	vecSession  = "RVhBTVBMRS1zZXNzaW9uLTAwMDEtMzItYnl0ZXMtISE" // "EXAMPLE-session-0001-32-bytes-!!"
	vecCursor   = "RVhBTVBMRS1jdXJzb3ItMDAwMQ"
	vecEcho     = `"wire":"1.2","request_id":"` + vecRequestID + `","conn_id":"` + vecConnID + `","app_id":"` + vecApp + `"`
	vecPassword = `"password":"EXAMPLE-secret \"1\""}`
	vecSearch   = `{` + vecEcho + `,"session":"` + vecSession + `","base":{"kind":"people"},"scope":"sub",` +
		`"filter":{"and":[{"eq":{"a":"objectclass","v":"inetOrgPerson"}},{"or":[{"pre":{"a":"uid","v":"al"}},{"eq":{"a":"memberof","ref":{"group":"vpn-users"}}},{"undef":true}]}]},` +
		`"want":{"member":false,"member_of":true},"limit":100`
	vecLDAPConfig = `{"wire":"1.2","ldap":{"listening":true,"certificate_not_after":1798761600,"not_served":{"la_02EXAMPLE":"disabled"}}}`
	vecUser       = `{"kind":"user","uid":"alice","uuid":"0f8fad5b-d9cb-869f-a165-70867728950e","cn":"Alice Example","sn":"Example","given_name":"Alice","display_name":"Alice Example","mail":"alice@example.com","member_of":["vpn-users"]}`
	vecGroup      = `{"kind":"group","cn":"vpn-users","uuid":"7c9e6679-7425-80de-944b-e07fc1f90ae7","description":"VPN users","member":["alice","bob"]}`
	vecContainer  = `{"kind":"container","which":"people"}`
)

func ldapVectors(t *testing.T, f *vectorFile, request func(name, reason, path, body string, edit func(*netauthtest.Claims)), sign func(name, typ, reason string, c map[string]any) answerVector) {
	t.Helper()
	type claims = map[string]any
	f.AskedLDAP = claims{"request_id": vecRequestID, "conn_id": vecConnID, "app_id": vecApp, "req_jti": vecReqJTI, "limit": 100, "want_member": true}

	request("ldap_config_request", "ok", netauth.PathLDAPConfig, vecLDAPConfig, nil)
	request("ldap_bind_service_request", "ok", netauth.PathLDAPBind, `{`+vecEcho+`,"bind":{"kind":"service"},`+vecPassword, nil)
	request("ldap_bind_user_request", "ok", netauth.PathLDAPBind, `{`+vecEcho+`,"bind":{"kind":"user","uid":"alice"},"client_certificate_sha256":"`+netauth.BodySHA256(nil)+`",`+vecPassword, nil)
	request("ldap_search_request_first", "ok", netauth.PathLDAPSearch, vecSearch+`}`, nil)
	request("ldap_search_request_cursor", "ok", netauth.PathLDAPSearch, vecSearch+`,"cursor":"`+vecCursor+`"}`, nil)
	// The token is right; the tenant answers 400 to the body.
	request("ldap_bind_request_wire_1_1", "ok", netauth.PathLDAPBind, `{`+strings.Replace(vecEcho, "1.2", "1.1", 1)+`,"bind":{"kind":"service"},`+vecPassword, nil)

	common := func() claims {
		return claims{"iss": vecIssuer, "aud": "urn:sigilen:connector:" + vecConnector, "iat": vecTime, "exp": vecTime + 60, "jti": "EXAMPLE-answer-0001",
			"req_jti": vecReqJTI, "wire": "1.2"}
	}
	echo := func() claims {
		c := common()
		c["request_id"], c["conn_id"], c["app_id"] = vecRequestID, vecConnID, vecApp
		return c
	}
	app := func(id, base, bind string) claims {
		return claims{"id": id, "base_dn": base, "source_addresses": []string{"192.0.2.31", "198.51.100.0/28"}, "user_bind": bind, "enabled": true}
	}
	const jenkins, gitlab = "ou=jenkins,dc=example,dc=com", "ou=gitlab,dc=example,dc=com"
	config := func(name string, invalid int, apps ...any) {
		c := common()
		c["ldap_apps"] = apps
		v := sign(name, netauth.TypeConfig, "ok", c)
		v.Typ, v.InvalidEntries = netauth.TypeConfig, invalid
		f.LDAPConfigs = append(f.LDAPConfigs, v)
	}
	pinned := app("la_02EXAMPLE", gitlab, "password_totp")
	pinned["client_certificate_sha256"] = netauth.BodySHA256(nil)
	config("ldap_config_two_apps", 0, app(vecApp, jenkins, "app_password"), pinned)
	config("ldap_config_bad_base_dn", 1, app(vecApp, jenkins, "app_password"), app("la_02EXAMPLE", "ou=GitLab,dc=example", "app_password"))
	config("ldap_config_unknown_user_bind", 1, app(vecApp, jenkins, "app_password"), app("la_02EXAMPLE", gitlab, "push"))

	bind := func(name, reason, kind string, edit func(claims)) {
		c := echo()
		c["decision"], c["session"], c["session_exp"] = "allow", vecSession, vecTime+3600
		c["bound"] = claims{"kind": "service"}
		if kind == netauth.LDAPUser {
			c["bound"] = claims{"kind": "user", "uid": "alice"}
		}
		if edit != nil {
			edit(c)
		}
		typ := netauth.TypeLDAPBind
		if reason == "bad_typ" {
			typ = netauth.TypeDecision
		}
		v := sign(name, typ, reason, c)
		v.Typ, v.Kind = netauth.TypeLDAPBind, kind
		if reason == "ok" {
			v.Result = c["decision"].(string)
		}
		f.LDAPBinds = append(f.LDAPBinds, v)
	}
	set := func(k string, v any) func(claims) { return func(c claims) { c[k] = v } }
	refuse := func(c claims) {
		delete(c, "bound")
		delete(c, "session")
		delete(c, "session_exp")
		c["decision"] = "deny"
	}
	bind("bind_allow_service", "ok", "service", nil)
	bind("bind_allow_user", "ok", "user", nil)
	bind("bind_deny", "ok", "user", refuse)
	bind("bind_challenge", "bad_decision", "user", func(c claims) { refuse(c); c["decision"] = "challenge" })
	bind("bind_allow_capital", "bad_decision", "user", set("decision", "Allow"))
	bind("bind_deny_with_session", "bad_decision", "user", func(c claims) { refuse(c); c["session"] = vecSession })
	bind("bind_allow_kind_differs", "bad_bound", "user", set("bound", claims{"kind": "service"}))
	bind("bind_allow_without_session", "bad_session", "user", func(c claims) { delete(c, "session") })
	bind("bind_session_exp_too_far", "bad_session", "user", set("session_exp", vecTime+28801))
	bind("bind_wrong_conn_id", "conn_id_mismatch", "user", set("conn_id", vecRequestID))
	bind("bind_wrong_app_id", "app_id_mismatch", "user", set("app_id", "la_02EXAMPLE"))
	bind("bind_wrong_req_jti", "req_jti_mismatch", "user", set("req_jti", "AAAAAAAAAAAAAAAAAAAAAA"))
	bind("bind_typ_is_radius_decision", "bad_typ", "user", nil)
	bind("bind_wire_1_1", "wire_mismatch", "user", set("wire", "1.1"))
	bind("bind_expired", "expired", "user", func(c claims) { c["iat"], c["exp"], c["session_exp"] = vecTime-91, vecTime-31, vecTime+60 })

	search := func(name, reason, status, entries string, count int, edit func(claims), body func(token string) any) {
		c := echo()
		c["status"], c["count"], c["entries_sha256"] = status, count, netauth.BodySHA256([]byte(entries))
		if edit != nil {
			edit(c)
		}
		typ := netauth.TypeLDAPResult
		if reason == "bad_typ" {
			typ = netauth.TypeLDAPBind
		}
		v := sign(name, typ, reason, c)
		out := any(map[string]string{"result": v.JWS, "entries": entries})
		if body != nil {
			out = body(v.JWS)
		}
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		v.Typ, v.Body = netauth.TypeLDAPResult, string(raw)
		if reason == "ok" {
			v.Result = status
		}
		f.LDAPSearches = append(f.LDAPSearches, v)
	}
	three := "[" + vecContainer + "," + vecUser + "," + vecGroup + "]"
	next := set("next", vecCursor)
	search("search_done_three_entries", "ok", "done", three, 3, nil, nil)
	search("search_more_with_next", "ok", "more", "["+vecUser+"]", 1, next, nil)
	search("search_done_empty", "ok", "done", "[]", 0, nil, nil)
	for _, status := range []string{"no_such_object", "not_allowed", "admin_limit", "session_ended"} {
		search("search_"+status, "ok", status, "[]", 0, nil, nil)
	}
	search("search_digest_differs", "entries_digest_mismatch", "done", three, 3, set("entries_sha256", netauth.BodySHA256([]byte("[]"))), nil)
	search("search_count_differs", "bad_count", "done", three, 2, nil, nil)
	search("search_unknown_kind", "bad_entry", "done", `[{"kind":"machine","cn":"x"}]`, 1, nil, nil)
	search("search_unknown_member", "bad_entry", "done", `[{"kind":"container","which":"people","note":"x"}]`, 1, nil, nil)
	search("search_more_without_next", "bad_next", "more", "["+vecUser+"]", 1, nil, nil)
	search("search_typ_is_bind", "bad_typ", "done", "[]", 0, nil, nil)
	search("search_entries_not_a_string", "malformed_answer", "done", "[]", 0, nil, func(token string) any {
		return claims{"result": token, "entries": []any{}}
	})
}

func askedLDAP(kind string) netauth.LDAPAsked {
	return netauth.LDAPAsked{RequestID: vecRequestID, ConnID: vecConnID, AppID: vecApp, JTI: vecReqJTI, Kind: kind, Limit: 100, Members: true}
}

func reasonOf(err error) string {
	if err == nil {
		return "ok"
	}
	return netauth.Reason(err)
}

func checkLDAPVectors(t *testing.T, f *vectorFile) {
	t.Helper()
	ctx := context.Background()
	for _, v := range f.LDAPConfigs {
		c, _ := vectorClient(t, v.VerifyAt)
		apps, ids, invalid, err := c.VerifyLDAPConfig(ctx, v.JWS, vecReqJTI)
		// The form of the base DN is judged by the caller (package dn).
		if v.Name == "ldap_config_bad_base_dn" {
			if len(apps) != 2 || apps[1].BaseDN != "ou=GitLab,dc=example" {
				t.Errorf("%s: %+v", v.Name, apps)
			}
			continue
		}
		if reasonOf(err) != v.Reason || invalid != v.InvalidEntries || len(ids) != invalid || len(apps) != 2-invalid {
			t.Errorf("%s: %s, %d invalid", v.Name, reasonOf(err), invalid)
		}
	}
	for _, v := range f.LDAPBinds {
		c, _ := vectorClient(t, v.VerifyAt)
		b, err := c.VerifyLDAPBind(ctx, v.JWS, askedLDAP(v.Kind))
		if reasonOf(err) != v.Reason || err == nil && b.Allowed != (v.Result == "allow") {
			t.Errorf("%s: %s, want %s", v.Name, reasonOf(err), v.Reason)
		}
		if v.Name == "bind_allow_user" && (b.UID != "alice" || b.Session != vecSession || !b.Expires.Equal(time.Unix(vecTime+3600, 0))) {
			t.Errorf("%s: %+v", v.Name, b)
		}
	}
	for _, v := range f.LDAPSearches {
		c, _ := vectorClient(t, v.VerifyAt)
		r, err := c.VerifyLDAPResult(ctx, []byte(v.Body), askedLDAP(""))
		if reasonOf(err) != v.Reason || err == nil && r.Status != v.Result {
			t.Errorf("%s: %s, want %s", v.Name, reasonOf(err), v.Reason)
		}
		if v.Name == "search_done_three_entries" && (len(r.Entries) != 3 || r.Entries[1].Mail != "alice@example.com" || !slices.Equal(r.Entries[2].Members, []string{"alice", "bob"})) {
			t.Errorf("%s: %+v", v.Name, r)
		}
		if v.Name == "search_more_with_next" && r.Next != vecCursor {
			t.Errorf("%s: next %q", v.Name, r.Next)
		}
	}
	if len(f.LDAPConfigs) != 3 || len(f.LDAPBinds) != 15 || len(f.LDAPSearches) != 14 {
		t.Fatal("LDAP vectors are missing")
	}
}

// The client itself produces the LDAP request vectors, but for the random
// request_id.
func TestClientMakesTheLDAPRequestVectors(t *testing.T) {
	var f vectorFile
	if err := json.Unmarshal(buildVectors(t), &f); err != nil {
		t.Fatal(err)
	}
	c, rt := vectorClient(t, vecTime)
	ctx := context.Background()
	group := &netauth.LDAPRef{Group: "vpn-users"}
	search := netauth.LDAPSearchRequest{ConnID: vecConnID, AppID: vecApp, Session: vecSession, Base: netauth.LDAPBase{Kind: "people"}, Scope: "sub", Limit: 100,
		Want: netauth.LDAPWant{MemberOf: true},
		Filter: netauth.LDAPFilter{And: []netauth.LDAPFilter{{Eq: &netauth.LDAPAssertion{Attribute: "objectclass", Value: "inetOrgPerson"}},
			{Or: []netauth.LDAPFilter{{Pre: &netauth.LDAPAssertion{Attribute: "uid", Value: "al"}}, {Eq: &netauth.LDAPAssertion{Attribute: "memberof", Ref: group}}, {Undef: true}}}}}}
	next := search
	next.Cursor = vecCursor
	password := func() []byte { return []byte(`EXAMPLE-secret "1"`) }
	for name, call := range map[string]func() error{
		"ldap_config_request": func() error {
			_, _, _, err := c.LDAPApps(ctx, netauth.LDAPReport{Listening: true, CertificateNotAfter: time.Unix(1798761600, 0),
				NotServed: map[string]string{"la_02EXAMPLE": "disabled", "not an id": "invalid"}})
			return err
		},
		"ldap_bind_service_request": func() error {
			_, err := c.LDAPBind(ctx, netauth.LDAPBindRequest{ConnID: vecConnID, AppID: vecApp, Kind: "service", Password: password()})
			return err
		},
		"ldap_bind_user_request": func() error {
			_, err := c.LDAPBind(ctx, netauth.LDAPBindRequest{ConnID: vecConnID, AppID: vecApp, Kind: "user", UID: "alice", Password: password(),
				ClientCertificate: netauth.CertificateSHA256(nil)})
			return err
		},
		"ldap_search_request_first":  func() error { _, err := c.LDAPSearch(ctx, search); return err },
		"ldap_search_request_cursor": func() error { _, err := c.LDAPSearch(ctx, next); return err },
	} {
		if err := call(); netauth.Reason(err) != "unexpected_status" {
			t.Fatal(name, err)
		}
		i := slices.IndexFunc(f.Requests, func(v requestVector) bool { return v.Name == name })
		var sent struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(rt.body, &sent); err != nil {
			t.Fatal(err)
		}
		got := string(rt.body)
		if sent.RequestID != "" {
			got = strings.Replace(got, sent.RequestID, vecRequestID, 1)
		}
		if got != f.Requests[i].Body || rt.last.URL.Path != f.Requests[i].Path {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestLDAPAnswersThatDoNotCount(t *testing.T) {
	tenant := netauthtest.FixedKey(netauthtest.TenantScalar)
	base := func() map[string]any {
		return map[string]any{"iss": vecIssuer, "aud": "urn:sigilen:connector:" + vecConnector, "iat": vecTime, "exp": vecTime + 60, "jti": "j", "req_jti": vecReqJTI,
			"wire": "1.2", "request_id": vecRequestID, "conn_id": vecConnID, "app_id": vecApp}
	}
	c, _ := vectorClient(t, vecTime)
	ctx := context.Background()

	entry := func(entries, want string, members bool) {
		t.Helper()
		var list []any
		_ = json.Unmarshal([]byte(entries), &list)
		cl := base()
		cl["status"], cl["count"], cl["entries_sha256"] = "done", len(list), netauth.BodySHA256([]byte(entries))
		body, _ := json.Marshal(map[string]string{"entries": entries, "result": netauthtest.Sign(tenant, netauth.TypeLDAPResult, cl)})
		asked := askedLDAP("")
		asked.Members = members
		if _, err := c.VerifyLDAPResult(ctx, body, asked); reasonOf(err) != want {
			t.Errorf("%.150s: %s, want %s", entries, reasonOf(err), want)
		}
	}
	without := func(s, member string) string {
		var o map[string]any
		if err := json.Unmarshal([]byte(s), &o); err != nil {
			t.Fatal(err)
		}
		delete(o, member)
		raw, _ := json.Marshal([]any{o})
		return string(raw)
	}
	entry("["+vecUser+"]", "ok", true)
	for _, m := range []string{"given_name", "display_name", "mail", "member_of"} {
		entry(without(vecUser, m), "ok", true)
	}
	for _, m := range []string{"kind", "uid", "uuid", "cn", "sn"} {
		entry(without(vecUser, m), "bad_entry", true)
	}
	for _, m := range []string{"kind", "uuid", "cn"} {
		entry(without(vecGroup, m), "bad_entry", true)
	}
	// An empty group could make an application remove people.
	entry(without(vecGroup, "member"), "bad_entry", true)
	entry(without(vecGroup, "member"), "ok", false)
	entry(strings.Replace("["+vecGroup+"]", `["alice","bob"]`, `[]`, 1), "bad_entry", true)
	entry(strings.Replace("["+vecGroup+"]", `["alice","bob"]`, `null`, 1), "bad_entry", true)
	entry(strings.Replace("["+vecGroup+"]", `["alice","bob"]`, `["alice",1]`, 1), "bad_entry", true)
	entry(strings.Replace("["+vecGroup+"]", `"cn":"vpn-users"`, `"cn":"vpn,ou=x"`, 1), "bad_entry", true)
	entry(strings.Replace("["+vecUser+"]", `"uid":"alice"`, `"uid":"al\u0000ice"`, 1), "bad_entry", true)
	entry(strings.Replace("["+vecUser+"]", `"uid":"alice"`, `"uid":"alice","uid":"bob"`, 1), "bad_entry", true)
	entry(strings.Replace("["+vecUser+"]", `"sn":"Example"`, `"sn":""`, 1), "bad_entry", true)
	entry(strings.Replace("["+vecUser+"]", `"mail":"alice@example.com"`, `"Mail":"alice@example.com"`, 1), "bad_entry", true)
	entry(`[{"kind":"container","which":"other"}]`, "bad_entry", true)
	entry(`[null]`, "bad_entry", true)
	entry(`{}`, "bad_count", true)
	members := func(n int) string {
		list, _ := json.Marshal(slices.Repeat([]string{"x"}, n))
		return strings.Replace("["+vecGroup+"]", `["alice","bob"]`, string(list), 1)
	}
	entry(members(2000), "ok", true)
	entry(members(2001), "bad_entry", true)

	status := func(name, want string, edit func(map[string]any), entries string) {
		t.Helper()
		cl := base()
		cl["status"], cl["count"], cl["entries_sha256"] = "done", 0, netauth.BodySHA256([]byte(entries))
		edit(cl)
		body, _ := json.Marshal(map[string]string{"entries": entries, "result": netauthtest.Sign(tenant, netauth.TypeLDAPResult, cl)})
		if _, err := c.VerifyLDAPResult(ctx, body, askedLDAP("")); reasonOf(err) != want {
			t.Errorf("%s: %s, want %s", name, reasonOf(err), want)
		}
	}
	status("next with done", "bad_next", func(c map[string]any) { c["next"] = vecCursor }, "[]")
	status("next with a space", "bad_next", func(c map[string]any) { c["status"], c["next"] = "more", "a b" }, "[]")
	status("unknown status", "bad_status", func(c map[string]any) { c["status"] = "Done" }, "[]")
	status("entries with a refusal", "bad_count", func(c map[string]any) { c["status"], c["count"] = "not_allowed", 1 }, "["+vecUser+"]")
	status("no count", "bad_count", func(c map[string]any) { delete(c, "count") }, "[]")
	status("more than the limit", "bad_count", func(c map[string]any) { c["count"] = 101 }, "["+strings.Repeat(vecContainer+",", 100)+vecContainer+"]")
	status("another connection", "conn_id_mismatch", func(c map[string]any) { c["conn_id"] = vecRequestID }, "[]")

	bind := func(name, want string, edit func(map[string]any)) {
		t.Helper()
		cl := base()
		cl["decision"], cl["bound"], cl["session"], cl["session_exp"] = "allow", map[string]any{"kind": "user", "uid": "alice"}, vecSession, vecTime+60
		edit(cl)
		if _, err := c.VerifyLDAPBind(ctx, netauthtest.Sign(tenant, netauth.TypeLDAPBind, cl), askedLDAP("user")); reasonOf(err) != want {
			t.Errorf("%s: %s, want %s", name, reasonOf(err), want)
		}
	}
	bind("good", "ok", func(map[string]any) {})
	bind("null session", "bad_session", func(c map[string]any) { c["session"] = nil })
	bind("short session", "bad_session", func(c map[string]any) { c["session"] = "abc" })
	bind("session over at once", "bad_session", func(c map[string]any) { c["session_exp"] = vecTime })
	bind("no bound", "bad_bound", func(c map[string]any) { delete(c, "bound") })
	bind("bound without uid", "bad_bound", func(c map[string]any) { c["bound"] = map[string]any{"kind": "user"} })
	bind("bound with more", "bad_bound", func(c map[string]any) { c["bound"] = map[string]any{"kind": "user", "uid": "alice", "admin": true} })
	bind("deny with a null bound", "bad_decision", func(c map[string]any) {
		delete(c, "session")
		delete(c, "session_exp")
		c["decision"], c["bound"] = "deny", nil
	})
	bind("no decision", "bad_decision", func(c map[string]any) { delete(c, "decision") })

	apps := func(name string, list any, want string, invalid int) {
		t.Helper()
		cl := base()
		if list != nil {
			cl["ldap_apps"] = list
		}
		_, _, n, err := c.VerifyLDAPConfig(ctx, netauthtest.Sign(tenant, netauth.TypeConfig, cl), vecReqJTI)
		if reasonOf(err) != want || n != invalid {
			t.Errorf("%s: %s with %d invalid, want %s with %d", name, reasonOf(err), n, want, invalid)
		}
	}
	app := func(change map[string]any) map[string]any {
		a := map[string]any{"id": "a1", "base_dn": "ou=a,dc=b", "source_addresses": []string{"192.0.2.1"}, "user_bind": "none", "enabled": true}
		for k, v := range change {
			if a[k] = v; v == "-" {
				delete(a, k)
			}
		}
		return a
	}
	apps("no list", nil, "bad_app_list", 0)
	apps("not a list", "x", "bad_app_list", 0)
	apps("empty", []any{}, "ok", 0)
	apps("same id twice", []any{app(nil), app(map[string]any{"base_dn": "ou=c,dc=b"})}, "bad_app_list", 0)
	many := make([]any, 51)
	for i := range many {
		many[i] = app(map[string]any{"id": fmt.Sprint("a", i)})
	}
	apps("51 applications", many, "bad_app_list", 0)
	apps("50 applications", many[:50], "ok", 0)
	for name, change := range map[string]map[string]any{
		"unknown member":  {"note": "x"},
		"no user_bind":    {"user_bind": "-"},
		"enabled as text": {"enabled": "true"},
		"bad address":     {"source_addresses": []string{"192.0.2.300"}},
		"17 addresses":    {"source_addresses": slices.Repeat([]string{"192.0.2.1"}, 17)},
		"null addresses":  {"source_addresses": nil},
		"null pin":        {"client_certificate_sha256": nil},
		"pin in hex":      {"client_certificate_sha256": strings.Repeat("ab", 32)},
		"id with a slash": {"id": "a/b"},
	} {
		apps(name, []any{app(change)}, "ok", 1)
	}
	apps("null entry", []any{nil}, "ok", 1)
	apps("no addresses", []any{app(map[string]any{"source_addresses": []string{}})}, "ok", 0)
}

func TestLDAPRequestsNotSent(t *testing.T) {
	c, rt := vectorClient(t, vecTime)
	ctx := context.Background()
	for name, r := range map[string]netauth.LDAPBindRequest{
		"missing_password":  {Kind: "service"},
		"invalid_password":  {Kind: "service", Password: []byte("\xff")},
		"invalid_user_name": {Kind: "user", UID: "a\x01", Password: []byte("x")},
		"internal":          {Kind: "other", Password: []byte("x")},
	} {
		if _, err := c.LDAPBind(ctx, r); netauth.Reason(err) != name {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := c.LDAPBind(ctx, netauth.LDAPBindRequest{Kind: "service", Password: make([]byte, 257)}); netauth.Reason(err) != "invalid_password" {
		t.Error(err)
	}
	big := netauth.LDAPFilter{}
	for range 32 {
		big.Or = append(big.Or, netauth.LDAPFilter{Eq: &netauth.LDAPAssertion{Attribute: "cn", Value: strings.Repeat(`"`, 256)}})
	}
	if _, err := c.LDAPSearch(ctx, netauth.LDAPSearchRequest{Filter: big, Limit: 1}); netauth.Reason(err) != netauth.ReasonRequestTooLarge {
		t.Error(err)
	}
	for _, r := range []netauth.LDAPSearchRequest{{Limit: 0}, {Limit: 101}, {Limit: 1, Cursor: "a b"}} {
		if _, err := c.LDAPSearch(ctx, r); netauth.Reason(err) != "internal" {
			t.Error(err)
		}
	}
	if rt.last != nil {
		t.Error("a refused request was sent")
	}
}
