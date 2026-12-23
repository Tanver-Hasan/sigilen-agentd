package netauth_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/dn"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
)

// tenantReasons are this client's names for the faults that the tenant's file
// names otherwise. The names are not part of the wire format.
var tenantReasons = map[string]string{
	"deny_with_session":    "bad_decision",
	"bound_kind_mismatch":  "bad_bound",
	"bad_session_exp":      "bad_session",
	"digest_mismatch":      "entries_digest_mismatch",
	"count_mismatch":       "bad_count",
	"unknown_kind":         "bad_entry",
	"unknown_member":       "bad_entry",
	"entries_not_a_string": "malformed_answer",
}

// testdata/vectors-tenant-1.2.json is made by the tenant's own code: it shows
// that both sides read the wire format the same way. Never regenerate it here.
func TestTenantVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors-tenant-1.2.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Issuer      string            `json:"issuer"`
		ConnectorID string            `json:"connector_id"`
		Asked       map[string]string `json:"asked"`
		Requests    []requestVector   `json:"requests"`
		Configs     []answerVector    `json:"configs"`
		Bind        []struct {
			answerVector
			AskedKind string `json:"asked_kind"`
		} `json:"bind"`
		Search []struct {
			answerVector
			AskedWant netauth.LDAPWant `json:"asked_want"`
			Entries   json.RawMessage  `json:"entries"`
		} `json:"search"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Issuer != vecIssuer || f.ConnectorID != vecConnector || len(f.Requests) != 8 || len(f.Configs) != 3 || len(f.Bind) != 15 || len(f.Search) != 14 {
		t.Fatal("vectors are missing, or were made for another tenant")
	}
	ctx := context.Background()
	want := func(reason string) string {
		if own, ok := tenantReasons[reason]; ok {
			return own
		}
		return reason
	}
	asked := netauth.LDAPAsked{RequestID: f.Asked["request_id"], ConnID: f.Asked["conn_id"], AppID: f.Asked["app_id"], JTI: f.Asked["req_jti"], Limit: 100}

	pub := &netauthtest.FixedKey(netauthtest.InterfaceScalar).PublicKey
	keys := map[string]*ecdsa.PublicKey{netauthtest.KID(pub): pub}
	for _, v := range f.Requests {
		if _, err := netauthtest.VerifyRequest(v.JWS, keys, f.Issuer, f.ConnectorID, v.Path, []byte(v.Body), time.Unix(v.VerifyAt, 0)); err != nil {
			t.Errorf("%s: %v", v.Name, err)
		}
		if v.Expected == "valid" && strings.HasPrefix(v.Name, "ldap_") {
			sameLDAPRequest(t, v)
		}
	}

	for _, v := range f.Configs {
		c, _ := vectorClient(t, v.VerifyAt)
		apps, _, invalid, err := c.VerifyLDAPConfig(ctx, v.JWS, asked.JTI)
		for _, a := range apps {
			if _, err := dn.ParseBase(a.BaseDN); err != nil {
				invalid++
			}
		}
		if reasonOf(err) != want(v.Reason) || invalid != v.InvalidEntries {
			t.Errorf("%s: %s, %d invalid, want %s, %d", v.Name, reasonOf(err), invalid, v.Reason, v.InvalidEntries)
		}
	}
	for _, v := range f.Bind {
		c, _ := vectorClient(t, v.VerifyAt)
		asked := asked
		asked.Kind = v.AskedKind
		b, err := c.VerifyLDAPBind(ctx, v.JWS, asked)
		if reasonOf(err) != want(v.Reason) {
			t.Errorf("%s: %s, want %s", v.Name, reasonOf(err), v.Reason)
			continue
		}
		var claims struct {
			Decision, Session string
			Bound             struct{ UID string }
			SessionExp        int64 `json:"session_exp"`
		}
		if err := json.Unmarshal(v.Claims, &claims); err != nil {
			t.Fatal(err)
		}
		if err == nil && (b.Allowed != (claims.Decision == "allow") || b.Session != claims.Session || b.UID != claims.Bound.UID ||
			b.Allowed && b.Expires.Unix() != claims.SessionExp) {
			t.Errorf("%s: %+v", v.Name, b)
		}
	}
	for _, v := range f.Search {
		c, _ := vectorClient(t, v.VerifyAt)
		asked := asked
		asked.Members = v.AskedWant.Member
		body, err := json.Marshal(map[string]any{"result": v.JWS, "entries": v.Entries})
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.VerifyLDAPResult(ctx, body, asked)
		if reasonOf(err) != want(v.Reason) {
			t.Errorf("%s: %s, want %s", v.Name, reasonOf(err), v.Reason)
			continue
		}
		if err != nil {
			continue
		}
		var claims struct {
			Status, Next string
			Count        int
		}
		if err := json.Unmarshal(v.Claims, &claims); err != nil {
			t.Fatal(err)
		}
		if r.Status != claims.Status || r.Next != claims.Next || len(r.Entries) != claims.Count {
			t.Errorf("%s: %+v", v.Name, r)
		}
	}
}

// sameLDAPRequest checks that this client sends the vector's body, in any
// order of members and but for the random request_id, for the same question.
func sameLDAPRequest(t *testing.T, v requestVector) {
	t.Helper()
	c, rt := vectorClient(t, v.VerifyAt)
	ctx := context.Background()
	var in struct {
		ConnID   string                     `json:"conn_id"`
		AppID    string                     `json:"app_id"`
		Bind     struct{ Kind, UID string } `json:"bind"`
		Password string                     `json:"password"`
		Pin      string                     `json:"client_certificate_sha256"`
		Session  string                     `json:"session"`
		Base     netauth.LDAPBase           `json:"base"`
		Scope    string                     `json:"scope"`
		Filter   netauth.LDAPFilter         `json:"filter"`
		Want     netauth.LDAPWant           `json:"want"`
		Limit    int                        `json:"limit"`
		Cursor   string                     `json:"cursor"`
		LDAP     struct {
			Listening bool              `json:"listening"`
			NotAfter  int64             `json:"certificate_not_after"`
			NotServed map[string]string `json:"not_served"`
		} `json:"ldap"`
	}
	if err := json.Unmarshal([]byte(v.Body), &in); err != nil {
		t.Fatal(v.Name, err)
	}
	var err error
	switch v.Path {
	case netauth.PathLDAPConfig:
		_, _, _, err = c.LDAPApps(ctx, netauth.LDAPReport{Listening: in.LDAP.Listening, CertificateNotAfter: time.Unix(in.LDAP.NotAfter, 0), NotServed: in.LDAP.NotServed})
	case netauth.PathLDAPBind:
		_, err = c.LDAPBind(ctx, netauth.LDAPBindRequest{ConnID: in.ConnID, AppID: in.AppID, Kind: in.Bind.Kind, UID: in.Bind.UID,
			Password: []byte(in.Password), ClientCertificate: in.Pin})
	case netauth.PathLDAPSearch:
		_, err = c.LDAPSearch(ctx, netauth.LDAPSearchRequest{ConnID: in.ConnID, AppID: in.AppID, Session: in.Session, Base: in.Base, Scope: in.Scope,
			Filter: in.Filter, Want: in.Want, Limit: in.Limit, Cursor: in.Cursor})
	default:
		t.Fatal("path of ", v.Name)
	}
	if netauth.Reason(err) != "unexpected_status" {
		t.Fatal(v.Name, err)
	}
	var sent, wanted map[string]any
	if json.Unmarshal(rt.body, &sent) != nil || json.Unmarshal([]byte(v.Body), &wanted) != nil {
		t.Fatal(v.Name)
	}
	delete(sent, "request_id")
	delete(wanted, "request_id")
	if !reflect.DeepEqual(sent, wanted) {
		t.Errorf("%s: sent %s", v.Name, rt.body)
	}
}
