package status

import (
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestLDAPState(t *testing.T) {
	r, c := newTestRegistry()
	readyTunnel(r)
	has := func(reasons ...string) {
		t.Helper()
		s := r.Snapshot()
		var got []string
		for _, x := range s.Overall.Reasons {
			if slices.Contains([]string{ReasonLDAPNotServing, ReasonLDAPCertificateExpiring, ReasonLDAPCertificateReload}, x) {
				got = append(got, x)
			}
		}
		if !slices.Equal(got, reasons) {
			t.Errorf("reasons %q, want %q: %+v", got, reasons, s.LDAP)
		}
		if !slices.Equal(Evaluate(s).Reasons, s.Overall.Reasons) {
			t.Error("Evaluate of a snapshot differs")
		}
	}
	r.InterfaceKey("k1", time.Unix(1, 0), "", nil, "k1")
	has()
	if s := r.Snapshot(); s.LDAP.InterfaceKey.KID != "" || s.Radius.InterfaceKey.KID != "" {
		t.Error("a key without an interface")
	}
	fresh, at := false, time.Time{}
	r.EnableLDAP("192.0.2.1:636", func() (bool, time.Time) { return fresh, at })
	has(ReasonLDAPNotServing)
	r.LDAPListening(true)
	has(ReasonLDAPNotServing)
	fresh, at = true, time.Unix(1_800_000_000, 0)
	r.LDAPApplications(2, 0, 1, map[string]string{"a": "disabled"}, "")
	has(ReasonLDAPNotServing) // a fresh list without an application to serve
	r.LDAPApplications(2, 1, 1, map[string]string{"a": "disabled"}, "")
	r.LDAPCertificate(c.now().Add(CertificateWarning+time.Hour), "")
	has()
	r.LDAPCertificate(c.now().Add(CertificateWarning), "")
	has(ReasonLDAPCertificateExpiring)
	r.LDAPCertificate(c.now().Add(time.Hour), "key_file_access")
	has(ReasonLDAPCertificateExpiring, ReasonLDAPCertificateReload)
	r.LDAPCertificate(c.now().Add(-time.Hour), "certificate_expired")
	r.LDAPListening(false)
	has(ReasonLDAPNotServing, ReasonLDAPCertificateReload)

	r.LDAPConnections(3)
	r.LDAPBind("success")
	r.LDAPBind("invalid_credentials")
	r.LDAPSearch("success")
	for i := range 100 {
		r.LDAPRefused("reason_" + strconv.Itoa(i))
	}
	s := r.Snapshot()
	l := s.LDAP
	if l.Connections != 3 || l.BindsByResult["success"] != 1 || l.SearchesByResult["success"] != 1 || l.LastBindAt == nil || len(l.RefusedByReason) != maxCodes+1 ||
		l.NotServed["a"] != "disabled" || l.InterfaceKey.KID != "k1" || !l.ListConfirmedAt.Equal(at) {
		t.Errorf("%+v", l)
	}
	l.BindsByResult["success"], l.NotServed["b"] = 9, "x"
	if l := r.Snapshot().LDAP; l.BindsByResult["success"] != 1 || len(l.NotServed) != 1 {
		t.Error("a snapshot shares memory with the registry")
	}
}
