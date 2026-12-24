package doctor

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/status"
)

func TestLDAPChecks(t *testing.T) {
	https := httptest.NewTLSServer(netauthtest.New(t, "conn_1"))
	defer https.Close()
	dir := t.TempDir()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := int(netip.MustParseAddrPort(ln.Addr().String()).Port())
	files := ldapserver.TLSConfig{CertificateFile: filepath.Join(dir, "a.crt"), KeyFile: filepath.Join(dir, "a.key")}
	certificate := func(at time.Time) {
		t.Helper()
		cert, key, err := ldapserver.MakeCertificate("ldap.example.test", at)
		if err != nil {
			t.Fatal(err)
		}
		if localfile.WriteOwnerOnly(files.CertificateFile, cert) != nil || localfile.WriteOwnerOnly(files.KeyFile, key) != nil {
			t.Fatal("cannot write the certificate")
		}
	}
	expect := func(what string, change map[string]any, connector string, want map[string]string) {
		t.Helper()
		cfg := map[string]any{"bind_address": "127.0.0.1", "port": port, "issuer": https.URL, "connector_id": "conn_1", "tls": files}
		for k, v := range change {
			cfg[k] = v
		}
		raw, err := json.Marshal(map[string]any(cfg))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "ldap.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, r := range ldapChecks(context.Background(), Options{LDAPConfig: path, StateDir: dir, ConnectorID: connector, HTTPClient: https.Client()}) {
			got[strings.TrimPrefix(r.Name, "ldap_interface_")] = r.Status
			if (r.Status == StatusFail || r.Status == StatusWarn) && r.Hint == "" {
				t.Errorf("%s: %s has no hint", what, r.Name)
			}
		}
		if len(got) != 5 {
			t.Errorf("%s: %v", what, got)
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s is %q, want %q", what, k, got[k], v)
			}
		}
	}
	expect("port in use, no certificate", nil, "conn_1", map[string]string{"config": StatusOK, "bind": StatusFail, "certificate": StatusFail, "tenant": StatusOK, "applications": StatusSkipped})
	_ = ln.Close()
	certificate(time.Now())
	expect("ready", nil, "conn_1", map[string]string{"config": StatusOK, "bind": StatusOK, "certificate": StatusOK, "tenant": StatusOK})
	certificate(time.Now().Add(-70 * 24 * time.Hour))
	expect("20 days left", nil, "conn_1", map[string]string{"certificate": StatusWarn})
	certificate(time.Now().Add(-91 * 24 * time.Hour))
	expect("expired", nil, "conn_1", map[string]string{"certificate": StatusFail})
	expect("other connector", nil, "conn_2", map[string]string{"config": StatusFail, "bind": StatusSkipped, "certificate": StatusSkipped})
	expect("all interfaces", map[string]any{"bind_address": "0.0.0.0", "allow_all_interfaces": true}, "conn_1", map[string]string{"config": StatusWarn})
	expect("address of another host", map[string]any{"bind_address": "192.0.2.1"}, "conn_1", map[string]string{"bind": StatusFail})
	expect("tenant unreachable", map[string]any{"issuer": "https://127.0.0.1:1"}, "conn_1", map[string]string{"tenant": StatusFail})
}

func TestLDAPApplicationsCheck(t *testing.T) {
	at := time.Now()
	for name, c := range map[string]struct {
		ldap         status.LDAP
		status, part string
	}{
		"all served":   {status.LDAP{Serving: true, ListConfirmedAt: &at, AppsListed: 2, AppsServed: 2}, StatusOK, "2 of 2"},
		"one disabled": {status.LDAP{Serving: true, ListConfirmedAt: &at, AppsListed: 2, AppsServed: 1, NotServed: map[string]string{"a": "disabled"}}, StatusOK, "a: disabled"},
		"one invalid":  {status.LDAP{Serving: true, ListConfirmedAt: &at, AppsListed: 2, AppsServed: 1, AppsInvalid: 1, NotServed: map[string]string{"a": "invalid"}}, StatusWarn, "1 unusable"},
		"none listed":  {status.LDAP{ListConfirmedAt: &at}, StatusWarn, "0 of 0"},
		"one failure":  {status.LDAP{Serving: true, ListConfirmedAt: &at, ListErrorKind: "timeout"}, StatusWarn, "timeout"},
		"no list":      {status.LDAP{ListErrorKind: "not_enabled"}, StatusFail, "no application is served"},
		"not yet":      {status.LDAP{}, StatusFail, "not confirmed"},
	} {
		r := ldapApplications(&c.ldap)
		if r.Status != c.status || !strings.Contains(r.Detail, c.part) || r.Status != StatusOK && r.Hint == "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
