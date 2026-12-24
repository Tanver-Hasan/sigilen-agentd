package ldapserver

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The OpenLDAP client tools and openssl against the listener. The tools are
// not a dependency: without them the test is skipped, unless
// SIGILEN_LDAP_INTEROP says that they must be there (CI). Run it with -v to
// see the commands and their output.
func TestInteropOpenLDAPTools(t *testing.T) {
	for _, tool := range []string{"ldapwhoami", "ldapsearch", "ldapmodify", "ldapcompare", "ldappasswd", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("SIGILEN_LDAP_INTEROP") != "" {
				t.Fatal(err)
			}
			t.Skip(tool, "is not installed")
		}
	}
	// libldap checks the certificate of "localhost" against the host's own
	// name.
	name, err := exec.Command("hostname", "-f").Output()
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimSpace(string(name))
	r := newRig(t, nil)
	cert, key, err := MakeCertificate(host, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.write(r.files.CertificateFile, cert)
	r.write(r.files.KeyFile, key)
	r.serve()
	dir := t.TempDir()
	file := func(name, content string) string {
		path := filepath.Join(dir, name)
		r.write(path, []byte(content))
		return path
	}
	secret, password, wrong := file("service", secretCanary), file("alice", alicePassword), file("wrong", "wrong")
	change := file("change.ldif", "dn: "+aliceDN+"\nchangetype: modify\nreplace: cn\ncn: Mallory\n")
	port := strings.TrimPrefix(r.addr(), "127.0.0.1:")
	url := "ldaps://localhost:" + port
	service := []string{"-H", url, "-x", "-D", serviceDN, "-y", secret}
	alice := []string{"-H", url, "-x", "-D", aliceDN, "-y", password}

	run := func(want int, contains []string, tool string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, tool, args...)
		cmd.Env = append(os.Environ(), "HOME="+dir, "LDAPTLS_CACERT="+r.files.CertificateFile, "LDAPTLS_REQCERT=demand")
		out, _ := cmd.CombinedOutput()
		got := cmd.ProcessState.ExitCode()
		quoted := make([]string, len(args))
		for i, a := range args {
			if quoted[i] = strings.ReplaceAll(strings.ReplaceAll(a, dir, "."), filepath.Dir(r.files.CertificateFile), "."); strings.ContainsAny(a, " ()&*") || a == "" {
				quoted[i] = "'" + quoted[i] + "'"
			}
		}
		t.Logf("$ %s %s\n%s(exit %d)", tool, strings.Join(quoted, " "), out, got)
		if got != want && want != anyFailure || want == anyFailure && got == 0 {
			t.Errorf("exit %d, want %d", got, want)
		}
		for _, c := range contains {
			if !strings.Contains(string(out), c) {
				t.Errorf("no %q in the output", c)
			}
		}
		return string(out)
	}
	with := func(base []string, more ...string) []string { return append(append([]string{}, base...), more...) }

	run(0, []string{"dn:" + serviceDN}, "ldapwhoami", service...)
	run(0, []string{"dn:" + aliceDN}, "ldapwhoami", alice...)
	run(0, []string{"dn: " + aliceDN, "mail: alice.canary@example.com", "memberOf: cn=vpn-users," + groupsDN, "# numEntries: 1"},
		"ldapsearch", with(service, "-b", peopleDN, "(&(objectClass=inetOrgPerson)(uid=alice.canary))", "cn", "mail", "memberOf")...)
	paged := run(0, []string{"# numEntries: 8"}, "ldapsearch", with(service, "-b", testBase, "-E", "pr=3/noprompt", "(objectClass=*)", "1.1")...)
	if n := len(regexp.MustCompile(`(?m)^dn: `).FindAllString(paged, -1)); n != 8 {
		t.Errorf("the paged search gave %d entries", n)
	}
	if n := len(r.tenant.LDAPSearches()); n != 4 {
		t.Errorf("%d tenant calls, want 1 and one for each of three pages", n)
	}
	run(0, []string{"member: " + aliceDN, "description: All admins"}, "ldapsearch", with(service, "-LLL", "-b", groupsDN, "-s", "one", "(cn=admins)")...)
	run(0, []string{"supportedControl: 1.2.840.113556.1.4.319", "vendorName: Sigilen"}, "ldapsearch", "-H", url, "-x", "-D", serviceDN, "-y", secret, "-LLL", "-s", "base", "-b", "", "+")
	run(0, []string{"uid: alice.canary"}, "ldapsearch", with(alice, "-LLL", "-s", "base", "-b", aliceDN, "uid")...)
	run(4, []string{"Size limit exceeded"}, "ldapsearch", with(service, "-LLL", "-z", "2", "-b", peopleDN, "(objectClass=*)", "1.1")...)
	if out := run(4, []string{"Size limit exceeded"}, "ldapsearch", with(service, "-z", "3", "-b", testBase, "-E", "pr=2/noprompt", "(objectClass=*)", "1.1")...); strings.Count(out, "\ndn: ") != 3 {
		t.Error("a size limit of 3 with paging did not give 3 entries")
	}
	run(0, []string{"vendorName: Sigilen", "pagedresults: cookie="}, "ldapsearch", with(service, "-s", "base", "-b", "", "-E", "!pr=2/noprompt", "+")...)

	// Refused.
	run(50, []string{"Insufficient access"}, "ldapsearch", with(alice, "-b", peopleDN, "(uid=bob)")...)
	run(32, []string{"No such object"}, "ldapsearch", with(service, "-b", "ou=gitlab,dc=example,dc=com")...)
	run(53, []string{"not supported"}, "ldapsearch", with(service, "-b", peopleDN, "(uid=*ice*)")...)
	run(49, []string{"Invalid credentials"}, "ldapwhoami", "-H", url, "-x", "-D", serviceDN, "-y", wrong)
	run(48, []string{"Inappropriate authentication"}, "ldapwhoami", "-H", url, "-x")
	run(53, []string{"not supported"}, "ldapwhoami", "-H", url, "-x", "-D", serviceDN, "-w", "")
	// The client offers SASL EXTERNAL only with a certificate of its own.
	t.Setenv("LDAPTLS_CERT", r.files.CertificateFile)
	t.Setenv("LDAPTLS_KEY", r.files.KeyFile)
	run(7, []string{"Authentication method not supported"}, "ldapwhoami", "-H", url, "-Y", "EXTERNAL")
	run(0, []string{"dn:" + serviceDN}, "ldapwhoami", service...)
	_, _ = os.Unsetenv("LDAPTLS_CERT"), os.Unsetenv("LDAPTLS_KEY")
	run(1, []string{"Operations error"}, "ldapwhoami", with(service, "-ZZ")...)
	run(anyFailure, []string{"Can't contact LDAP server"}, "ldapwhoami", "-H", "ldap://localhost:"+port, "-x", "-D", serviceDN, "-y", secret)
	run(53, []string{"Server is unwilling to perform"}, "ldapmodify", with(service, "-f", change)...)
	run(53, []string{"Server is unwilling to perform"}, "ldapdelete", with(service, aliceDN)...)
	run(53, []string{"Server is unwilling to perform"}, "ldapcompare", with(service, aliceDN, "cn:Alice")...)
	run(anyFailure, []string{"Server is unwilling to perform"}, "ldappasswd", with(service, "-s", "x", aliceDN)...)

	// TLS versions, and a client that does not trust the certificate.
	connect := []string{"s_client", "-connect", "localhost:" + port, "-CAfile", r.files.CertificateFile, "-verify_return_error", "-verify_hostname", host, "-brief", "-no_ign_eof"}
	run(0, []string{"TLSv1.3", "Verification: OK"}, "openssl", with(connect, "-tls1_3")...)
	run(0, []string{"TLSv1.2", "Verification: OK"}, "openssl", with(connect, "-tls1_2")...)
	run(anyFailure, nil, "openssl", with(connect, "-tls1_1", "-cipher", "ALL:@SECLEVEL=0")...)
	other, _, err := MakeCertificate(host, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.write(r.files.CertificateFile, other) // read by the tools before each run
	run(anyFailure, []string{"Can't contact LDAP server"}, "ldapwhoami", service...)
}

// anyFailure is an exit code of its own for each tool.
const anyFailure = -1
