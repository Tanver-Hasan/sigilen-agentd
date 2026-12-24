package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/proto"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/status"
)

const ldapConfigUsage = "LDAP interface config file (JSON); empty leaves the LDAP interface off"

// ldapInterface is the LDAP interface of a running agent.
type ldapInterface struct {
	srv  *ldapserver.Server
	stop func()
}

// startLDAP loads the config and the certificate, opens the listener and
// serves it until ctx is cancelled. stop shuts it down and waits for
// requests in progress.
func startLDAP(ctx context.Context, configPath, connectorID string, keys *interfaceKeys, reg *status.Registry) (*ldapInterface, error) {
	cfg, err := ldapserver.LoadConfig(configPath)
	if err != nil {
		return nil, fmt.Errorf("LDAP interface config: %w", err)
	}
	if cfg.ConnectorID != connectorID {
		return nil, errors.New("LDAP interface config: connector_id does not match the enrolled connector")
	}
	client, err := netauth.New(netauth.Config{Issuer: cfg.Issuer, ConnectorID: cfg.ConnectorID, Signer: keys.ring})
	if err != nil {
		return nil, fmt.Errorf("LDAP interface config: %w", err)
	}
	srv := ldapserver.New(ldapserver.Options{
		Tenant: client, Addr: cfg.Addr(), Certificate: cfg.TLS, MaxConnections: cfg.MaxConnections, RatePerMinute: cfg.RatePerMinute,
		Logger: slog.Default(), Reporter: reg,
		OnApplicationsTick: func() { reg.LoopTick(status.LoopLDAPApplications) },
		OnCertificateTick:  func() { reg.LoopTick(status.LoopLDAPCertificate) },
	})
	if err := srv.Open(ctx); err != nil {
		if errors.Is(err, fs.ErrPermission) && cfg.Port < 1024 {
			err = fmt.Errorf("%w (a port below 1024 needs CAP_NET_BIND_SERVICE on Linux; or set another port)", err)
		}
		return nil, err
	}
	reg.ExpectLoop(status.LoopLDAPApplications, ldapserver.RefreshInterval)
	reg.ExpectLoop(status.LoopLDAPCertificate, ldapserver.CertificateInterval)
	reg.EnableLDAP(cfg.Addr().String(), srv.ListState)
	keys.confirmed = append(keys.confirmed, srv.RefreshSoon)
	if cfg.AllowAllInterfaces && cfg.Addr().Addr().IsUnspecified() {
		slog.Warn("the LDAP interface listens on every interface of this host", "event", "agentd_ldap_all_interfaces")
	}
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Serve(sctx)
	}()
	slog.Info("LDAP interface enabled", "event", "agentd_ldap_enabled", "connector_id", connectorID)
	return &ldapInterface{srv: srv, stop: func() {
		cancel()
		<-done
	}}, nil
}

const ldapUsage = `usage: sigilen-agentd ldap test --dn <dn> [--password-file <path|->] [--ldap-config <path>] [--client-certificate-file <path> --client-key-file <path>]
       sigilen-agentd ldap cert make --name <dns name> [--ldap-config <path> | --certificate-file <path> --key-file <path>] [--state <path>]
       sigilen-agentd ldap cert show [--ldap-config <path> | --certificate-file <path>] [--state <path>]`

// cmdLDAP runs the "ldap" commands, which are about the interface that
// applications sign in to. "directory" has those for the customer's
// directory.
func cmdLDAP(args []string, out io.Writer) error {
	if len(args) >= 1 && args[0] == "test" {
		return cmdLDAPTest(args[1:], out)
	}
	if len(args) >= 2 && args[0] == "cert" {
		switch args[1] {
		case "make":
			return cmdLDAPCertMake(args[2:], out)
		case "show":
			return cmdLDAPCertShow(args[2:], out)
		}
	}
	return &exitError{code: 2, msg: ldapUsage}
}

const ldapTestWarning = "This is a real sign-in with this account. A wrong password counts like one from the application."

// cmdLDAPTest binds at the running agent's listener as an application would,
// reads one entry and prints the outcomes. It succeeds only when both do.
func cmdLDAPTest(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ldap test", flag.ContinueOnError)
	configPath := fs.String("ldap-config", os.Getenv(ldapserver.EnvConfig), "LDAP interface config file (for the listener's address and certificate)")
	name := fs.String("dn", "", "the DN to bind as: the application's service account or a person below its base DN")
	passwordFile := fs.String("password-file", "", "read the password from this file; - reads standard input (default: prompt on the terminal)")
	clientCert := fs.String("client-certificate-file", "", "client certificate to present (PEM), for an application that needs one; with --client-key-file")
	clientKey := fs.String("client-key-file", "", "key of the client certificate (PEM), private to its owner")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *configPath == "" || *name == "" {
		return &exitError{code: 2, msg: "--dn and --ldap-config (or " + ldapserver.EnvConfig + ") are required; the password is never an argument"}
	}
	if (*clientCert == "") != (*clientKey == "") {
		return &exitError{code: 2, msg: "give both --client-certificate-file and --client-key-file, or neither"}
	}
	cfg, err := ldapserver.LoadConfig(*configPath)
	if err != nil {
		return fmt.Errorf("LDAP interface config: %w", err)
	}
	trust, err := ldapTestTLS(cfg.TLS.CertificateFile)
	if err != nil {
		return err
	}
	if *clientCert != "" {
		pair, err := ldapserver.LoadCertificate(ldapserver.TLSConfig{CertificateFile: *clientCert, KeyFile: *clientKey})
		if err != nil {
			return fmt.Errorf("client certificate: %w", err)
		}
		trust.Certificates = []tls.Certificate{*pair}
	}
	fmt.Fprintln(os.Stderr, ldapTestWarning)
	password, err := readRadiusSecretLine("password-file", *passwordFile, "Password: ")
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	defer clear(password)
	to := reachable(cfg.Addr())
	c, err := ldap.DialURL("ldaps://"+to.String(), ldap.DialWithTLSConfig(trust), ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}))
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return &exitError{code: 1, msg: "the listener's certificate is not the one in the config's certificate file: " + certErr.Error()}
		}
		return &exitError{code: 1, msg: "no connection. The agent answers only the source addresses of an application that the console lists as enabled: to test from this host, " +
			to.Addr().String() + " must be one of them. \"sigilen-agentd status\" shows why connections were refused"}
	}
	defer c.Close()
	c.SetTimeout(30 * time.Second)
	outcome := func(what string, err error) error {
		code := proto.Success
		if err != nil {
			var e *ldap.Error
			if !errors.As(err, &e) || e.ResultCode >= ldap.ErrorNetwork {
				return &exitError{code: 1, msg: what + ": the connection ended without a result"}
			}
			code = proto.ResultCode(e.ResultCode)
		}
		fmt.Fprintf(out, "%s: %s (%d)\n", what, code, code)
		if code != proto.Success {
			return &exitError{code: 1}
		}
		return nil
	}
	if err := outcome("bind", c.Bind(*name, string(password))); err != nil {
		return err
	}
	// The service account reads the application's own entry, a person theirs.
	base, err := ldapTestBase(c)
	if err != nil {
		return outcome("search", err)
	}
	res, err := c.Search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 10, false, "(objectClass=*)", []string{"1.1"}, nil))
	if err := outcome("search", err); err != nil {
		return err
	}
	fmt.Fprintf(out, "entries: %d\n", len(res.Entries))
	if len(res.Entries) != 1 {
		return &exitError{code: 1, msg: "the search did not return the one entry it asked for"}
	}
	return nil
}

func ldapTestBase(c *ldap.Conn) (string, error) {
	who, err := c.WhoAmI(nil)
	if err != nil {
		return "", err
	}
	bound := strings.TrimPrefix(who.AuthzID, "dn:")
	root, err := c.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 10, false, "(objectClass=*)", []string{"namingContexts"}, nil))
	if err != nil {
		return "", err
	}
	if len(root.Entries) == 1 {
		if app := root.Entries[0].GetAttributeValue("namingContexts"); bound == "cn=service,"+app {
			return app, nil
		}
	}
	return bound, nil
}

// ldapTestTLS trusts exactly the certificates in the listener's own file and
// checks the name in the first of them.
func ldapTestTLS(path string) (*tls.Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("certificate file: %w", err)
	}
	pool := x509.NewCertPool()
	leaf, err := ldapserver.ParseLeaf(raw)
	if err != nil {
		return nil, err
	}
	pool.AppendCertsFromPEM(raw)
	name := ""
	switch {
	case len(leaf.DNSNames) > 0:
		name = strings.Replace(leaf.DNSNames[0], "*.", "test.", 1)
	case len(leaf.IPAddresses) > 0:
		name = leaf.IPAddresses[0].String()
	default:
		return nil, errors.New("the certificate names no host (subject alternative name): applications will refuse it")
	}
	return &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}, nil
}

// reachable is the address to reach a listener of this host at.
func reachable(to netip.AddrPort) netip.AddrPort {
	if !to.Addr().IsUnspecified() {
		return to
	}
	loop := netip.IPv6Loopback()
	if to.Addr().Is4() {
		loop = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	return netip.AddrPortFrom(loop, to.Port())
}

// certificateFlags adds the flags that name the listener's certificate
// files. The files are, in this order, the ones named by flags, the ones of
// the config, and ldap.crt and ldap.key beside the state file.
func certificateFlags(fs *flag.FlagSet, withKey bool) func() (ldapserver.TLSConfig, error) {
	configPath := fs.String("ldap-config", os.Getenv(ldapserver.EnvConfig), "LDAP interface config file (for the names of the files)")
	statePath := fs.String("state", "", "state file path (without other names the files are ldap.crt and ldap.key beside it)")
	cert := fs.String("certificate-file", "", "certificate file (PEM)")
	key := new(string)
	if withKey {
		key = fs.String("key-file", "", "key file (PEM)")
	}
	return func() (files ldapserver.TLSConfig, err error) {
		if fs.NArg() > 0 {
			return files, &exitError{code: 2, msg: fs.Name() + " takes no arguments"}
		}
		if withKey && (*cert == "") != (*key == "") {
			return files, &exitError{code: 2, msg: "give both --certificate-file and --key-file, or neither"}
		}
		if *cert != "" {
			return ldapserver.TLSConfig{CertificateFile: *cert, KeyFile: *key}, nil
		}
		if *configPath != "" {
			cfg, err := ldapserver.LoadConfig(*configPath)
			if err != nil {
				return files, fmt.Errorf("LDAP interface config: %w", err)
			}
			return cfg.TLS, nil
		}
		path, err := statePathOrDefault(*statePath)
		dir := filepath.Dir(path)
		return ldapserver.TLSConfig{CertificateFile: filepath.Join(dir, "ldap.crt"), KeyFile: filepath.Join(dir, "ldap.key")}, err
	}
}

func cmdLDAPCertMake(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ldap cert make", flag.ContinueOnError)
	name := fs.String("name", "", "the DNS name that the applications connect to")
	resolve := certificateFlags(fs, true)
	if err := fs.Parse(args); err != nil {
		return err
	}
	files, err := resolve()
	if err != nil {
		return err
	}
	if *name == "" {
		return &exitError{code: 2, msg: "--name is required: the DNS name that the applications connect to"}
	}
	cert, key, err := ldapserver.MakeCertificate(*name, time.Now())
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	defer clear(key)
	leaf, err := ldapserver.ParseLeaf(cert)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(files.CertificateFile); err == nil {
		return fmt.Errorf("%s exists: it is not replaced. Move it away first", files.CertificateFile)
	}
	if err := localfile.CreateOwnerOnly(files.KeyFile, key); err != nil {
		return fmt.Errorf("%w; an existing file is not replaced", err)
	}
	if err := localfile.CreateOwnerOnly(files.CertificateFile, cert); err != nil {
		_ = os.Remove(files.KeyFile) // made just above
		return fmt.Errorf("%w; an existing file is not replaced", err)
	}
	fmt.Fprintf(out, "certificate file: %s\n", files.CertificateFile)
	fmt.Fprintf(out, "key file:         %s\n", files.KeyFile)
	writeCertificateFacts(out, leaf)
	fmt.Fprintln(out, "\nThis certificate is self-signed and for trials. Copy the certificate file (never the key file) to the application,")
	fmt.Fprintln(out, "and make the application trust exactly this certificate. For production use a certificate of your own CA.")
	return nil
}

func cmdLDAPCertShow(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ldap cert show", flag.ContinueOnError)
	resolve := certificateFlags(fs, false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	files, err := resolve()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(files.CertificateFile)
	if err != nil {
		return err
	}
	leaf, err := ldapserver.ParseLeaf(raw)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "certificate file: %s\n", files.CertificateFile)
	writeCertificateFacts(out, leaf)
	return nil
}

func writeCertificateFacts(out io.Writer, leaf *x509.Certificate) {
	hex, b64 := ldapserver.Fingerprint(leaf.Raw)
	fmt.Fprintf(out, "valid from:       %s\n", leaf.NotBefore.UTC().Format(time.RFC3339))
	fmt.Fprintf(out, "valid until:      %s\n", leaf.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(out, "SHA-256:          %s\n", hex)
	fmt.Fprintf(out, "SHA-256 (base64url, as the Sigilen console writes it): %s\n", b64)
}
