package doctor

import (
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/status"
)

// ldapChecks checks the LDAP interface: its config, that its address can be
// bound, its certificate and key, that the tenant's keys can be fetched, and
// what the running agent says about its applications. It signs nobody in.
// (The connection to the customer's directory is checked with the bridge.)
func ldapChecks(ctx context.Context, opts Options) []Report {
	const (
		nameConfig = "ldap_interface_config"
		nameBind   = "ldap_interface_bind"
		nameCert   = "ldap_interface_certificate"
		nameTenant = "ldap_interface_tenant"
		nameApps   = "ldap_interface_applications"
	)
	var cfg *ldapserver.Config
	cfgReport := timed(func() Report {
		var err error
		if cfg, err = ldapserver.LoadConfig(opts.LDAPConfig); err != nil {
			return Report{Name: nameConfig, Status: StatusFail, Detail: err.Error(),
				Hint: "fix the LDAP interface config file named by --ldap-config / " + ldapserver.EnvConfig}
		}
		if opts.ConnectorID != "" && cfg.ConnectorID != opts.ConnectorID {
			return Report{Name: nameConfig, Status: StatusFail, Detail: "connector_id does not match the enrolled connector",
				Hint: "set connector_id to the enrolled connector's id"}
		}
		detail := "valid; listen " + cfg.Addr().String()
		if cfg.AllowAllInterfaces {
			return Report{Name: nameConfig, Status: StatusWarn, Detail: detail + "; allow_all_interfaces is set",
				Hint: "name the one address that the applications use, and leave allow_all_interfaces out"}
		}
		return Report{Name: nameConfig, Status: StatusOK, Detail: detail}
	})
	if cfgReport.Status == StatusFail {
		why := "LDAP interface config is invalid"
		return []Report{cfgReport, skipped(nameBind, why), skipped(nameCert, why), skipped(nameTenant, why), skipped(nameApps, why)}
	}
	return []Report{cfgReport, timed(func() Report {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", cfg.Addr().String())
		switch {
		case err == nil:
			_ = ln.Close()
			return Report{Name: nameBind, Status: StatusOK, Detail: "the address is on this host and free (no agent listens there now)"}
		case addressInUse(err) && agentListensOn(ctx, opts.StateDir, cfg.Addr(), func(s *status.Snapshot) (bool, string) { return s.LDAP.Listening, s.LDAP.Listen }):
			return Report{Name: nameBind, Status: StatusOK, Detail: "the running agent listens there"}
		case addressInUse(err):
			return Report{Name: nameBind, Status: StatusFail, Detail: "another program uses this TCP port",
				Hint: "stop the other LDAP server, or set another port in the LDAP interface config and in the applications"}
		}
		return Report{Name: nameBind, Status: StatusFail, Detail: err.Error(),
			Hint: "set bind_address to an address of this host; a port below 1024 needs CAP_NET_BIND_SERVICE on Linux, or set another port"}
	}), timed(func() Report {
		r := ldapCertificate(cfg.TLS, time.Now())
		r.Name = nameCert
		return r
	}), tenantKeys(ctx, opts, nameTenant, cfg.Issuer, "without it every LDAP bind and search fails"),
		timed(func() Report {
			snap := runningAgent(ctx, opts.StateDir)
			if snap == nil || !snap.LDAP.Enabled {
				return skipped(nameApps, "no running agent with the LDAP interface answers on this host's status listener")
			}
			r := ldapApplications(&snap.LDAP)
			r.Name = nameApps
			return r
		})}
}

// ldapCertificate judges the listener's certificate files at now.
func ldapCertificate(files ldapserver.TLSConfig, now time.Time) Report {
	cert, err := ldapserver.LoadCertificate(files)
	if err == nil {
		err = ldapserver.CheckDates(cert.Leaf, now)
	}
	if err != nil {
		return Report{Status: StatusFail, Detail: err.Kind + ": " + err.Error(),
			Hint: "put a valid PEM certificate (with its chain) and its key in the two files that the config names; the key file must be owner-only and readable by the account that runs the agent"}
	}
	end := cert.Leaf.NotAfter.UTC()
	detail := fmt.Sprintf("certificate and key match; valid until %s (%d days)", end.Format(time.DateOnly), int(end.Sub(now)/(24*time.Hour)))
	if end.Sub(now) <= status.CertificateWarning {
		return Report{Status: StatusWarn, Detail: detail, Hint: "replace the certificate and key files; the interface stops when the certificate expires"}
	}
	return Report{Status: StatusOK, Detail: detail}
}

// ldapApplications judges the running agent's list of applications.
func ldapApplications(l *status.LDAP) Report {
	detail := fmt.Sprintf("%d of %d listed application(s) served", l.AppsServed, l.AppsListed)
	attention := false
	for _, id := range slices.Sorted(maps.Keys(l.NotServed)) {
		detail += "; " + id + ": " + l.NotServed[id]
		attention = attention || l.NotServed[id] != "disabled"
	}
	if l.AppsInvalid > 0 {
		detail += fmt.Sprintf("; %d unusable list entries", l.AppsInvalid)
		attention = true
	}
	if l.ListErrorKind != "" || l.ListConfirmedAt == nil {
		hint := "check that LDAP is on in the Sigilen console, that the connector is enrolled, and that this host reaches the tenant over HTTPS"
		if OldTenant(l.ListErrorKind) || l.ListErrorKind == "not_enabled" {
			hint = "check that LDAP is on in the Sigilen console; a tenant that does not know this agent's wire format (" + netauth.Wire + ") must be updated first"
		}
		why := "; the tenant has not confirmed the list of applications"
		if l.ListErrorKind != "" {
			why = "; the last refresh of the list failed (" + l.ListErrorKind + ")"
		}
		if !l.Serving {
			return Report{Status: StatusFail, Detail: "no application is served" + why, Hint: hint}
		}
		return Report{Status: StatusWarn, Detail: detail + why, Hint: hint}
	}
	if !l.Serving || attention {
		return Report{Status: StatusWarn, Detail: detail,
			Hint: "enable an LDAP application for this connector in the console, with at least one source address; an \"invalid\" one has settings this agent cannot use, such as a base DN that another application has too"}
	}
	return Report{Status: StatusOK, Detail: detail}
}
