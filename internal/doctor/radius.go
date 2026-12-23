package doctor

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/reqauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/egress"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/status"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/statusapi"
)

// RadiusPermits words what the host's config lets the tenant return.
func RadiusPermits(p status.RadiusPermits) string {
	yes := map[bool]string{true: "yes", false: "no"}
	vendors := "none"
	if len(p.VendorIDs) > 0 {
		vendors = strings.Trim(fmt.Sprint(p.VendorIDs), "[]")
	}
	return "the tenant may return VLAN: " + yes[p.VLAN] + ", Service-Type: " + yes[p.ServiceType] + ", vendor attributes: " + vendors
}

// OldTenant reports whether a device list error means that the tenant does
// not speak this agent's wire format.
func OldTenant(errKind string) bool {
	return errKind == netauth.ReasonBadRequest || errKind == netauth.ReasonWireMismatch
}

// radiusChecks checks the RADIUS interface: its config, that its address
// can be bound, who can read the shared secrets (metadata only), that the
// tenant's keys can be fetched, and what the running agent says about the
// device list. It asks for no sign-in.
func radiusChecks(ctx context.Context, opts Options) []Report {
	const (
		nameConfig  = "radius_config"
		nameBind    = "radius_bind"
		nameClients = "radius_clients"
		nameTenant  = "radius_tenant"
		nameDevices = "radius_devices"
	)
	var cfg *radius.Config
	cfgReport := timed(func() Report {
		var err error
		if cfg, err = radius.LoadConfig(opts.RadiusConfig); err != nil {
			return Report{Name: nameConfig, Status: StatusFail, Detail: err.Error(),
				Hint: "fix the RADIUS config file named by --radius-config / " + radius.EnvConfig}
		}
		if opts.ConnectorID != "" && cfg.ConnectorID != opts.ConnectorID {
			return Report{Name: nameConfig, Status: StatusFail, Detail: "connector_id does not match the enrolled connector",
				Hint: "set connector_id to the enrolled connector's id"}
		}
		detail := "valid; listen " + cfg.Addr().String() + "; " + RadiusPermits(status.RadiusPermits(cfg.ReturnedAttributes))
		if cfg.AllowAllInterfaces {
			return Report{Name: nameConfig, Status: StatusWarn, Detail: detail + "; allow_all_interfaces is set",
				Hint: "name the one address that the network devices use, and leave allow_all_interfaces out"}
		}
		return Report{Name: nameConfig, Status: StatusOK, Detail: detail}
	})
	if cfgReport.Status == StatusFail {
		why := "RADIUS config is invalid"
		return []Report{cfgReport, skipped(nameBind, why), skipped(nameClients, why), skipped(nameTenant, why), skipped(nameDevices, why)}
	}
	reports := []Report{cfgReport, timed(func() Report {
		conn, err := radius.Listen(ctx, cfg.Addr())
		switch {
		case err == nil:
			_ = conn.Close()
			return Report{Name: nameBind, Status: StatusOK, Detail: "the address is on this host and free (no agent listens there now)"}
		case addressInUse(err) && agentListensOn(ctx, opts.StateDir, cfg.Addr(), func(s *status.Snapshot) (bool, string) { return s.Radius.Listening, s.Radius.Listen }):
			return Report{Name: nameBind, Status: StatusOK, Detail: "the running agent listens there"}
		case addressInUse(err):
			return Report{Name: nameBind, Status: StatusFail, Detail: "another program uses this UDP port",
				Hint: "stop the other RADIUS server, or set another port in the RADIUS config and in the network devices"}
		}
		return Report{Name: nameBind, Status: StatusFail, Detail: err.Error(), Hint: "set bind_address to an address of this host"}
	})}
	if opts.StateDir != "" {
		secrets := radius.OpenSecrets(opts.StateDir)
		ids, err := secrets.List()
		reports = append(reports, finish(func() Report {
			switch {
			case err != nil:
				return Report{Name: nameClients, Status: StatusFail, Detail: err.Error(), Hint: "run doctor as the account that runs the agent"}
			case len(ids) == 0:
				return Report{Name: nameClients, Status: StatusWarn, Detail: "no network device has a shared secret on this host",
					Hint: "make one with \"sigilen-agentd radius client add <device-id>\""}
			}
			return Report{Name: nameClients, Status: StatusOK, Detail: fmt.Sprintf("%d network device(s) have a shared secret on this host", len(ids))}
		}()))
		for _, id := range ids {
			if r, ok := fileAccessReport("radius-client:"+id, secrets.Path(id)); ok {
				reports = append(reports, r)
			}
		}
	}
	reports = append(reports, tenantKeys(ctx, opts, nameTenant, cfg.Issuer, "without it no RADIUS request gets an answer"))
	return append(reports, timed(func() Report {
		snap := runningAgent(ctx, opts.StateDir)
		if snap == nil || !snap.Radius.Enabled {
			return skipped(nameDevices, "no running agent with the RADIUS interface answers on this host's status listener")
		}
		r := radiusDevices(&snap.Radius)
		r.Name = nameDevices
		return r
	}))
}

// radiusDevices judges the running agent's device list.
func radiusDevices(r *status.Radius) Report {
	detail := fmt.Sprintf("%d of %d listed device(s) served", r.DevicesServed, r.DevicesListed)
	attention := false
	for _, id := range slices.Sorted(maps.Keys(r.NotServed)) {
		detail += "; " + id + ": " + r.NotServed[id]
		attention = attention || r.NotServed[id] != "disabled"
	}
	if r.DevicesInvalid > 0 {
		detail += fmt.Sprintf("; %d unusable list entries", r.DevicesInvalid)
		attention = true
	}
	if r.ListErrorKind != "" || !r.Serving {
		state, hint := StatusWarn, "check that network login is on in the Sigilen console, that the connector is enrolled, and that this host reaches the tenant over HTTPS"
		if OldTenant(r.ListErrorKind) {
			hint = "the tenant does not know this agent's wire format (" + netauth.Wire + "): it must be updated before this agent can answer a device"
		}
		if !r.Serving {
			state = StatusFail
			detail = "no device is answered"
		}
		why := "; the tenant has not confirmed the device list"
		if r.ListErrorKind != "" {
			why = "; the last refresh of the device list failed (" + r.ListErrorKind + ")"
		}
		return Report{Status: state, Detail: detail + why, Hint: hint}
	}
	if attention {
		return Report{Status: StatusWarn, Detail: detail,
			Hint: "no_local_secret: run \"sigilen-agentd radius client add <device-id>\" here; fingerprint_mismatch: enter the fingerprint that \"radius client list\" shows in the console; secret_unreadable: see the file_access checks"}
	}
	return Report{Status: StatusOK, Detail: detail}
}

// addressInUse also knows Windows's WSAEADDRINUSE and WSAEACCES (a port
// that another program holds exclusively).
func addressInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.Errno(10013))
}

// agentListensOn reports whether the running agent's interface listens on
// addr.
func agentListensOn(ctx context.Context, stateDir string, addr netip.AddrPort, listener func(*status.Snapshot) (listening bool, listen string)) bool {
	snap := runningAgent(ctx, stateDir)
	if snap == nil {
		return false
	}
	listening, listen := listener(snap)
	return listening && listen == addr.String()
}

// tenantKeys checks that the tenant's signing keys can be fetched.
func tenantKeys(ctx context.Context, opts Options, name, issuer, otherwise string) Report {
	return timed(func() Report {
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		n, err := reqauth.FetchJWKSLoopbackHTTP(tctx, issuer, httpClient(opts, 5*time.Second))
		if err != nil {
			return Report{Name: name, Status: StatusFail, Detail: egress.ErrorKind(err) + ": " + innerError(err),
				Hint: "allow outbound HTTPS to the tenant issuer; " + otherwise}
		}
		host := issuer
		if u, err := url.Parse(issuer); err == nil {
			host = u.Host
		}
		return Report{Name: name, Status: StatusOK, Detail: fmt.Sprintf("%d ES256 key(s) from %s", n, host)}
	})
}

// runningAgent returns the status of the agent that runs with this state
// folder, or nil.
func runningAgent(ctx context.Context, stateDir string) *status.Snapshot {
	if stateDir == "" {
		return nil
	}
	creds, err := statusapi.ReadCredentials(stateDir)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	snap, err := statusapi.NewClient(creds).Snapshot(ctx)
	if err != nil {
		return nil
	}
	return snap
}
