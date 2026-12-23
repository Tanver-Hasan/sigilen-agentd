package doctor

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/reqauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/egress"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/statusapi"
)

// radiusChecks checks the RADIUS interface: its config, that its address
// can be bound, who can read the shared secrets (metadata only) and that
// the tenant's keys can be fetched. It asks for no sign-in.
func radiusChecks(ctx context.Context, opts Options) []Report {
	const (
		nameConfig  = "radius_config"
		nameBind    = "radius_bind"
		nameClients = "radius_clients"
		nameTenant  = "radius_tenant"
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
		detail := "valid; listen " + cfg.Addr().String()
		if cfg.AllowAllInterfaces {
			return Report{Name: nameConfig, Status: StatusWarn, Detail: detail + "; allow_all_interfaces is set",
				Hint: "name the one address that the network devices use, and leave allow_all_interfaces out"}
		}
		return Report{Name: nameConfig, Status: StatusOK, Detail: detail}
	})
	if cfgReport.Status == StatusFail {
		why := "RADIUS config is invalid"
		return []Report{cfgReport, skipped(nameBind, why), skipped(nameClients, why), skipped(nameTenant, why)}
	}
	reports := []Report{cfgReport, timed(func() Report {
		conn, err := radius.Listen(ctx, cfg.Addr())
		switch {
		case err == nil:
			_ = conn.Close()
			return Report{Name: nameBind, Status: StatusOK, Detail: "the address is on this host and free (no agent listens there now)"}
		case addressInUse(err) && agentListensOn(ctx, opts.StateDir, cfg.Addr()):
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
	return append(reports, timed(func() Report {
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		n, err := reqauth.FetchJWKSLoopbackHTTP(tctx, cfg.Issuer, httpClient(opts, 5*time.Second))
		if err != nil {
			return Report{Name: nameTenant, Status: StatusFail, Detail: egress.ErrorKind(err) + ": " + innerError(err),
				Hint: "allow outbound HTTPS to the tenant issuer; without it no RADIUS request gets an answer"}
		}
		host := cfg.Issuer
		if u, err := url.Parse(cfg.Issuer); err == nil {
			host = u.Host
		}
		return Report{Name: nameTenant, Status: StatusOK, Detail: fmt.Sprintf("%d ES256 key(s) from %s", n, host)}
	}))
}

// addressInUse also knows Windows's WSAEADDRINUSE and WSAEACCES (a port
// that another program holds exclusively).
func addressInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.Errno(10013))
}

func agentListensOn(ctx context.Context, stateDir string, addr netip.AddrPort) bool {
	if stateDir == "" {
		return false
	}
	creds, err := statusapi.ReadCredentials(stateDir)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	snap, err := statusapi.NewClient(creds).Snapshot(ctx)
	return err == nil && snap.Radius.Listening && snap.Radius.Listen == addr.String()
}
