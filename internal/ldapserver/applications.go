package ldapserver

import (
	"context"
	"maps"
	"net/netip"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/dn"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
)

// Reasons why a listed application is not served. They are part of the wire
// format.
const (
	notServedDisabled = "disabled"
	notServedNoSource = "no_source_address"
	notServedInvalid  = "invalid"
)

const firstRetry = 5 * time.Second

// application is one application this agent serves.
type application struct {
	netauth.LDAPApp
	base dn.Base
}

// table is the list of applications in force. It is never changed, only
// replaced.
type table struct {
	served      []application
	confirmedAt time.Time
}

// from returns the applications that may connect from addr.
func (t *table) from(addr netip.Addr) (out []*application) {
	for i := range t.served {
		if t.served[i].Matches(addr) {
			out = append(out, &t.served[i])
		}
	}
	return out
}

// listing is the state of the refresh loop, which alone uses it.
type listing struct {
	notServed   map[string]string
	lastErrKind string
	lastServed  int
	listed      int
	invalid     int
}

// ListState reports whether the list of applications is fresh enough to
// serve, and when the tenant last confirmed it (zero: never).
func (s *Server) ListState() (fresh bool, confirmedAt time.Time) {
	t := s.table.Load()
	return s.staleness(t) == "", t.confirmedAt
}

// staleness is the reason why t cannot be served from, or "".
func (s *Server) staleness(t *table) string {
	switch {
	case t.confirmedAt.IsZero():
		return refusedNoList
	case s.now().Sub(t.confirmedAt) > MaxListAge:
		return refusedStaleList
	}
	return ""
}

// RefreshSoon makes the application loop run now, unless a list is in force.
// The agent calls it when the control plane confirmed the interface key:
// until then the tenant refuses the agent's requests.
func (s *Server) RefreshSoon() {
	if fresh, _ := s.ListState(); fresh {
		return
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// refreshLoop refreshes the list every RefreshInterval, and sooner while
// there is none to serve from.
func (s *Server) refreshLoop(ctx context.Context) {
	retry := firstRetry
	for {
		s.o.OnApplicationsTick()
		s.refresh(ctx)
		wait := RefreshInterval
		if fresh, _ := s.ListState(); fresh {
			retry = firstRetry
		} else {
			wait = retry
			retry = min(2*retry, RefreshInterval)
		}
		if !sleep(ctx, wait, s.wake) {
			return
		}
	}
}

// sleep waits for d or wake. It is false when ctx ended.
func sleep(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
	case <-timer.C:
	}
	return true
}

func (s *Server) refresh(ctx context.Context) {
	l := &s.listing
	// The list is as old as the question, not as the answer.
	asked := s.now()
	callCtx, cancel := context.WithTimeout(ctx, netauth.Timeout)
	apps, invalidIDs, invalid, err := s.o.Tenant.LDAPApps(callCtx, netauth.LDAPReport{Listening: s.listening.Load(), CertificateNotAfter: s.certs.notAfter(), NotServed: l.notServed})
	cancel()
	if ctx.Err() != nil {
		return
	}
	errKind := ""
	if err != nil {
		errKind = netauth.Reason(err)
	} else {
		t := &table{confirmedAt: asked}
		l.listed, l.invalid = len(apps)+invalid, invalid
		notServed := map[string]string{}
		for _, id := range invalidIDs {
			notServed[id] = notServedInvalid
		}
		t.served, l.invalid = usable(apps, notServed, invalid)
		for id, reason := range notServed {
			if l.notServed[id] != reason {
				s.log.Warn("a listed LDAP application is not served", "event", "ldap_application_not_served", "app_id", id, "reason", reason)
			}
		}
		l.notServed = notServed
		s.table.Store(t)
	}
	served := len(s.table.Load().served)
	s.o.Reporter.LDAPApplications(l.listed, served, l.invalid, maps.Clone(l.notServed), errKind)
	switch {
	case errKind != "" && errKind != l.lastErrKind:
		s.log.Warn("the list of LDAP applications could not be refreshed", "event", "ldap_applications_failed", "error_kind", errKind)
	case errKind == "" && (l.lastErrKind != "" || served != l.lastServed):
		s.log.Info("list of LDAP applications refreshed", "event", "ldap_applications_refreshed", "count", served)
	}
	l.lastErrKind = errKind
	if errKind == "" {
		l.lastServed = served
	}
}

// usable returns the applications this agent serves, adds the reason for
// each other one to notServed and counts the invalid ones on.
func usable(apps []netauth.LDAPApp, notServed map[string]string, invalid int) ([]application, int) {
	var served []application
	bases := map[string]int{}
	for _, a := range apps {
		if a.Enabled {
			bases[a.BaseDN]++
		}
	}
	for _, a := range apps {
		base, err := dn.ParseBase(a.BaseDN)
		switch {
		case !a.Enabled:
			notServed[a.ID] = notServedDisabled
		case err != nil || bases[a.BaseDN] > 1:
			// Two applications with one base could take each other's binds.
			notServed[a.ID] = notServedInvalid
			invalid++
		case len(a.Sources) == 0:
			notServed[a.ID] = notServedNoSource
		default:
			served = append(served, application{a, base})
		}
	}
	return served, invalid
}
