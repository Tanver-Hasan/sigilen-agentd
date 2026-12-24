package status

import (
	"maps"
	"time"
)

// CertificateWarning is how long before its end the LDAP interface's
// certificate makes the agent degraded.
const CertificateWarning = 21 * 24 * time.Hour

// LDAP is the state of the LDAP interface, which applications sign in to
// (see the package comment). The connection to the customer's directory is
// part of Bridge.
type LDAP struct {
	Enabled   bool   `json:"enabled"`
	Listen    string `json:"listen"`
	Listening bool   `json:"listening"`
	// Serving is false when no application is served: none is listed that
	// this host can serve, or the list was never confirmed or is too old.
	Serving         bool       `json:"serving"`
	ListConfirmedAt *time.Time `json:"list_confirmed_at"`
	ListErrorKind   string     `json:"list_error_kind"`
	AppsListed      int        `json:"apps_listed"`
	AppsServed      int        `json:"apps_served"`
	AppsInvalid     int        `json:"apps_invalid"`
	// NotServed is why a listed application is not served, by its id.
	NotServed        map[string]string `json:"not_served"`
	Certificate      LDAPCertificate   `json:"certificate"`
	Connections      int               `json:"connections"`
	BindsByResult    map[string]uint64 `json:"binds_by_result"`
	SearchesByResult map[string]uint64 `json:"searches_by_result"`
	RefusedByReason  map[string]uint64 `json:"refused_by_reason"`
	LastBindAt       *time.Time        `json:"last_bind_at"`
	// InterfaceKey is the key that signs the agent's requests to the tenant.
	InterfaceKey ResponseKey `json:"interface_key"`
}

// LDAPCertificate is the listener's certificate.
type LDAPCertificate struct {
	NotAfter  *time.Time `json:"not_after"`
	ErrorKind string     `json:"error_kind"`
}

func newLDAP() LDAP {
	return LDAP{NotServed: map[string]string{}, BindsByResult: map[string]uint64{}, SearchesByResult: map[string]uint64{}, RefusedByReason: map[string]uint64{}}
}

func copyLDAP(l LDAP) LDAP {
	l.ListConfirmedAt, l.LastBindAt = copyTime(l.ListConfirmedAt), copyTime(l.LastBindAt)
	l.Certificate.NotAfter = copyTime(l.Certificate.NotAfter)
	l.NotServed = maps.Clone(l.NotServed)
	l.BindsByResult, l.SearchesByResult, l.RefusedByReason = copyCounts(l.BindsByResult), copyCounts(l.SearchesByResult), copyCounts(l.RefusedByReason)
	l.InterfaceKey.CreatedAt = copyTime(l.InterfaceKey.CreatedAt)
	l.InterfaceKey.PreviousNotAfter = copyTime(l.InterfaceKey.PreviousNotAfter)
	return l
}

// reasons are the interface's reason codes at now.
func (l *LDAP) reasons(now time.Time) (out []string) {
	if !l.Enabled {
		return nil
	}
	if !l.Listening || !l.Serving {
		out = append(out, ReasonLDAPNotServing)
	}
	if end := l.Certificate.NotAfter; end != nil && end.After(now) && end.Sub(now) <= CertificateWarning {
		out = append(out, ReasonLDAPCertificateExpiring)
	}
	if l.Certificate.ErrorKind != "" {
		out = append(out, ReasonLDAPCertificateReload)
	}
	return out
}

// EnableLDAP marks the LDAP interface as configured. list is called (without
// the registry lock held) on every snapshot: whether the list of applications
// in force is fresh enough to serve, and when the tenant confirmed it (zero:
// never).
func (r *Registry) EnableLDAP(listen string, list func() (fresh bool, confirmedAt time.Time)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ldap.Enabled, r.ldap.Listen, r.ldapList = true, listen, list
}

// LDAPListening records that the LDAP listener opened or closed. It and the
// following methods implement ldapserver.Reporter.
func (r *Registry) LDAPListening(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ldap.Listening = on
}

// LDAPCertificate records one reading of the certificate files: the end of
// the certificate in use (zero: none) and why the files cannot be used, "".
func (r *Registry) LDAPCertificate(notAfter time.Time, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ldap.Certificate = LDAPCertificate{ErrorKind: code(errKind)}
	if !notAfter.IsZero() {
		at := notAfter.UTC()
		r.ldap.Certificate.NotAfter = &at
	}
}

// LDAPApplications records one refresh of the list of applications.
func (r *Registry) LDAPApplications(listed, served, invalid int, notServed map[string]string, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ldap.AppsListed, r.ldap.AppsServed, r.ldap.AppsInvalid = listed, served, invalid
	r.ldap.NotServed = make(map[string]string, len(notServed))
	for id, reason := range notServed {
		r.ldap.NotServed[id] = code(reason)
	}
	r.ldap.ListErrorKind = code(errKind)
}

// LDAPConnections records how many connections are open.
func (r *Registry) LDAPConnections(open int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ldap.Connections = open
}

// LDAPRefused counts one refused connection.
func (r *Registry) LDAPRefused(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	countCode(r.ldap.RefusedByReason, reason)
}

// LDAPBind counts one bind by the name of its result code.
func (r *Registry) LDAPBind(result string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	countCode(r.ldap.BindsByResult, result)
	if result == "success" {
		r.ldap.LastBindAt = r.stamp()
	}
}

// LDAPSearch counts one search by the name of its result code.
func (r *Registry) LDAPSearch(result string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	countCode(r.ldap.SearchesByResult, result)
}
