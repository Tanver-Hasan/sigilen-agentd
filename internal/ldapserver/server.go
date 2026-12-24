package ldapserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/egress"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/listener"
)

// Reasons for a refused connection.
const (
	refusedNoList    = "no_application_list"
	refusedStaleList = "stale_application_list"
	refusedSource    = "source_not_listed"
	refusedTooMany   = "too_many_connections"
	refusedHandshake = "handshake_failed"
)

const (
	maxPerSource  = 32
	drainTimeout  = 5 * time.Second
	refusalLogGap = time.Minute
)

// Tenant lists applications, decides binds and answers searches
// (*netauth.Client).
type Tenant interface {
	LDAPApps(ctx context.Context, report netauth.LDAPReport) (apps []netauth.LDAPApp, invalidIDs []string, invalid int, err error)
	LDAPBind(ctx context.Context, r netauth.LDAPBindRequest) (*netauth.LDAPBound, error)
	LDAPSearch(ctx context.Context, r netauth.LDAPSearchRequest) (*netauth.LDAPResult, error)
}

// Reporter receives counts and codes for the status registry.
type Reporter interface {
	LDAPListening(on bool)
	// LDAPCertificate follows every reading of the certificate files.
	// notAfter is the end of the certificate in use, zero without one;
	// errKind says why the files cannot be used, or is "".
	LDAPCertificate(notAfter time.Time, errKind string)
	// LDAPApplications follows every refresh of the list. notServed has the
	// reason code of each listed application that is not served; errKind is
	// "" when the tenant confirmed the list.
	LDAPApplications(listed, served, invalid int, notServed map[string]string, errKind string)
	LDAPConnections(open int)
	LDAPRefused(reason string)
	// LDAPBind and LDAPSearch follow every bind and search with the name of
	// its result code.
	LDAPBind(result string)
	LDAPSearch(result string)
}

type nopReporter struct{}

func (nopReporter) LDAPListening(bool)                                        {}
func (nopReporter) LDAPCertificate(time.Time, string)                         {}
func (nopReporter) LDAPApplications(int, int, int, map[string]string, string) {}
func (nopReporter) LDAPConnections(int)                                       {}
func (nopReporter) LDAPRefused(string)                                        {}
func (nopReporter) LDAPBind(string)                                           {}
func (nopReporter) LDAPSearch(string)                                         {}

// Options configures a Server.
type Options struct {
	Tenant         Tenant
	Addr           netip.AddrPort
	Certificate    TLSConfig
	MaxConnections int
	RatePerMinute  int
	Logger         *slog.Logger
	Reporter       Reporter
	// OnApplicationsTick and OnCertificateTick are called on every round of
	// their loop, at least every RefreshInterval and CertificateInterval
	// (liveness).
	OnApplicationsTick, OnCertificateTick func()
	// Now overrides the clock (tests).
	Now func() time.Time
}

// timeouts of a connection.
type timeouts struct {
	handshake time.Duration
	// unbound is how long a connection may stay without a successful bind,
	// whatever it sends: it holds a place that needed no credential.
	unbound time.Duration
	// idle is the longest wait for a request, message the time for the rest
	// of it once it has begun.
	idle, message time.Duration
	write         time.Duration
	search        time.Duration
}

var defaultTimeouts = timeouts{handshake: 10 * time.Second, unbound: 30 * time.Second, idle: 30 * time.Minute, message: 30 * time.Second, write: 30 * time.Second, search: 10 * time.Second}

// Server answers LDAP requests at one address.
type Server struct {
	o        Options
	log      *slog.Logger
	now      func() time.Time
	timeouts timeouts
	certs    *certificates
	rate     *listener.RateGate

	table   atomic.Pointer[table]
	listing listing
	wake    chan struct{}

	listening  atomic.Bool
	addr       atomic.Pointer[netip.AddrPort]
	open       *opened // Open, then the certificate loop
	recheck    chan struct{}
	lastCert   string
	lastListen string

	// callCtx is the context of the tenant calls. It outlives Serve's by
	// drainTimeout, so that a request in progress can finish.
	callCtx   context.Context
	stopCalls context.CancelFunc

	mu       sync.Mutex // guards the rest
	conns    int
	bySource map[netip.Addr]int
	refusals map[string]*refusal
}

// opened is the listener with its connections, from one opening to the next
// closing.
type opened struct {
	ln   net.Listener
	ctx  context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup
}

type refusal struct {
	n      int
	logged time.Time
}

// New returns a server.
func New(o Options) *Server {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Reporter == nil {
		o.Reporter = nopReporter{}
	}
	if o.OnApplicationsTick == nil {
		o.OnApplicationsTick = func() {}
	}
	if o.OnCertificateTick == nil {
		o.OnCertificateTick = func() {}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxConnections < 1 || o.MaxConnections > MaxConnections {
		o.MaxConnections = MaxConnections
	}
	s := &Server{o: o, log: o.Logger, now: o.Now, timeouts: defaultTimeouts, certs: &certificates{files: o.Certificate, now: o.Now},
		rate: listener.NewRateGate(o.RatePerMinute), listing: listing{notServed: map[string]string{}, lastServed: -1},
		wake: make(chan struct{}, 1), recheck: make(chan struct{}, 1), bySource: map[netip.Addr]int{}, refusals: map[string]*refusal{}}
	s.callCtx, s.stopCalls = context.WithCancel(context.Background())
	s.table.Store(&table{})
	s.addr.Store(&o.Addr)
	return s
}

// Open reads the certificate and opens the listener. A certificate that is
// only out of its dates is no error: Serve waits for a valid one. Call Serve
// after it, or Close.
func (s *Server) Open(ctx context.Context) error {
	err := s.certs.reload()
	if err != nil && s.certs.cur.Load() == nil {
		return fmt.Errorf("ldapserver: %w", err)
	}
	s.reportCertificate(err)
	if !s.certs.valid() {
		return nil
	}
	return s.listen(ctx)
}

// Addr is the address the server listens on, or did last.
func (s *Server) Addr() netip.AddrPort { return *s.addr.Load() }

// Serve answers requests until ctx is cancelled. It then closes the listener
// and gives requests in progress a few seconds.
func (s *Server) Serve(ctx context.Context) {
	var loops sync.WaitGroup
	loops.Go(func() { s.refreshLoop(ctx) })
	loops.Go(func() { s.certificateLoop(ctx) })
	<-ctx.Done()
	loops.Wait()
	s.Close()
}

// Close closes the listener and its connections.
func (s *Server) Close() {
	drain := time.AfterFunc(drainTimeout, s.stopCalls)
	s.unlisten()
	drain.Stop()
	s.stopCalls()
}

// certificateLoop reads the certificate files again every
// CertificateInterval and at the end of the certificate. It opens and closes
// the listener.
func (s *Server) certificateLoop(ctx context.Context) {
	for {
		s.o.OnCertificateTick()
		s.checkCertificate(ctx)
		wait := CertificateInterval
		if left := s.certs.notAfter().Sub(s.now()); left > 0 {
			wait = min(wait, left)
		}
		if !sleep(ctx, wait, s.recheck) {
			return
		}
	}
}

func (s *Server) checkCertificate(ctx context.Context) {
	s.reportCertificate(s.certs.reload())
	switch valid := s.certs.valid(); {
	case !valid && s.open != nil:
		s.unlisten()
		s.log.Error("the LDAP interface stopped: its certificate has expired", "event", "ldap_certificate_expired")
	case valid && s.open == nil:
		kind := ""
		if err := s.listen(ctx); err != nil {
			kind = egress.ErrorKind(err)
		}
		if kind != "" && kind != s.lastListen {
			s.log.Error("the LDAP interface cannot listen", "event", "ldap_listen_failed", "error_kind", kind)
		}
		s.lastListen = kind
	}
}

func (s *Server) reportCertificate(err *CertificateError) {
	kind := ""
	if err != nil {
		kind = err.Kind
	}
	s.o.Reporter.LDAPCertificate(s.certs.notAfter(), kind)
	if kind != s.lastCert {
		if kind != "" {
			s.log.Error("the LDAP certificate files cannot be used", "event", "ldap_certificate_reload_failed", "error_kind", kind)
		} else {
			s.log.Info("the LDAP certificate files can be used again", "event", "ldap_certificate_loaded")
		}
	}
	s.lastCert = kind
}

func (s *Server) listen(ctx context.Context) error {
	addr := s.Addr()
	network := "tcp"
	if addr.Addr().Is4() {
		network = "tcp4"
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, network, addr.String())
	if err != nil {
		return fmt.Errorf("ldapserver: %w", err)
	}
	// Port 0 (tests) becomes the port to open again.
	if got, err := netip.ParseAddrPort(ln.Addr().String()); err == nil {
		s.addr.Store(&got)
	}
	o := &opened{ln: ln}
	o.ctx, o.stop = context.WithCancel(context.Background())
	s.open = o
	s.listening.Store(true)
	s.o.Reporter.LDAPListening(true)
	o.wg.Go(func() { s.accept(o) })
	return nil
}

// unlisten closes the listener, lets each connection finish the request in
// progress, and waits for them.
func (s *Server) unlisten() {
	o := s.open
	if o == nil {
		return
	}
	s.open = nil
	s.listening.Store(false)
	s.o.Reporter.LDAPListening(false)
	_ = o.ln.Close()
	o.stop()
	o.wg.Wait()
}

func (s *Server) accept(o *opened) {
	config := s.certs.tlsConfig()
	for {
		raw, err := o.ln.Accept()
		if o.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			if err == nil {
				_ = raw.Close()
			}
			return
		}
		if err != nil {
			// Not the end of the listener: the process may be out of file
			// descriptors, for example.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		source, reason := s.admit(raw)
		if reason != "" {
			_ = raw.Close()
			s.refused(reason)
			continue
		}
		o.wg.Go(func() {
			defer s.release(source)
			s.serveConn(o.ctx, raw, tls.Server(raw, config), source)
		})
	}
}

// admit decides from the source address alone whether a connection may go on
// to the TLS handshake, and counts it.
func (s *Server) admit(c net.Conn) (source netip.Addr, reason string) {
	remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return source, refusedSource
	}
	source = remote.Addr().Unmap()
	t := s.table.Load()
	if reason := s.staleness(t); reason != "" {
		return source, reason
	}
	if len(t.from(source)) == 0 {
		return source, refusedSource
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns >= s.o.MaxConnections || s.bySource[source] >= maxPerSource {
		return source, refusedTooMany
	}
	s.conns++
	s.bySource[source]++
	s.o.Reporter.LDAPConnections(s.conns)
	return source, ""
}

func (s *Server) release(source netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns--
	if s.bySource[source]--; s.bySource[source] == 0 {
		delete(s.bySource, source)
	}
	s.o.Reporter.LDAPConnections(s.conns)
}

// refused counts a refused connection. It logs each reason at most once a
// minute, so that a flood cannot fill the log.
func (s *Server) refused(reason string) {
	s.o.Reporter.LDAPRefused(reason)
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.refusals[reason]
	if r == nil {
		r = &refusal{}
		s.refusals[reason] = r
	}
	r.n++
	now := s.now()
	if !r.logged.IsZero() && now.Sub(r.logged) < refusalLogGap {
		return
	}
	s.log.Warn("LDAP connections were refused", "event", "ldap_connection_refused", "reason", reason, "count", r.n)
	r.n, r.logged = 0, now
}
