package ldapserver

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/dn"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/proto"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
)

// conn is one connection. Its goroutine reads a request only after it has
// answered the one before.
type conn struct {
	s      *Server
	c      net.Conn
	life   context.Context
	source netip.Addr
	// id names the connection to the tenant, which binds a session to it.
	id string
	// certificate is the fingerprint of the client's certificate, or "".
	certificate string
	tls         string
	session     *session
	// bindBy is when a connection without a session ends. No request moves
	// it: only a bind that succeeds lifts it.
	bindBy time.Time
	// pagings belong to the session.
	pagings []paging
}

// session is what a bind left behind.
type session struct {
	app *application
	// kind is netauth.LDAPService or LDAPUser, dn the DN that is bound, with
	// the uid as the tenant writes it.
	kind, dn string
	token    string
	expires  time.Time
}

func (s *Server) serveConn(life context.Context, raw net.Conn, c *tls.Conn, source netip.Addr) {
	defer raw.Close()
	defer func() {
		// A fault in one connection must not end the agent, nor leave the
		// connection open. The panic's value could hold a client's data.
		if recover() != nil {
			s.log.Error("an LDAP connection ended with an internal fault", "event", "ldap_connection_failed", "error_kind", "panic")
		}
	}()
	ctx, cancel := context.WithTimeout(life, s.timeouts.handshake)
	err := c.HandshakeContext(ctx)
	cancel()
	if err != nil {
		if life.Err() == nil {
			s.refused(refusedHandshake)
		}
		return
	}
	state := c.ConnectionState()
	n := &conn{s: s, c: c, life: life, source: source, id: netauth.NewUUID(), tls: tls.VersionName(state.Version)}
	if len(state.PeerCertificates) > 0 {
		n.certificate = netauth.CertificateSHA256(state.PeerCertificates[0].Raw)
	}
	// When the listener closes, the read in progress ends at once and a
	// request in progress has a few seconds, whatever the client does.
	stop := context.AfterFunc(life, func() {
		_ = c.SetReadDeadline(time.Unix(1, 0))
		time.AfterFunc(drainTimeout+time.Second, func() { _ = raw.Close() })
	})
	defer stop()
	n.serve()
	_ = c.Close()
}

// readWithin sets the time for the next read. Without a session it ends at
// bindBy at the latest.
func (n *conn) readWithin(d time.Duration) {
	by := time.Now().Add(d)
	if n.session == nil && n.bindBy.Before(by) {
		by = n.bindBy
	}
	_ = n.c.SetReadDeadline(by)
	if n.life.Err() != nil { // the deadline of serveConn may have come first
		_ = n.c.SetReadDeadline(time.Unix(1, 0))
	}
}

func (n *conn) serve() {
	n.bindBy = time.Now().Add(n.s.timeouts.unbound)
	for first := true; ; first = false {
		n.readWithin(n.s.timeouts.idle)
		m, raw, err := proto.ReadMessage(n.c, func() { n.readWithin(n.s.timeouts.message) })
		switch {
		case errors.Is(err, proto.ErrMalformed):
			n.disconnect(proto.ProtocolError)
			return
		case err != nil:
			if n.life.Err() != nil {
				n.disconnect(proto.Unavailable)
			} else if first && tlsAlert(err) {
				n.s.refused(refusedHandshake)
			}
			return
		}
		if !n.handle(m, raw) {
			return
		}
	}
}

// tlsAlert reports whether a read ended with a fatal TLS alert of the client.
// Some clients judge the certificate only after the handshake. One that then
// just closes the connection cannot be told from one that had no request.
func tlsAlert(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "remote error" // crypto/tls's name for it
}

// handle answers one request and wipes it: it may hold a password.
func (n *conn) handle(m *proto.Message, raw []byte) bool {
	defer clear(raw)
	return n.request(m)
}

// request answers one request. It is false when the connection must end.
func (n *conn) request(m *proto.Message) bool {
	if m.Op == proto.OpUnbind {
		return false
	}
	if !n.current() {
		n.disconnect(proto.Unavailable)
		return false
	}
	switch m.Op {
	case proto.OpAbandon:
		return true
	case proto.OpBind:
		return n.bind(m)
	case proto.OpSearch:
		return n.search(m)
	case proto.OpExtended:
		return n.extended(m)
	}
	code := proto.UnwillingToPerform
	if m.Critical {
		code = proto.UnavailableCriticalExtension
	}
	return n.write(proto.Result(m.ID, m.Op, code))
}

// current reports whether the list of applications, as it is now, still lets
// this connection go on. A session goes on only with its application
// unchanged.
func (n *conn) current() bool {
	t := n.s.table.Load()
	if n.s.staleness(t) != "" {
		return false
	}
	apps := t.from(n.source)
	if n.session == nil {
		return len(apps) > 0
	}
	was := n.session.app
	for _, a := range apps {
		if a.ID == was.ID {
			return a.BaseDN == was.BaseDN && a.UserBind == was.UserBind && a.ClientCertificate == was.ClientCertificate
		}
	}
	return false
}

func (n *conn) write(b []byte) bool {
	_ = n.c.SetWriteDeadline(time.Now().Add(n.s.timeouts.write))
	_, err := n.c.Write(b)
	return err == nil
}

// disconnect tells the client that the server ends the session.
func (n *conn) disconnect(code proto.ResultCode) { n.write(proto.NoticeOfDisconnection(code)) }

// call returns the context of tenant calls that must end within d.
func (n *conn) call(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(n.s.callCtx, d)
}

func level(code proto.ResultCode) slog.Level {
	if code == proto.Unavailable {
		return slog.LevelWarn
	}
	return slog.LevelInfo
}

func (n *conn) bind(m *proto.Message) bool {
	start := time.Now()
	was := n.session
	n.session, n.pagings = nil, nil
	code, reason, app, kind := n.decideBind(m)
	if was != nil && n.session == nil {
		n.bindBy = time.Now().Add(n.s.timeouts.unbound)
	}
	args := []any{"event", "ldap_bind", "result", code.String(), "duration_ms", time.Since(start).Milliseconds(), "tls_version", n.tls}
	for _, a := range [][2]string{{"app_id", app}, {"kind", kind}, {"reason", reason}} {
		if a[1] != "" {
			args = append(args, a[0], a[1])
		}
	}
	n.s.log.Log(context.Background(), level(code), "LDAP bind", args...)
	n.s.o.Reporter.LDAPBind(code.String())
	return n.write(proto.Result(m.ID, m.Op, code)) && code != proto.Unavailable
}

// decideBind returns the result of a bind. Only the tenant's verified allow
// leaves a session and gives success. reason, app and kind are for the log.
func (n *conn) decideBind(m *proto.Message) (code proto.ResultCode, reason, app, kind string) {
	b := m.Bind
	switch {
	case m.Critical:
		return proto.UnavailableCriticalExtension, "critical_control", "", ""
	case b.Version != 3:
		return proto.ProtocolError, "version", "", ""
	case !b.Simple:
		return proto.AuthMethodNotSupported, "method", "", ""
	case len(b.Password) == 0 && len(b.Name) == 0:
		return proto.InappropriateAuthentication, "anonymous", "", ""
	case len(b.Password) == 0:
		return proto.UnwillingToPerform, "empty_password", "", ""
	}
	name, err := dn.Parse(string(b.Name))
	if err != nil {
		return proto.InvalidCredentials, "malformed_dn", "", ""
	}
	var a *application
	var ref dn.Ref
	for _, c := range n.s.table.Load().from(n.source) {
		if r := c.base.Ref(name); r.Kind == dn.Service || r.Kind == dn.User {
			a, ref = c, r
			break
		}
	}
	if a == nil {
		return proto.InvalidCredentials, "outside_tree", "", ""
	}
	kind = netauth.LDAPService
	if ref.Kind == dn.User {
		kind = netauth.LDAPUser
	}
	if a.ClientCertificate != "" && a.ClientCertificate != n.certificate {
		return proto.InvalidCredentials, "client_certificate", a.ID, kind
	}
	r := netauth.LDAPBindRequest{ConnID: n.id, AppID: a.ID, Kind: kind, UID: ref.Name, Password: b.Password, ClientCertificate: n.certificate}
	if why := r.Check(); why != "" {
		return proto.InvalidCredentials, why, a.ID, kind
	}
	if !n.s.rate.Allow(a.ID, n.s.now()) {
		return proto.Busy, "rate_limited", a.ID, kind
	}
	ctx, cancel := n.call(netauth.Timeout)
	defer cancel()
	bound, err := n.s.o.Tenant.LDAPBind(ctx, r)
	switch {
	case netauth.Reason(err) == netauth.ReasonRateLimited && err != nil:
		return proto.Busy, netauth.ReasonRateLimited, a.ID, kind
	case err != nil:
		return proto.Unavailable, netauth.Reason(err), a.ID, kind
	case !bound.Allowed:
		return proto.InvalidCredentials, "denied", a.ID, kind
	}
	if ref.Kind == dn.User {
		ref.Name = bound.UID
	}
	n.session = &session{app: a, kind: kind, dn: a.base.Render(ref), token: bound.Session, expires: bound.Expires}
	return proto.Success, "", a.ID, kind
}

// over reports whether the session's life has ended.
func (n *conn) over() bool { return !n.s.now().Before(n.session.expires) }

func (n *conn) extended(m *proto.Message) bool {
	code, name, value := proto.ProtocolError, "", ""
	switch {
	case m.Critical:
		code = proto.UnavailableCriticalExtension
	case m.Extended.OID == proto.OIDStartTLS:
		code, name = proto.OperationsError, proto.OIDStartTLS
	case m.Extended.OID == proto.OIDPasswordModify:
		code = proto.UnwillingToPerform
	case m.Extended.OID != proto.OIDWhoAmI || m.Extended.HasValue:
	case n.session == nil:
		code = proto.InsufficientAccessRights
	case n.over():
		n.write(proto.ExtendedResult(m.ID, proto.Unavailable, "", ""))
		n.disconnect(proto.Unavailable)
		return false
	default:
		code, value = proto.Success, "dn:"+n.session.dn
	}
	return n.write(proto.ExtendedResult(m.ID, code, name, value))
}
