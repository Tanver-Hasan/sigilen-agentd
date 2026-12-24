package radius

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/egress"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/listener"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius/wire"
)

// Results in the radius_decision event and in status.
const (
	ResultAllow     = "allow"
	ResultDeny      = "deny"
	ResultChallenge = "challenge"
	// ResultRefused is an Access-Reject that this agent gave without asking
	// the tenant: the request can never be allowed.
	ResultRefused = "refused"
	// ResultNoAnswer means that there was no verified decision.
	ResultNoAnswer = "no_answer"
)

// Reasons for a dropped packet.
const (
	dropNoList      = "no_device_list"
	dropStaleList   = "stale_device_list"
	dropSource      = "unknown_source"
	dropMalformed   = "malformed"
	dropCode        = "not_access_request"
	dropNoMAC       = "no_message_authenticator"
	dropBadMAC      = "bad_message_authenticator"
	dropInProgress  = "repeat_in_progress"
	dropRepeat      = "repeat_without_answer"
	dropRate        = "rate_limited"
	dropBusy        = "too_many_requests"
	dropStoreIsFull = "answer_store_full"
)

// Reasons why a listed device is not served.
const (
	notServedDisabled    = "disabled"
	notServedNoSecret    = "no_local_secret"
	notServedUnreadable  = "secret_unreadable"
	notServedFingerprint = "fingerprint_mismatch"
)

const (
	firstRetry   = 5 * time.Second
	drainTimeout = 5 * time.Second
	dropLogEvery = time.Minute
)

// Tenant decides sign-ins and lists devices (*netauth.Client).
type Tenant interface {
	Decide(ctx context.Context, r netauth.Request) (*netauth.Decision, error)
	// Devices also reports, by device id, why this host does not serve some
	// of the devices listed before.
	Devices(ctx context.Context, notServed map[string]string) (devices []netauth.Device, invalid int, err error)
}

// Reporter receives counts and codes for the status registry.
type Reporter interface {
	RadiusListening(on bool)
	// RadiusDevices follows every refresh of the device list. notServed has
	// the reason code of each listed device that is not served; errKind is ""
	// when the tenant confirmed the list.
	RadiusDevices(listed, served, invalid int, notServed map[string]string, errKind string)
	// RadiusResult follows every request that was not dropped. reason is a
	// code with ResultRefused and ResultNoAnswer, else "".
	RadiusResult(result, reason string)
	RadiusDropped(reason string)
}

type nopReporter struct{}

func (nopReporter) RadiusListening(bool)                                   {}
func (nopReporter) RadiusDevices(int, int, int, map[string]string, string) {}
func (nopReporter) RadiusResult(string, string)                            {}
func (nopReporter) RadiusDropped(string)                                   {}

// Options configures a Server.
type Options struct {
	Tenant        Tenant
	Secrets       Secrets
	Workers       int
	RatePerMinute int
	Logger        *slog.Logger
	Reporter      Reporter
	// OnTick is called on every round of the device list loop, at least
	// every RefreshInterval (liveness).
	OnTick func()
	// Now overrides the clock (tests).
	Now func() time.Time
}

// device is one device this agent can answer.
type device struct {
	netauth.Device
	secret []byte
}

// table is the device list in force. It is never changed, only replaced.
type table struct {
	served      []device
	confirmedAt time.Time
}

// Server answers RADIUS requests on one socket.
type Server struct {
	conn     *net.UDPConn
	tenant   Tenant
	secrets  Secrets
	log      *slog.Logger
	reporter Reporter
	onTick   func()
	now      func() time.Time

	table   atomic.Pointer[table]
	wake    chan struct{}
	slots   chan struct{}
	answers *answers
	rate    *listener.RateGate
	workers sync.WaitGroup
	drops   map[dropKey]*dropCount // read loop only

	refreshMu   sync.Mutex // guards the rest
	listed      []netauth.Device
	invalid     int
	lastErrKind string
	lastServed  int
	notServed   map[string]string
}

// New returns a server for conn, which it closes when Serve returns.
func New(conn *net.UDPConn, o Options) *Server {
	s := &Server{conn: conn, tenant: o.Tenant, secrets: o.Secrets, log: o.Logger, reporter: o.Reporter, onTick: o.OnTick, now: o.Now,
		wake: make(chan struct{}, 1), slots: make(chan struct{}, max(1, o.Workers)), answers: newAnswers(), rate: listener.NewRateGate(o.RatePerMinute),
		drops: map[dropKey]*dropCount{}, notServed: map[string]string{}, lastServed: -1}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.reporter == nil {
		s.reporter = nopReporter{}
	}
	if s.onTick == nil {
		s.onTick = func() {}
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.table.Store(&table{})
	return s
}

// Serve answers requests until ctx is cancelled. It then reads no more
// requests and gives those in progress a few seconds to be answered.
func (s *Server) Serve(ctx context.Context) error {
	defer s.conn.Close()
	s.reporter.RadiusListening(true)
	defer s.reporter.RadiusListening(false)

	loopCtx, stopLoop := context.WithCancel(ctx)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		s.refreshLoop(loopCtx)
	}()
	// Cancelled later than ctx, so that a request in progress can finish.
	callCtx, cancelCalls := context.WithCancel(context.WithoutCancel(ctx))
	stopReads := context.AfterFunc(ctx, func() { _ = s.conn.SetReadDeadline(time.Unix(1, 0)) })

	err := s.read(ctx, callCtx)

	stopReads()
	stopLoop()
	drain := time.AfterFunc(drainTimeout, cancelCalls)
	s.workers.Wait()
	drain.Stop()
	cancelCalls()
	<-loopDone
	return err
}

func (s *Server) read(ctx, callCtx context.Context) error {
	// Larger than any packet: a longer datagram is an error on Windows.
	buf := make([]byte, 1<<16)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, net.ErrClosed) {
			return errors.New("radius: the socket was closed")
		}
		if err != nil {
			// Not the end of the socket: Windows, for example, reports here
			// that an earlier answer could not be delivered.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		s.handle(callCtx, buf[:n], from)
		clear(buf[:n])
	}
}

// ListState reports whether the device list is fresh enough to serve, and
// when the tenant last confirmed it (zero: never).
func (s *Server) ListState() (serving bool, confirmedAt time.Time) {
	t := s.table.Load()
	return s.fresh(t), t.confirmedAt
}

func (s *Server) fresh(t *table) bool {
	return !t.confirmedAt.IsZero() && s.now().Sub(t.confirmedAt) <= MaxListAge
}

// handle takes one datagram from the read loop: it drops it, repeats a
// stored answer, or starts a worker.
func (s *Server) handle(ctx context.Context, datagram []byte, from netip.AddrPort) {
	t := s.table.Load()
	if !s.fresh(t) {
		reason := dropStaleList
		if t.confirmedAt.IsZero() {
			reason = dropNoList
		}
		s.drop(reason, "")
		return
	}
	var candidates []*device
	for i := range t.served {
		if t.served[i].Matches(from.Addr()) {
			candidates = append(candidates, &t.served[i])
		}
	}
	if len(candidates) == 0 {
		s.drop(dropSource, "")
		return
	}
	// The source names the device for the log when only one can be meant.
	name := ""
	if len(candidates) == 1 {
		name = candidates[0].ID
	}
	p, err := wire.Parse(datagram)
	if err != nil {
		s.drop(dropMalformed, name)
		return
	}
	if p.Code != wire.AccessRequest {
		s.drop(dropCode, name)
		return
	}
	if _, ok := p.Get(wire.MessageAuthenticator); !ok {
		s.drop(dropNoMAC, name)
		return
	}
	// Devices may share a source range; the secret tells them apart.
	var dev *device
	for _, d := range candidates {
		if p.VerifyRequest(d.secret) {
			dev = d
			break
		}
	}
	if dev == nil {
		s.drop(dropBadMAC, name)
		return
	}

	now := s.now()
	key := keyOf(dev.ID, from, p)
	if answer, done, seen := s.answers.find(key, now); seen {
		switch {
		case !done:
			s.drop(dropInProgress, dev.ID)
		case answer == nil:
			s.drop(dropRepeat, dev.ID)
		default:
			s.send(answer, from)
		}
		return
	}
	if !s.rate.Allow(dev.ID, now) {
		s.drop(dropRate, dev.ID)
		return
	}
	select {
	case s.slots <- struct{}{}:
	default:
		s.drop(dropBusy, dev.ID)
		return
	}
	if !s.answers.begin(key, now) {
		<-s.slots
		s.drop(dropStoreIsFull, dev.ID)
		return
	}
	s.workers.Go(func() {
		defer func() { <-s.slots }()
		s.work(ctx, p, dev, from, key)
	})
}

// work decides one request and answers it.
func (s *Server) work(ctx context.Context, p *wire.Packet, dev *device, from netip.AddrPort, key requestKey) {
	start := time.Now()
	method := p.Method()
	o := s.decide(ctx, p, dev, method)
	var answer []byte
	if o.result != ResultNoAnswer {
		var err error
		if answer, err = wire.Response(o.code, p, dev.secret, o.attrs...); err != nil {
			o = noAnswer("answer_too_large")
			if !errors.Is(err, wire.ErrTooLarge) {
				o = noAnswer("bad_attributes")
			}
		}
	}
	p.Wipe()
	s.answers.finish(key, answer)
	if answer != nil {
		s.send(answer, from)
	}
	level := slog.LevelInfo
	if o.result == ResultNoAnswer {
		level = slog.LevelWarn
	}
	args := []any{"event", "radius_decision", "device_id", dev.ID, "result", o.result, "duration_ms", time.Since(start).Milliseconds(),
		"method", string(method), "mfa", dev.MFAMode}
	if o.reason != "" {
		args = append(args, "reason", o.reason)
	}
	if o.prompt != "" {
		args = append(args, "prompt", o.prompt)
	}
	s.log.Log(context.Background(), level, "network sign-in", args...)
	s.reporter.RadiusResult(o.result, o.reason)
}

// outcome is what becomes of one request. The packet type and attributes
// count only when result is not ResultNoAnswer.
type outcome struct {
	code           wire.Code
	attrs          []wire.Attribute
	result, reason string
	// prompt is the tenant's prompt code, for the log.
	prompt string
}

func noAnswer(reason string) outcome { return outcome{result: ResultNoAnswer, reason: reason} }

func reject(result, reason, text string) outcome {
	return outcome{code: wire.AccessReject, attrs: []wire.Attribute{{Type: wire.ReplyMessage, Value: []byte(text)}}, result: result, reason: reason}
}

// decide returns the answer to a request. Only the tenant's verified allow
// leads to an Access-Accept.
func (s *Server) decide(ctx context.Context, p *wire.Packet, dev *device, method wire.Method) outcome {
	refuse := func(reason string) outcome { return reject(ResultRefused, reason, netauth.RefusedText) }
	switch method {
	case wire.MethodPAP:
	case wire.MethodNone:
		return refuse("missing_password")
	default:
		return refuse("unsupported_method")
	}
	password, err := p.Password(dev.secret)
	if err != nil {
		return refuse("invalid_password")
	}
	defer clear(password)
	r := netauth.Request{DeviceID: dev.ID, Password: password, Username: text(p, wire.UserName),
		CallingStationID: text(p, wire.CallingStationID), NASIdentifier: text(p, wire.NASIdentifier)}
	if state, ok := p.Get(wire.State); ok {
		if r.State = string(state); r.State == "" {
			return refuse("invalid_state")
		}
	}
	if why := r.Check(); why != "" {
		return refuse(why)
	}
	ctx, cancel := context.WithTimeout(ctx, netauth.Timeout)
	defer cancel()
	d, err := s.tenant.Decide(ctx, r)
	if err != nil {
		return noAnswer(netauth.Reason(err))
	}
	switch d.Result {
	case netauth.Allow:
		attrs, ok := acceptAttributes(&d.Attributes)
		if !ok {
			return noAnswer("bad_attributes")
		}
		return outcome{code: wire.AccessAccept, attrs: attrs, result: ResultAllow}
	case netauth.Deny:
		return reject(ResultDeny, "", d.Text)
	case netauth.Challenge:
		return outcome{code: wire.AccessChallenge, result: ResultChallenge, prompt: d.Prompt,
			attrs: []wire.Attribute{{Type: wire.State, Value: []byte(d.State)}, {Type: wire.ReplyMessage, Value: []byte(d.Text)}}}
	}
	return noAnswer("bad_decision")
}

var serviceTypes = map[string]uint32{
	netauth.ServiceTypeLogin:          wire.ServiceLogin,
	netauth.ServiceTypeFramed:         wire.ServiceFramed,
	netauth.ServiceTypeAdministrative: wire.ServiceAdministrative,
	netauth.ServiceTypeNASPrompt:      wire.ServiceNASPrompt,
}

// acceptAttributes returns the attributes of an Access-Accept in the order
// that the wire format fixes. It is false when one cannot be encoded: an
// Accept never goes out without an attribute that belongs to it.
func acceptAttributes(a *netauth.Attributes) (attrs []wire.Attribute, ok bool) {
	add := func(t wire.AttrType, v []byte) { attrs = append(attrs, wire.Attribute{Type: t, Value: v}) }
	if a.Class != "" {
		add(wire.Class, []byte(a.Class))
	}
	for _, c := range a.ClassExtra {
		add(wire.Class, []byte(c))
	}
	for _, f := range a.FilterIDs {
		add(wire.FilterID, []byte(f))
	}
	if a.SessionTimeout != 0 {
		add(wire.SessionTimeout, wire.Uint32(a.SessionTimeout))
	}
	if a.IdleTimeout != 0 {
		add(wire.IdleTimeout, wire.Uint32(a.IdleTimeout))
	}
	if a.ServiceType != "" {
		v, known := serviceTypes[a.ServiceType]
		if !known {
			return nil, false
		}
		add(wire.ServiceType, wire.Uint32(v))
	}
	if a.VLAN != "" {
		vlan, err := wire.VLAN(a.VLAN)
		if err != nil {
			return nil, false
		}
		attrs = append(attrs, vlan...)
	}
	for _, v := range a.Vendor {
		value := []byte(v.Text)
		if v.Integer {
			value = wire.Uint32(v.Number)
		}
		attr, err := wire.Vendor(v.Vendor, v.Type, value)
		if err != nil {
			return nil, false
		}
		attrs = append(attrs, attr)
	}
	return attrs, true
}

func text(p *wire.Packet, t wire.AttrType) string {
	v, _ := p.Get(t)
	return string(v)
}

func (s *Server) send(answer []byte, to netip.AddrPort) {
	if _, err := s.conn.WriteToUDPAddrPort(answer, to); err != nil {
		s.log.Warn("a RADIUS answer could not be sent", "event", "radius_send_failed", "error_kind", egress.ErrorKind(err))
	}
}

type dropKey struct{ reason, device string }

type dropCount struct {
	n      int
	logged time.Time
}

// drop counts a packet that gets no answer. It logs each reason and device
// at most once a minute, so that a flood cannot fill the log.
func (s *Server) drop(reason, deviceID string) {
	s.reporter.RadiusDropped(reason)
	k := dropKey{reason, deviceID}
	c := s.drops[k]
	if c == nil {
		c = &dropCount{}
		s.drops[k] = c
	}
	c.n++
	now := s.now()
	if !c.logged.IsZero() && now.Sub(c.logged) < dropLogEvery {
		return
	}
	args := []any{"event", "radius_dropped", "reason", reason, "count", c.n}
	if deviceID != "" {
		args = append(args, "device_id", deviceID)
	}
	s.log.Warn("RADIUS packets were dropped without an answer", args...)
	c.n, c.logged = 0, now
}

// RefreshSoon makes the device list loop run now, unless a list is in
// force. The agent calls it when the control plane confirmed the interface
// key: until then the tenant refuses the agent's requests.
func (s *Server) RefreshSoon() {
	if serving, _ := s.ListState(); serving {
		return
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// refreshLoop refreshes the device list every RefreshInterval, and sooner
// while there is none to serve from.
func (s *Server) refreshLoop(ctx context.Context) {
	retry := firstRetry
	for {
		s.onTick()
		s.refresh(ctx)
		wait := RefreshInterval
		if serving, _ := s.ListState(); serving {
			retry = firstRetry
		} else {
			wait = retry
			retry = min(2*retry, RefreshInterval)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// refresh asks the tenant for the device list and matches it with the local
// secrets, which are read again even when the tenant does not answer.
func (s *Server) refresh(ctx context.Context) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	// The list is as old as the question, not as the answer.
	asked := s.now()
	callCtx, cancel := context.WithTimeout(ctx, netauth.Timeout)
	devices, invalid, err := s.tenant.Devices(callCtx, s.notServed)
	cancel()
	if ctx.Err() != nil {
		return
	}
	confirmedAt := s.table.Load().confirmedAt
	errKind := ""
	if err != nil {
		errKind = netauth.Reason(err)
	} else {
		s.listed, s.invalid, confirmedAt = devices, invalid, asked
	}
	served := s.match()
	s.table.Store(&table{served: served, confirmedAt: confirmedAt})
	s.reporter.RadiusDevices(len(s.listed), len(served), s.invalid, maps.Clone(s.notServed), errKind)
	switch {
	case errKind != "" && errKind != s.lastErrKind:
		s.log.Warn("the device list could not be refreshed", "event", "radius_devices_failed", "error_kind", errKind)
	case errKind == "" && (s.lastErrKind != "" || len(served) != s.lastServed):
		s.log.Info("device list refreshed", "event", "radius_devices_refreshed", "count", len(served))
	}
	s.lastErrKind = errKind
	if errKind == "" {
		s.lastServed = len(served)
	}
}

// match returns the listed devices that are enabled and whose local secret
// has the listed fingerprint, and logs once why another is left out.
func (s *Server) match() []device {
	var served []device
	notServed := map[string]string{}
	for _, d := range s.listed {
		reason := ""
		sec, err := s.secrets.Load(d.ID)
		switch {
		case !d.Enabled:
			reason = notServedDisabled
		case errors.Is(err, ErrNoSecret):
			reason = notServedNoSecret
		case err != nil:
			reason = notServedUnreadable
		case sec.Fingerprint() != d.SecretFingerprint:
			reason = notServedFingerprint
		}
		if reason == "" {
			served = append(served, device{d, []byte(sec.Text)})
			continue
		}
		notServed[d.ID] = reason
		if s.notServed[d.ID] != reason {
			s.log.Warn("a listed network device is not served", "event", "radius_device_not_served", "device_id", d.ID, "reason", reason)
		}
	}
	s.notServed = notServed
	return served
}
