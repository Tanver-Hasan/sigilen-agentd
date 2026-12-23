// Package client calls the tenant's computer login routes (wire format v1.1):
//
//	POST /device/v1/enroll       Client.Enroll      no device proof: the body is signed
//	POST /device/v1/nonce        Device.Nonce       empty body
//	POST /device/v1/user-keys    Device.AddUserKey
//	POST /device/v1/login        Device.Login
//	GET  /device/v1/policy       Device.Policy
//	POST /device/v1/heartbeat    Device.Heartbeat
//	POST /device/v1/offline-log  Device.UploadOfflineLog
//	GET  /.well-known/jwks.json  Client.JWKS        public keys, no proof
//
// Rules: https only (http to a loopback host is allowed, for tests and local
// development); no redirect is followed; a request body is at most
// proof.MaxBodyBytes and a response at most maxResponseBytes; nothing is
// retried, and every request carries its own proof. Errors are fixed
// messages: neither an error nor a log line quotes the server's text, an id,
// a code or a signed object.
//
// 429 and 503 are an *UnavailableError with the server's Retry-After. For a
// login, that and a *NetworkError mean "offline" (see Offline); a background
// call waits before it tries again.
package client

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/egress"
)

// Route paths.
const (
	PathEnroll     = "/device/v1/enroll"
	PathNonce      = "/device/v1/nonce"
	PathUserKeys   = "/device/v1/user-keys"
	PathLogin      = "/device/v1/login"
	PathPolicy     = "/device/v1/policy"
	PathHeartbeat  = "/device/v1/heartbeat"
	PathOfflineLog = "/device/v1/offline-log"
	PathJWKS       = "/.well-known/jwks.json"
)

const (
	timeout          = 30 * time.Second
	maxResponseBytes = 1 << 20
	maxIDLength      = 256
	// The interval a tenant may ask for is kept inside these bounds.
	minHeartbeatSeconds = 30
	maxHeartbeatSeconds = 24 * 60 * 60
	// maxRetryAfter bounds what a Retry-After header may ask for.
	maxRetryAfter = 24 * time.Hour
)

// Errors. Their text is shown to the person at the computer.
var (
	ErrInsecureIssuer       = errors.New("the issuer must be an https address without a path, query or user name (http is allowed only for a loopback address)")
	ErrNotEnabled           = errors.New("computer login is not switched on for this tenant, or the issuer address is wrong")
	ErrInvalidDeviceProof   = errors.New("the tenant did not accept this computer's signature: check the computer's clock; if it is right, the computer may have been removed from the tenant")
	ErrDeviceBlocked        = errors.New("this computer is blocked or retired in the tenant")
	ErrInvalidRequest       = errors.New("the tenant refused the request as malformed: this program and the tenant may be different versions")
	ErrEnrollmentRefused    = errors.New("the enrollment code was not accepted: it may be wrong, used up, expired or revoked")
	ErrBootstrapRefused     = errors.New("the access pass was not accepted for this login")
	ErrUnsupportedBootstrap = errors.New("the tenant does not support this way of setting up a person")
	ErrLoginRefused         = errors.New("the tenant refused the login")
	ErrRateLimited          = errors.New("too many attempts: wait and try again")
	ErrUnavailable          = errors.New("the tenant is temporarily unavailable: try again later")
	ErrServer               = errors.New("the tenant could not answer: try again later")
	ErrUnexpected           = errors.New("the tenant gave an unexpected answer")
	ErrTooLarge             = errors.New("the request is too large to send")
)

// NetworkError means that no complete answer arrived.
type NetworkError struct{ Kind string }

func (e *NetworkError) Error() string { return "the tenant could not be reached (" + e.Kind + ")" }

// UnavailableError is a 429 or 503 answer. It unwraps to ErrRateLimited or
// ErrUnavailable.
type UnavailableError struct {
	// RetryAfter is how long the tenant asked to wait; 0 when it did not say.
	RetryAfter time.Duration
	err        error
}

func (e *UnavailableError) Error() string { return e.err.Error() }
func (e *UnavailableError) Unwrap() error { return e.err }

// Offline reports whether err means that the tenant gave no answer to the
// question: it could not be reached, or it said 429 or 503. Every other
// error is an answer, and never a reason to decide without the tenant.
func Offline(err error) bool {
	var ne *NetworkError
	var ue *UnavailableError
	return errors.As(err, &ne) || errors.As(err, &ue)
}

// CheckIssuer reports whether issuer can be used: an https origin, or http
// to a loopback host. One trailing slash is allowed and kept, because the
// issuer is compared exactly.
func CheckIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(issuer, "#") || (u.Path != "" && u.Path != "/") {
		return ErrInsecureIssuer
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if u.Hostname() == "localhost" {
			return nil
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return ErrInsecureIssuer
}

// Options changes a Client's defaults.
type Options struct {
	Proofs proof.Builder
	Logger *slog.Logger
}

// Client talks to one tenant.
type Client struct {
	issuer string
	base   string
	http   *http.Client
	proofs proof.Builder
	log    *slog.Logger
}

// New returns a client for issuer.
func New(issuer string, o Options) (*Client, error) {
	if err := CheckIssuer(issuer); err != nil {
		return nil, err
	}
	h := egress.Client(timeout)
	// Never follow a redirect: it could carry a code or a proof elsewhere.
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Client{issuer: issuer, base: strings.TrimSuffix(issuer, "/"), http: h, proofs: o.Proofs, log: o.Logger}, nil
}

// Enrolled is the answer to an enrollment.
type Enrolled struct {
	DeviceID         string `json:"device_id"`
	Issuer           string `json:"issuer"`
	Binding          string `json:"binding"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`
}

// Enroll signs e with the new device key and sends it. The answer must name
// the same issuer and binding.
func (c *Client) Enroll(ctx context.Context, key crypto.Signer, e proof.Enrollment) (*Enrolled, error) {
	jws, err := c.proofs.Enrollment(key, c.issuer, e)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{"enrollment": jws})
	if err != nil {
		return nil, err
	}
	var out Enrolled
	if err := c.do(ctx, request{method: http.MethodPost, path: PathEnroll, body: body, want: http.StatusCreated}, &out); err != nil {
		return nil, err
	}
	if !validID(out.DeviceID) || out.Issuer != c.issuer || out.Binding != e.Binding || out.HeartbeatSeconds <= 0 {
		return nil, c.badAnswer(PathEnroll)
	}
	out.HeartbeatSeconds = clampHeartbeat(out.HeartbeatSeconds)
	return &out, nil
}

// JWKS returns the tenant's published key set, unparsed.
func (c *Client) JWKS(ctx context.Context) ([]byte, error) {
	var raw json.RawMessage
	if err := c.do(ctx, request{method: http.MethodGet, path: PathJWKS, want: http.StatusOK}, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// Device returns the client for the routes that need a device proof.
func (c *Client) Device(deviceID string, key crypto.Signer) *Device {
	return &Device{c: c, id: deviceID, key: key}
}

// Device calls the tenant as one enrolled computer.
type Device struct {
	c   *Client
	id  string
	key crypto.Signer
}

// JWKS returns the tenant's published key set, unparsed.
func (d *Device) JWKS(ctx context.Context) ([]byte, error) { return d.c.JWKS(ctx) }

// Nonce asks for a one-time nonce for a login or a new user key.
func (d *Device) Nonce(ctx context.Context) (string, error) {
	var out struct {
		Nonce     string `json:"nonce"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := d.call(ctx, http.MethodPost, PathNonce, nil, http.StatusOK, &out); err != nil {
		return "", err
	}
	if out.Nonce == "" || len(out.Nonce) > 1024 || out.ExpiresIn <= 0 {
		return "", d.c.badAnswer(PathNonce)
	}
	return out.Nonce, nil
}

// UserKey is the answer to the registration of a person's key.
type UserKey struct {
	UserKeyID string `json:"user_key_id"`
	UserID    string `json:"user_id"`
}

// AddUserKey registers the public half of a person's new key on this
// computer. The key signs over nonce to show that this computer holds it;
// accessPass proves who the person is.
func (d *Device) AddUserKey(ctx context.Context, userKey crypto.Signer, login, nonce, binding, accessPass string) (*UserKey, error) {
	type bootstrap struct {
		Type string `json:"type"`
		Code string `json:"code"`
	}
	if accessPass == "" {
		return nil, errors.New("client: an access pass is required")
	}
	possession, err := d.c.proofs.UserKey(userKey, d.c.issuer, d.id, login, nonce)
	if err != nil {
		return nil, err
	}
	var out UserKey
	err = d.call(ctx, http.MethodPost, PathUserKeys, struct {
		Login      string          `json:"login"`
		UserJWK    jose.JSONWebKey `json:"user_jwk"`
		Binding    string          `json:"binding"`
		Possession string          `json:"possession"`
		Bootstrap  bootstrap       `json:"bootstrap"`
	}{login, jose.JSONWebKey{Key: userKey.Public()}, binding, possession, bootstrap{"access_pass", accessPass}}, http.StatusCreated, &out)
	if err != nil {
		return nil, err
	}
	if !validID(out.UserKeyID) || !validID(out.UserID) {
		return nil, d.c.badAnswer(PathUserKeys)
	}
	return &out, nil
}

// Decision is the tenant's answer to a login.
type Decision string

// Decisions.
const (
	Allow  Decision = "allow"
	Deny   Decision = "deny"
	StepUp Decision = "step_up"
)

// User is the person a decision is about.
type User struct {
	ID          string `json:"id"`
	Login       string `json:"login"`
	DisplayName string `json:"display_name"`
}

// Rights are what the person may do on this computer.
type Rights struct {
	Administrator bool     `json:"administrator"`
	Groups        []string `json:"groups"`
}

// LoginResult is a checked decision. User and Rights are set only for Allow.
type LoginResult struct {
	Decision Decision
	// Reason is the server's text: show it cleaned, never log it.
	Reason string
	User   User
	Rights Rights
	// OfflinePolicy is not verified yet (package offline does that). It may
	// be empty.
	OfflinePolicy string
}

// Login signs a login assertion over nonce with the person's key and asks
// for the decision. Only the exact answer "allow", for a named person and
// with rights, is an Allow.
func (d *Device) Login(ctx context.Context, userKey crypto.Signer, userKeyID, nonce string, event proof.Event) (*LoginResult, error) {
	assertion, err := d.c.proofs.UserLogin(userKey, d.c.issuer, userKeyID, d.id, nonce, event)
	if err != nil {
		return nil, err
	}
	var in struct {
		Decision      Decision `json:"decision"`
		Reason        string   `json:"reason"`
		User          *User    `json:"user"`
		Rights        *Rights  `json:"rights"`
		OfflinePolicy string   `json:"offline_policy"`
	}
	err = d.call(ctx, http.MethodPost, PathLogin, struct {
		UserKeyID string      `json:"user_key_id"`
		Event     proof.Event `json:"event"`
		Nonce     string      `json:"nonce"`
		Offline   bool        `json:"offline"`
		Assertion string      `json:"assertion"`
	}{userKeyID, event, nonce, false, assertion}, http.StatusOK, &in)
	if err != nil {
		return nil, err
	}
	out := &LoginResult{Decision: in.Decision, Reason: in.Reason, OfflinePolicy: in.OfflinePolicy}
	switch in.Decision {
	case Deny, StepUp:
		return out, nil
	case Allow:
		if in.User != nil && validID(in.User.ID) && in.Rights != nil {
			out.User, out.Rights = *in.User, *in.Rights
			return out, nil
		}
	}
	return nil, d.c.badAnswer(PathLogin)
}

// Policy fetches the signed offline policy. It is not verified yet.
func (d *Device) Policy(ctx context.Context) (string, error) {
	var out struct {
		OfflinePolicy string `json:"offline_policy"`
	}
	if err := d.call(ctx, http.MethodGet, PathPolicy, nil, http.StatusOK, &out); err != nil {
		return "", err
	}
	if out.OfflinePolicy == "" {
		return "", d.c.badAnswer(PathPolicy)
	}
	return out.OfflinePolicy, nil
}

// Posture is what the computer reports about itself; nil means unknown.
type Posture struct {
	DiskEncrypted *bool   `json:"disk_encrypted"`
	ScreenLock    *bool   `json:"screen_lock"`
	Firewall      *bool   `json:"firewall"`
	OSVersion     *string `json:"os_version"`
}

// DeviceState is the tenant's state of the computer.
type DeviceState string

// Device states.
const (
	StateActive  DeviceState = "active"
	StateBlocked DeviceState = "blocked"
	StateRetired DeviceState = "retired"
)

// HeartbeatResult is the answer to a heartbeat. The tenant also answers a
// blocked or retired computer: with that state, and every user key in
// SignOut.
type HeartbeatResult struct {
	State            DeviceState `json:"state"`
	SignOut          []string    `json:"sign_out"`
	HeartbeatSeconds int         `json:"heartbeat_seconds"`
}

// Heartbeat reports the client version and posture.
func (d *Device) Heartbeat(ctx context.Context, version string, p Posture) (*HeartbeatResult, error) {
	var out HeartbeatResult
	err := d.call(ctx, http.MethodPost, PathHeartbeat, struct {
		ClientVersion string  `json:"client_version"`
		Posture       Posture `json:"posture"`
	}{version, p}, http.StatusOK, &out)
	if err != nil {
		return nil, err
	}
	switch out.State {
	case StateActive, StateBlocked, StateRetired:
	default:
		return nil, d.c.badAnswer(PathHeartbeat)
	}
	if out.HeartbeatSeconds <= 0 {
		return nil, d.c.badAnswer(PathHeartbeat)
	}
	out.HeartbeatSeconds = clampHeartbeat(out.HeartbeatSeconds)
	return &out, nil
}

// OfflineEntry is one offline login, signed by the person's key.
type OfflineEntry struct {
	Seq       int64       `json:"seq"`
	UserKeyID string      `json:"user_key_id"`
	Event     proof.Event `json:"event"`
	At        int64       `json:"at"`
	Assertion string      `json:"assertion"`
}

// OfflineLogBody is the request body for entries. Its size decides how many
// entries fit in one upload (see offline.Log.Batch).
func OfflineLogBody(entries []OfflineEntry) ([]byte, error) {
	return json.Marshal(struct {
		Entries []OfflineEntry `json:"entries"`
	}{entries})
}

// OfflineLogResult is the answer to an offline log upload.
type OfflineLogResult struct {
	Accepted int      `json:"accepted"`
	Revoke   []string `json:"revoke"`
}

// UploadOfflineLog sends entries.
func (d *Device) UploadOfflineLog(ctx context.Context, entries []OfflineEntry) (*OfflineLogResult, error) {
	if len(entries) == 0 || len(entries) > proof.MaxOfflineEntries {
		return nil, ErrTooLarge
	}
	body, err := OfflineLogBody(entries)
	if err != nil {
		return nil, err
	}
	var out OfflineLogResult
	if err := d.call(ctx, http.MethodPost, PathOfflineLog, json.RawMessage(body), http.StatusOK, &out); err != nil {
		return nil, err
	}
	if out.Accepted < 0 || out.Accepted > len(entries) {
		return nil, d.c.badAnswer(PathOfflineLog)
	}
	return &out, nil
}

// call sends one request with a device proof. body nil sends no body.
func (d *Device) call(ctx context.Context, method, path string, body any, want int, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return errors.New("client: the request could not be built")
		}
	}
	jws, err := d.c.proofs.Device(d.key, d.c.issuer, d.id, method, path, raw)
	if err != nil {
		return err
	}
	return d.c.do(ctx, request{method: method, path: path, body: raw, want: want, proof: jws}, out)
}

type request struct {
	method, path string
	body         []byte
	proof        string
	want         int
}

func (c *Client) do(ctx context.Context, r request, out any) error {
	if len(r.body) > proof.MaxBodyBytes {
		return ErrTooLarge
	}
	req, err := http.NewRequestWithContext(ctx, r.method, c.base+r.path, bytes.NewReader(r.body))
	if err != nil {
		return ErrInsecureIssuer
	}
	req.Header.Set("Accept", "application/json")
	if len(r.body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.proof != "" {
		req.Header.Set("Authorization", proof.Scheme+" "+r.proof)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return c.networkError(r.path, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return c.networkError(r.path, err)
	}
	if res.StatusCode != r.want {
		err := statusError(res.StatusCode, raw, retryAfter(res.Header.Get("Retry-After"), time.Now()))
		c.log.Warn("tenant refused a request", "event", "desktop_request_refused", "route", r.path, "status", res.StatusCode)
		return err
	}
	if len(raw) > maxResponseBytes {
		return c.badAnswer(r.path)
	}
	// The decoder's error may quote the answer: it is not passed on.
	if err := json.Unmarshal(raw, out); err != nil {
		return c.badAnswer(r.path)
	}
	c.log.Debug("tenant answered", "event", "desktop_request_ok", "route", r.path, "status", res.StatusCode)
	return nil
}

func (c *Client) networkError(path string, err error) error {
	kind := egress.ErrorKind(err)
	c.log.Warn("tenant request failed", "event", "desktop_request_failed", "route", path, "error_kind", kind)
	return &NetworkError{Kind: kind}
}

// badAnswer reports a success status with content outside the wire format.
func (c *Client) badAnswer(path string) error {
	c.log.Warn("tenant answer is not valid", "event", "desktop_answer_invalid", "route", path)
	return ErrUnexpected
}

// statusError maps an error answer to a fixed error. The server's key picks
// the message only where the wire format defines it.
func statusError(status int, raw []byte, wait time.Duration) error {
	var doc struct {
		Error string `json:"error"`
	}
	if len(raw) <= maxResponseBytes {
		_ = json.Unmarshal(raw, &doc)
	}
	switch status {
	case http.StatusBadRequest:
		if doc.Error == "unsupported_bootstrap" {
			return ErrUnsupportedBootstrap
		}
		return ErrInvalidRequest
	case http.StatusUnauthorized:
		return ErrInvalidDeviceProof
	case http.StatusForbidden:
		switch doc.Error {
		case "device_blocked":
			return ErrDeviceBlocked
		case "enrollment_refused":
			return ErrEnrollmentRefused
		case "bootstrap_refused":
			return ErrBootstrapRefused
		case "login_refused":
			return ErrLoginRefused
		}
	case http.StatusNotFound:
		return ErrNotEnabled
	case http.StatusTooManyRequests:
		return &UnavailableError{RetryAfter: wait, err: ErrRateLimited}
	case http.StatusServiceUnavailable:
		return &UnavailableError{RetryAfter: wait, err: ErrUnavailable}
	}
	if status >= 500 {
		return ErrServer
	}
	return fmt.Errorf("%w (HTTP %d)", ErrUnexpected, status)
}

// retryAfter reads a Retry-After header: seconds or an HTTP date. Anything
// else, or a time that has passed, is 0.
func retryAfter(v string, now time.Time) time.Duration {
	if s, err := strconv.ParseUint(v, 10, 64); err == nil {
		return time.Duration(min(s, uint64(maxRetryAfter/time.Second))) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), 0), maxRetryAfter)
	}
	return 0
}

// validID accepts printable ASCII without spaces: ids go into signed claims,
// local files and terminal output.
func validID(id string) bool {
	if id == "" || len(id) > maxIDLength {
		return false
	}
	for _, r := range id {
		if r <= ' ' || r > '~' {
			return false
		}
	}
	return true
}

func clampHeartbeat(s int) int { return min(max(s, minHeartbeatSeconds), maxHeartbeatSeconds) }
