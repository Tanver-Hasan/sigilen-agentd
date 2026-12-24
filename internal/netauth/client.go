package netauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/reqauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/egress"
)

// Signer signs a request token's claims with the interface key
// (*ifkey.Ring).
type Signer interface {
	Sign(claims []byte) (string, error)
}

// Config configures a Client.
type Config struct {
	// Issuer is the pinned tenant issuer.
	Issuer      string
	ConnectorID string
	Signer      Signer
	// Permits says which privileged attributes an allow may carry.
	Permits Permits
	// HTTPClient makes the calls and fetches the issuer's keys; nil uses the
	// agent's proxy-aware client. Redirects are never followed.
	HTTPClient *http.Client
	// Now overrides the clock, NewID the random jti (tests).
	Now   func() time.Time
	NewID func() string
}

// Client calls one tenant for one connector. Safe for concurrent use.
type Client struct {
	issuer    string
	base      string
	connector string
	signer    Signer
	permits   Permits
	http      *http.Client
	keys      *reqauth.KeySet
	now       func() time.Time
	newID     func() string
}

// New returns a client.
func New(cfg Config) (*Client, error) {
	base, err := checkIssuer(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	if cfg.ConnectorID == "" || cfg.Signer == nil {
		return nil, errors.New("netauth: connector id and interface key are required")
	}
	permits, err := cfg.Permits.Normalize()
	if err != nil {
		return nil, err
	}
	c := &Client{issuer: cfg.Issuer, base: base, connector: ConnectorPrefix + cfg.ConnectorID, signer: cfg.Signer, permits: permits,
		http: egress.Client(Timeout), keys: reqauth.NewKeySet(cfg.Issuer, cfg.HTTPClient, cfg.Now), now: cfg.Now, newID: cfg.NewID}
	if cfg.HTTPClient != nil {
		h := *cfg.HTTPClient
		h.Timeout = Timeout
		c.http = &h
	}
	// A redirect could carry a password elsewhere.
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.now == nil {
		c.now = time.Now
	}
	if c.newID == nil {
		c.newID = rand.Text
	}
	return c, nil
}

// BodySHA256 is the body_sha256 claim for body.
func BodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type requestClaims struct {
	Iss        string `json:"iss"`
	Aud        string `json:"aud"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
	Jti        string `json:"jti"`
	HTM        string `json:"htm"`
	HTUPath    string `json:"htu_path"`
	BodySHA256 string `json:"body_sha256"`
}

// token returns a new request token for a POST of body to path, and its jti.
func (c *Client) token(path string, body []byte) (token, jti string, err error) {
	now := c.now()
	claims := requestClaims{Iss: c.connector, Aud: c.issuer, Iat: now.Unix(), Exp: now.Add(requestLifetime).Unix(), Jti: c.newID(),
		HTM: http.MethodPost, HTUPath: path, BodySHA256: BodySHA256(body)}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", "", err
	}
	token, err = c.signer.Sign(payload)
	return token, claims.Jti, err
}

// Decide asks the tenant one question, once. An error means that there is no
// decision.
func (c *Client) Decide(ctx context.Context, r Request) (*Decision, error) {
	if why := r.Check(); why != "" {
		return nil, fail(why)
	}
	id := newUUID()
	body, err := decideBody(id, r, c.permits)
	if err != nil {
		return nil, fail("internal")
	}
	defer clear(body)
	var out struct {
		Decision string `json:"decision"`
	}
	jti, err := c.post(ctx, PathDecide, body, maxDecisionBytes, &out)
	if err != nil {
		return nil, err
	}
	return c.VerifyDecision(ctx, out.Decision, Asked{RequestID: id, DeviceID: r.DeviceID, JTI: jti, Permits: c.permits})
}

// Devices fetches the devices this agent may serve. An entry this agent
// cannot use is left out and counted in invalid. notServed tells the tenant
// why this host does not serve some of the devices it listed before: a code
// for each device id.
func (c *Client) Devices(ctx context.Context, notServed map[string]string) (devices []Device, invalid int, err error) {
	body, err := configBody(c.permits, notServed)
	if err != nil {
		return nil, 0, fail("internal")
	}
	var out struct {
		Config string `json:"config"`
	}
	jti, err := c.post(ctx, PathConfig, body, maxConfigBytes, &out)
	if err != nil {
		return nil, 0, err
	}
	return c.VerifyConfig(ctx, out.Config, jti)
}

// configBody builds the body of a config request. The report of unserved
// devices is a hint for the admin, so it is cut rather than let it make the
// body too large, which would cost this host its device list.
func configBody(permits Permits, notServed map[string]string) ([]byte, error) {
	in := struct {
		Wire      string            `json:"wire"`
		Permits   Permits           `json:"permits"`
		NotServed map[string]string `json:"not_served"`
	}{Wire, permits, map[string]string{}}
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	size := len(body)
	for _, id := range slices.Sorted(maps.Keys(notServed)) {
		// Device ids and codes need no escaping: four quotes, a colon and a
		// comma.
		size += len(id) + len(notServed[id]) + 6
		if len(in.NotServed) == MaxDevices || size > MaxBodyBytes {
			break
		}
		in.NotServed[id] = notServed[id]
	}
	return json.Marshal(in)
}

// decideBody builds the request body. The password is written straight into
// it, so that clearing the body leaves no other copy made here.
func decideBody(requestID string, r Request, permits Permits) ([]byte, error) {
	head, err := json.Marshal(struct {
		RequestID        string  `json:"request_id"`
		DeviceID         string  `json:"device_id"`
		Username         string  `json:"username"`
		State            string  `json:"state,omitempty"`
		CallingStationID string  `json:"calling_station_id,omitempty"`
		NASIdentifier    string  `json:"nas_identifier,omitempty"`
		Permits          Permits `json:"permits"`
		Wire             string  `json:"wire"`
	}{requestID, r.DeviceID, r.Username, r.State, optional(r.CallingStationID), optional(r.NASIdentifier), permits, Wire})
	if err != nil {
		return nil, err
	}
	return withPassword(head, r.Password), nil
}

// withPassword adds the member password to head, a JSON object that is not
// empty.
func withPassword(head, password []byte) []byte {
	const member = `,"password":"`
	// An octet takes at most six ("\u00xx"), so this never reallocates.
	body := make([]byte, 0, len(head)+len(member)+6*len(password)+2)
	body = append(append(body, head[:len(head)-1]...), member...)
	for _, b := range password {
		switch {
		case b == '"' || b == '\\':
			body = append(body, '\\', b)
		case b < 0x20:
			body = fmt.Appendf(body, `\u%04x`, b)
		default:
			body = append(body, b)
		}
	}
	return append(body, `"}`...)
}

// post signs and sends one request and decodes the JSON answer into out. It
// returns the request token's jti.
func (c *Client) post(ctx context.Context, path string, body []byte, limit int64, out any) (string, error) {
	if len(body) > MaxBodyBytes {
		return "", fail("request_too_large")
	}
	token, jti, err := c.token(path, body)
	if err != nil {
		return "", fail("signing_failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, newWipedBody(body))
	if err != nil {
		return "", fail("internal")
	}
	req.ContentLength = int64(len(body))
	// The transport repeats a request only when it wrote none of it (a kept
	// connection that had been closed); it asks for the body again then.
	req.GetBody = func() (io.ReadCloser, error) { return newWipedBody(body), nil }
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", Scheme+" "+token)
	res, err := c.http.Do(req)
	if err != nil {
		return "", fail(egress.ErrorKind(err))
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusOK:
	case res.StatusCode == http.StatusBadRequest:
		// Most likely a tenant older than this agent (package comment).
		return "", fail(ReasonBadRequest)
	case res.StatusCode == http.StatusUnauthorized:
		return "", fail("unauthorized")
	case res.StatusCode == http.StatusNotFound:
		return "", fail("not_enabled")
	case res.StatusCode == http.StatusTooManyRequests:
		return "", fail("tenant_busy")
	case res.StatusCode >= 500:
		return "", fail("tenant_error")
	default:
		return "", fail("unexpected_status")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return "", fail(egress.ErrorKind(err))
	}
	if int64(len(raw)) > limit {
		return "", fail("answer_too_large")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return "", fail("malformed_answer")
	}
	return jti, nil
}

// wipedBody is a request body with its own copy of the data, zeroed when the
// transport closes it (which may be after Do returned).
type wipedBody struct {
	mu   sync.Mutex
	data []byte
	r    *bytes.Reader
}

func newWipedBody(data []byte) *wipedBody {
	own := bytes.Clone(data)
	return &wipedBody{data: own, r: bytes.NewReader(own)}
}

func (b *wipedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		return 0, errors.New("netauth: body is closed")
	}
	return b.r.Read(p)
}

func (b *wipedBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.data)
	b.data = nil
	return nil
}

// newUUID returns a random UUID (RFC 9562 version 4).
func newUUID() string {
	var u [16]byte
	_, _ = rand.Read(u[:]) // never fails (Go 1.24)
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
}
