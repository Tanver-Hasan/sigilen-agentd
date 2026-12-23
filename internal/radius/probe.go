package radius

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius/wire"
)

// Outcomes of a Probe.
const (
	ProbeAccept    = "access_accept"
	ProbeReject    = "access_reject"
	ProbeChallenge = "access_challenge"
	ProbeNoAnswer  = "no_answer"
)

const (
	probeResend = 3 * time.Second
	probeWait   = 12 * time.Second // longer than the agent waits for the tenant
)

// ProbeResult is what a network device would see.
type ProbeResult struct {
	Outcome string
	// State and Prompt come with ProbeChallenge.
	State  []byte
	Prompt string
}

// Probe sends one Access-Request the way a network device does ("radius
// test"): the running agent answers it, or not, like any other. An answer
// that does not verify with the shared secret is ignored, as a device does.
func Probe(ctx context.Context, to netip.AddrPort, secret *Secret, user string, password, state []byte) (*ProbeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, probeWait)
	defer cancel()
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })()

	var random [17]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	id, authenticator := random[16], [16]byte(random[:16])
	attrs := []wire.Attribute{
		{Type: wire.UserName, Value: []byte(user)},
		{Type: wire.NASIdentifier, Value: []byte("sigilen-agentd radius test")},
	}
	if len(state) > 0 {
		attrs = append(attrs, wire.Attribute{Type: wire.State, Value: state})
	}
	raw, err := wire.Request(id, authenticator, []byte(secret.Text), password, attrs...)
	if err != nil {
		return nil, errors.New("the user name or the password is too long for RADIUS")
	}
	defer clear(raw)

	buf := make([]byte, 1<<16)
	for ctx.Err() == nil {
		// Errors are not final: the host may report here that nothing
		// listens yet. The deadline ends the loop.
		_, _ = conn.Write(raw)
		_ = conn.SetReadDeadline(time.Now().Add(probeResend))
		if ctx.Err() != nil {
			break
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					select {
					case <-ctx.Done():
					case <-time.After(probeResend):
					}
				}
				break
			}
			p, err := wire.Parse(buf[:n])
			if err != nil || p.Identifier != id || !p.VerifyResponse(authenticator, []byte(secret.Text)) {
				continue
			}
			switch p.Code {
			case wire.AccessAccept:
				return &ProbeResult{Outcome: ProbeAccept}, nil
			case wire.AccessReject:
				return &ProbeResult{Outcome: ProbeReject}, nil
			case wire.AccessChallenge:
				state, _ := p.Get(wire.State)
				return &ProbeResult{Outcome: ProbeChallenge, State: state, Prompt: text(p, wire.ReplyMessage)}, nil
			}
		}
	}
	return &ProbeResult{Outcome: ProbeNoAnswer}, nil
}
