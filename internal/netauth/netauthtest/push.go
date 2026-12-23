package netauthtest

import (
	"crypto/rand"
	"sync"
)

// Push plays the tenant's side of a push approval with number match, for one
// person who may sign in to every device. Use Decide as Behavior.Decide. It
// applies the tenant's rules for a challenge's state: one use, whatever the
// outcome; bound to the device and the user name; at most five challenges;
// an approval that counts once.
type Push struct {
	Username, Password, Number string

	mu       sync.Mutex
	open     map[string]pushState
	approved bool
	denied   bool
	refusals []string
}

type pushState struct {
	device, username string
	count            int
}

// Approve is the person typing the number into the app.
func (p *Push) Approve() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.approved = true
}

// Deny is the person refusing in the app.
func (p *Push) Deny() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.denied = true
}

// Refusals returns why requests were denied; the agent is never told.
func (p *Push) Refusals() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.refusals...)
}

// Decide answers one decide request.
func (p *Push) Decide(in Body) map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	deny := func(why string) map[string]any {
		p.refusals = append(p.refusals, why)
		return map[string]any{"decision": "deny", "reply": "denied"}
	}
	if in.State == nil {
		if in.Username != p.Username || in.Password != p.Password {
			return deny("wrong password")
		}
		return p.challenge("push_number", pushState{in.DeviceID, in.Username, 1})
	}
	// The typed answer is not read.
	s, ok := p.open[*in.State]
	delete(p.open, *in.State)
	switch {
	case !ok:
		return deny("unknown state")
	case s.device != in.DeviceID:
		return deny("state of another device")
	case s.username != in.Username:
		return deny("state of another user")
	case p.denied:
		return deny("refused on the phone")
	case p.approved:
		p.approved = false
		return map[string]any{"decision": "allow"}
	case s.count >= 5:
		return deny("too many challenges")
	}
	s.count++
	return p.challenge("push_waiting", s)
}

func (p *Push) challenge(prompt string, s pushState) map[string]any {
	if p.open == nil {
		p.open = map[string]pushState{}
	}
	state := "state-canary-" + rand.Text()
	p.open[state] = s
	return map[string]any{"decision": "challenge", "challenge": map[string]any{"state": state, "prompt": prompt, "number": p.Number}}
}
