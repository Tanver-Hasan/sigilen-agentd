package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/keystore"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/state"
)

const (
	minBackoff = 30 * time.Second
	maxBackoff = time.Hour
	// maxWait is the longest wait background stores: a Retry-After of a day
	// (the client's bound) and the random part. A stored time further ahead
	// means that the clock was wrong, and does not count.
	maxWait = 24 * time.Hour * 5 / 4
)

// backoffDelay is the wait after the given number of 429 and 503 answers in
// a row: doubling, never shorter than the tenant asked for, plus up to a
// quarter (jitter in [0, 1)) so that computers do not all come back at once.
func backoffDelay(failures int, retryAfter time.Duration, jitter float64) time.Duration {
	d := maxBackoff
	if failures < 8 {
		d = min(minBackoff<<(failures-1), maxBackoff)
	}
	d = max(d, retryAfter)
	return d + time.Duration(jitter*float64(d/4))
}

// background makes a call that nobody waits for at a login screen. After a
// 429 or 503 it does not contact the tenant again until the wait is over,
// also in a later run of the program.
func (s *session) background(now func() time.Time, call func() error) error {
	if b := s.st.Backoff; b != nil {
		if wait := b.Until.Sub(now()); wait > 0 && wait <= maxWait {
			return fmt.Errorf("the tenant asked this computer to wait: try again after %s", b.Until.UTC().Format(time.RFC3339))
		}
	}
	err := call()
	var ue *client.UnavailableError
	switch {
	case errors.As(err, &ue):
		return errors.Join(err, state.Update(s.path, func(st *state.State) error {
			n := 1
			if st.Backoff != nil {
				n = st.Backoff.Failures + 1
			}
			// Rounded up to a second: never earlier than asked.
			until := now().UTC().Add(backoffDelay(n, ue.RetryAfter, rand.Float64()) + time.Second).Truncate(time.Second)
			st.Backoff = &state.Backoff{Failures: n, Until: until}
			return nil
		}))
	case err == nil && s.st.Backoff != nil:
		return state.Update(s.path, func(st *state.State) error {
			st.Backoff = nil
			return nil
		})
	}
	return err
}

// offlineLogin decides with the stored policy, because the tenant gave no
// answer. It allows only when the login is also in the signed log.
func (a *app) offlineLogin(s *session, userKeyID string, key keystore.Key, event proof.Event) error {
	now := a.now()
	d := s.store.Decide(userKeyID, now)
	if d.Allow {
		if _, err := s.log.Append(key, userKeyID, event, now); err != nil {
			a.log.Warn("offline login not recorded", "event", "desktop_offline_log_failed")
			return fmt.Errorf("the offline login could not be recorded, so it is refused: %w", err)
		}
	}
	decision, reason := client.Deny, d.Reason
	if d.Allow {
		decision, reason = client.Allow, "offline_policy"
	}
	a.log.Info("login decided offline", "event", "desktop_offline_login_decision", "device_id", s.st.DeviceID,
		"login_event", string(event), "decision", string(decision), "reason", reason)
	rows := [][2]string{{"decision", string(decision)}, {"reason", reason}, {"decided", "offline: the tenant did not answer"}}
	if d.Allow {
		rows = append(rows, [2]string{"person", d.User.Login}, [2]string{"administrator", yesNo(d.User.Administrator)}, [2]string{"groups", list(d.User.Groups)})
	}
	a.rows(rows)
	if !d.Allow {
		return &exitError{code: exitProblem}
	}
	return nil
}

// offlineLogUpload sends the offline log, oldest entries first, in as many
// calls as it takes. Entries leave the log as the tenant accepts them, so an
// interrupted upload goes on where it stopped.
func (a *app) offlineLogUpload(args []string) error {
	fs, stateFlag := a.flags("offline-log upload")
	if err := parse(fs, args); err != nil {
		return err
	}
	s, err := a.open(*stateFlag)
	if err != nil {
		return err
	}
	if waiting, err := s.log.Batch(); err != nil {
		return err
	} else if len(waiting) == 0 {
		a.rows([][2]string{{"offline logins sent", "0"}})
		return nil
	}
	sent := 0
	err = s.background(a.now, func() error {
		for {
			n, err := s.uploadBatch()
			sent += n
			if n == 0 || err != nil {
				return err
			}
		}
	})
	a.log.Info("offline log uploaded", "event", "desktop_offline_log_uploaded", "device_id", s.st.DeviceID, "entries", sent, "complete", err == nil)
	a.rows([][2]string{{"offline logins sent", fmt.Sprintf("%d", sent)}})
	return s.blocked(err)
}

// uploadBatch sends one batch and returns how many entries were accepted.
func (s *session) uploadBatch() (int, error) {
	batch, err := s.log.Batch()
	if err != nil || len(batch) == 0 {
		return 0, err
	}
	ctx, cancel := commandContext()
	defer cancel()
	res, err := s.dev.UploadOfflineLog(ctx, batch)
	if err != nil {
		return 0, err
	}
	// Close offline access first, as for a heartbeat.
	if err := errors.Join(s.store.Revoke(res.Revoke), s.log.Accepted(batch, res.Accepted)); err != nil {
		return res.Accepted, err
	}
	if res.Accepted < len(batch) {
		return res.Accepted, errors.New("the tenant did not accept every offline login; the rest stays in the log")
	}
	return res.Accepted, nil
}
