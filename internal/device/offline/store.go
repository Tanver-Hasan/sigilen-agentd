package offline

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/filelock"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

const (
	policyFile = "offline-policy.json"
	logFile    = "offline-log.json"
	lockFile   = "offline.lock"

	maxPolicyFileBytes = 2 << 20
	maxLogFileBytes    = 16 << 20
)

// ErrNoPolicy means that no offline policy is stored.
var ErrNoPolicy = errors.New("no offline policy is stored on this computer")

var errFile = errors.New("the stored offline policy is not valid")

// Reset removes the policy and the log of an earlier enrollment.
func Reset(dir string) error {
	return filelock.With(filepath.Join(dir, lockFile), func() error {
		return errors.Join(remove(filepath.Join(dir, policyFile)), remove(filepath.Join(dir, logFile)))
	})
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: could not be removed", filepath.Base(path))
	}
	return nil
}

// Store is the policy and the login counts of one computer, in dir.
type Store struct {
	dir, issuer, deviceID string
}

// NewStore returns the store of one enrolled computer.
func NewStore(dir, issuer, deviceID string) *Store {
	return &Store{dir: dir, issuer: issuer, deviceID: deviceID}
}

const recordVersion = 2

// record is the file: policy and counts together, so neither can be lost
// without the other.
type record struct {
	Version int `json:"version"`
	// Policy and Key are empty after Clear; the counts stay.
	Policy string           `json:"policy,omitempty"`
	Key    *jose.JSONWebKey `json:"key,omitempty"`
	// Used counts the offline logins of each user key id since its last
	// successful online login.
	Used map[string]int `json:"used,omitempty"`
	// LastSeen is the latest time seen (Unix seconds).
	LastSeen int64 `json:"last_seen"`
	// Revoked holds user key ids refused until a newer policy arrives.
	Revoked []string `json:"revoked,omitempty"`
}

// recordV1 is the file of wire format 1.0: one count for the whole computer.
type recordV1 struct {
	Version  int             `json:"version"`
	Policy   string          `json:"policy"`
	Key      jose.JSONWebKey `json:"key"`
	Used     int             `json:"used"`
	LastSeen int64           `json:"last_seen"`
	Revoked  []string        `json:"revoked,omitempty"`
}

func (s *Store) path() string { return filepath.Join(s.dir, policyFile) }

func (s *Store) locked(f func() error) error {
	return filelock.With(filepath.Join(s.dir, lockFile), f)
}

// load reads the file and verifies the policy in it, except for the time.
// With an error the record is still returned when the file itself is sound:
// its counts stay valid without a policy, or with one that does not verify.
func (s *Store) load() (*record, *Policy, error) {
	raw, err := readOwnerOnly(s.path(), maxPolicyFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, ErrNoPolicy
	}
	if err != nil {
		return nil, nil, err
	}
	var head struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return nil, nil, errFile
	}
	if head.Version == 1 {
		return s.loadV1(raw)
	}
	var r record
	if err := decodeStrict(raw, &r); err != nil || r.Version != recordVersion || r.LastSeen <= 0 {
		return nil, nil, errFile
	}
	for id, n := range r.Used {
		if id == "" || n < 0 {
			return nil, nil, errFile
		}
	}
	if r.Used == nil {
		r.Used = map[string]int{}
	}
	if r.Policy == "" {
		return &r, nil, ErrNoPolicy
	}
	p, err := s.verifyStored(r.Policy, r.Key)
	return &r, p, err
}

// loadV1 converts a file of wire format 1.0. Its one count does not say who
// logged in, so each person in the policy starts with all of it: nobody gets
// more offline logins than before.
func (s *Store) loadV1(raw []byte) (*record, *Policy, error) {
	var old recordV1
	if err := decodeStrict(raw, &old); err != nil || old.Used < 0 || old.LastSeen <= 0 {
		return nil, nil, errFile
	}
	p, err := s.verifyStored(old.Policy, &old.Key)
	if err != nil {
		return nil, nil, err
	}
	r := &record{Version: recordVersion, Policy: old.Policy, Key: &old.Key, Used: map[string]int{}, LastSeen: old.LastSeen, Revoked: old.Revoked}
	if old.Used > 0 {
		for _, u := range p.Users {
			r.Used[u.UserKeyID] = old.Used
		}
	}
	return r, p, nil
}

func (s *Store) verifyStored(jws string, key *jose.JSONWebKey) (*Policy, error) {
	if key == nil || key.KeyID == "" {
		return nil, errFile
	}
	pub, ok := key.Key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errFile
	}
	p, _, err := verifySignature(jws, map[string]*ecdsa.PublicKey{key.KeyID: pub}, s.issuer, s.deviceID)
	return p, err
}

func (s *Store) save(r *record) error {
	r.Version = recordVersion
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return localfile.WriteOwnerOnly(s.path(), raw)
}

// Refresh fetches, verifies and stores the policy. When the tenant answers
// that the computer is blocked, the stored policy is removed.
func (s *Store) Refresh(ctx context.Context, src Source, now time.Time) (*Policy, error) {
	jws, err := src.Policy(ctx)
	if errors.Is(err, client.ErrDeviceBlocked) {
		return nil, errors.Join(err, s.Clear())
	}
	if err != nil {
		return nil, err
	}
	return s.Accept(ctx, src, jws, now)
}

// Accept verifies a policy that came with another answer (a login) against
// the tenant's current keys, and stores it. On any error the stored policy
// stays as it was.
func (s *Store) Accept(ctx context.Context, src Source, jws string, now time.Time) (*Policy, error) {
	raw, err := src.JWKS(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := ParseJWKS(raw)
	if err != nil {
		return nil, err
	}
	p, key, err := verifySignature(jws, keys, s.issuer, s.deviceID)
	if err != nil {
		return nil, err
	}
	if err := p.checkTime(now); err != nil {
		return nil, err
	}
	err = s.locked(func() error {
		// An unreadable or invalid file is replaced: the new policy verified.
		next := &record{Policy: jws, Key: &jose.JSONWebKey{Key: key, KeyID: p.KeyID}, LastSeen: now.Unix()}
		old, stored, err := s.load()
		if err == nil {
			if stored.IssuedAt.After(p.IssuedAt) {
				return ErrOlder
			}
			if old.Policy == jws {
				return nil // nothing new
			}
		}
		if old != nil {
			next.Used = old.Used
		}
		return s.save(next)
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// OnlineLogin starts the count of one user key again. Call it only after the
// tenant itself allowed a login with that key.
func (s *Store) OnlineLogin(userKeyID string) error {
	return s.locked(func() error {
		r, _, _ := s.load()
		if r == nil || r.Used[userKeyID] == 0 {
			return nil
		}
		delete(r.Used, userKeyID)
		return s.save(r)
	})
}

// Status describes the stored policy.
type Status struct {
	Policy *Policy
	// Used is the count of offline logins by user key id.
	Used map[string]int
}

// Status returns the stored policy. The error is ErrNoPolicy without one,
// and a *VerifyError when it cannot be used, an expired one included.
func (s *Store) Status(now time.Time) (*Status, error) {
	r, p, err := s.load()
	if err != nil {
		return nil, err
	}
	return &Status{Policy: p, Used: r.Used}, p.checkTime(now)
}

// Clear removes the policy, so every offline login is denied. The counts
// stay: being blocked for a while does not give anyone new offline logins.
func (s *Store) Clear() error { return s.locked(s.clear) }

func (s *Store) clear() error {
	r, _, _ := s.load()
	if r == nil || len(r.Used) == 0 {
		return remove(s.path())
	}
	if err := s.save(&record{Used: r.Used, LastSeen: r.LastSeen}); err != nil {
		return errors.Join(err, remove(s.path()))
	}
	return nil
}

// Revoke denies the given user key ids until a newer policy is stored.
func (s *Store) Revoke(userKeyIDs []string) error {
	if len(userKeyIDs) == 0 {
		return nil
	}
	return s.locked(func() error {
		r, _, err := s.load()
		if errors.Is(err, ErrNoPolicy) {
			return nil
		}
		if err != nil {
			// It denies everyone already; make that permanent.
			return s.clear()
		}
		for _, id := range userKeyIDs {
			if !slices.Contains(r.Revoked, id) {
				r.Revoked = append(r.Revoked, id)
			}
		}
		if err := s.save(r); err != nil {
			return errors.Join(err, remove(s.path()))
		}
		return nil
	})
}

// Reasons of a denial.
const (
	ReasonNoPolicy     = "no_policy"
	ReasonInvalid      = "policy_invalid"
	ReasonExpired      = "policy_expired"
	ReasonClock        = "clock_moved_back"
	ReasonUnknownUser  = "user_not_in_policy"
	ReasonRevoked      = "user_revoked"
	ReasonLimit        = "offline_limit_reached"
	ReasonNotPersisted = "count_not_saved"
)

// Decision is the answer to an offline login. The zero value denies.
type Decision struct {
	Allow bool
	// Reason says why a login is denied.
	Reason string
	// User is set only when Allow is true.
	User PolicyUser
}

// Decide answers one offline login and counts it when it is allowed.
func (s *Store) Decide(userKeyID string, now time.Time) Decision {
	d := Decision{Reason: ReasonNotPersisted}
	err := s.locked(func() error {
		d = s.decide(userKeyID, now)
		return nil
	})
	if err != nil {
		return Decision{Reason: ReasonNotPersisted}
	}
	return d
}

func (s *Store) decide(userKeyID string, now time.Time) Decision {
	r, p, err := s.load()
	if errors.Is(err, ErrNoPolicy) {
		return Decision{Reason: ReasonNoPolicy}
	}
	if err != nil {
		return Decision{Reason: ReasonInvalid}
	}
	if latest := max(r.LastSeen, p.IssuedAt.Unix()); now.Add(clockLeeway).Unix() < latest {
		return Decision{Reason: ReasonClock}
	}
	// Remember the time also when denying, so that setting the clock back
	// after the expiry does not help.
	r.LastSeen = max(r.LastSeen, now.Unix())
	deny := func(reason string) Decision {
		_ = s.save(r)
		return Decision{Reason: reason}
	}
	if !now.Before(p.ExpiresAt) || r.LastSeen >= p.ExpiresAt.Unix() {
		return deny(ReasonExpired)
	}
	u := p.user(userKeyID)
	if userKeyID == "" || u == nil {
		return deny(ReasonUnknownUser)
	}
	if slices.Contains(r.Revoked, userKeyID) {
		return deny(ReasonRevoked)
	}
	if r.Used[userKeyID] >= p.MaxOfflineLogins {
		return deny(ReasonLimit)
	}
	r.Used[userKeyID]++
	if err := s.save(r); err != nil {
		return Decision{Reason: ReasonNotPersisted}
	}
	return Decision{Allow: true, User: *u}
}

// readOwnerOnly reads a file that only its owner can use, up to limit bytes.
func readOwnerOnly(path string, limit int64) ([]byte, error) {
	if err := localfile.CheckOwnerOnly(path); err != nil {
		return nil, err
	}
	fh, err := localfile.OpenRead(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	raw, err := io.ReadAll(io.LimitReader(fh, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New(filepath.Base(path) + " is too large")
	}
	return raw, nil
}

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
