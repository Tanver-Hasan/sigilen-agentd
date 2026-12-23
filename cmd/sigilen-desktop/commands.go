package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/keystore"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/offline"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/posture"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/state"
)

const commandTimeout = 60 * time.Second

func commandContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), commandTimeout)
}

func statePath(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	return state.DefaultPath()
}

func keysDir(statePath string) string { return filepath.Join(filepath.Dir(statePath), "keys") }

// platform is the wire format's name of this operating system.
func platform(goos string) (string, error) {
	switch goos {
	case "windows", "linux":
		return goos, nil
	case "darwin":
		return "macos", nil
	}
	return "", errors.New("this operating system is not supported")
}

func newLabel(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + "-" + hex.EncodeToString(raw[:]), nil
}

func (a *app) enroll(args []string) error {
	fs, stateFlag := a.flags("enroll")
	issuer := fs.String("issuer", "", "the tenant's issuer address (https), exactly as the console shows it")
	codeFile := fs.String("code-file", "", "read the enrollment code from this file; - reads standard input")
	name := fs.String("display-name", "", "name shown for this computer in the console (default: the host name)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *issuer == "" {
		return usageError("--issuer is required")
	}
	c, err := client.New(*issuer, client.Options{Logger: a.log})
	if err != nil {
		return usageError("--issuer: " + err.Error())
	}
	plat, err := platform(runtime.GOOS)
	if err != nil {
		return err
	}
	if *name == "" {
		if *name, err = os.Hostname(); err != nil || *name == "" {
			return usageError("--display-name is required: the host name could not be read")
		}
	}
	path, err := statePath(*stateFlag)
	if err != nil {
		return err
	}
	// Before the code is read or sent: it may work only once.
	switch _, err := state.Load(path); {
	case err == nil:
		return fmt.Errorf("%w; to enroll it again, retire it in the tenant and delete %s", state.ErrAlreadyEnrolled, filepath.Dir(path))
	case !errors.Is(err, state.ErrNotEnrolled):
		return err
	}
	code, err := a.readSecret("--code-file", *codeFile)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := offline.Reset(dir); err != nil {
		return err
	}
	keys, err := keystore.Open(keystore.BindingSoftware, keysDir(path))
	if err != nil {
		return err
	}
	label, err := newLabel("device")
	if err != nil {
		return err
	}
	// Creating the key also shows that the folder can be written.
	key, err := keys.Create(label)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext()
	defer cancel()
	res, err := c.Enroll(ctx, key, proof.Enrollment{Code: code, Binding: string(keys.Binding()), Platform: plat,
		DisplayName: *name, ClientVersion: version})
	if err != nil {
		_ = keys.Delete(label)
		return fmt.Errorf("enrollment failed: %w", err)
	}
	if err := state.Create(path, &state.State{Issuer: *issuer, DeviceID: res.DeviceID, Binding: keys.Binding(),
		DeviceKeyLabel: label, DeviceKeyID: key.KID(), HeartbeatSeconds: res.HeartbeatSeconds}); err != nil {
		_ = keys.Delete(label)
		return fmt.Errorf("the tenant enrolled this computer but the state could not be saved; retire device %s in the tenant: %w", res.DeviceID, err)
	}
	a.log.Info("computer enrolled", "event", "desktop_enrolled", "device_id", res.DeviceID, "binding", string(keys.Binding()))
	fmt.Fprintf(a.out, "enrolled this computer as %s\n", res.DeviceID)
	fmt.Fprintf(a.out, "state written to %s (owner-only)\n", path)
	fmt.Fprintln(a.out, "key: software (a file, the weaker binding; the tenant is told so)")
	return nil
}

// session is an enrolled computer, ready to call the tenant.
type session struct {
	path  string
	st    *state.State
	keys  keystore.Store
	dev   *client.Device
	store *offline.Store
	log   *offline.Log
}

func (a *app) open(explicit string) (*session, error) {
	path, err := statePath(explicit)
	if err != nil {
		return nil, err
	}
	st, err := state.Load(path)
	if err != nil {
		return nil, err
	}
	keys, err := keystore.Open(st.Binding, keysDir(path))
	if err != nil {
		return nil, err
	}
	key, err := openKey(keys, st.DeviceKeyLabel, st.DeviceKeyID)
	if err != nil {
		return nil, fmt.Errorf("device key: %w", err)
	}
	c, err := client.New(st.Issuer, client.Options{Logger: a.log})
	if err != nil {
		return nil, err
	}
	return &session{path: path, st: st, keys: keys, dev: c.Device(st.DeviceID, key),
		store: offline.NewStore(filepath.Dir(path), st.Issuer, st.DeviceID),
		log:   offline.NewLog(filepath.Dir(path), st.Issuer, st.DeviceID)}, nil
}

// openKey opens a key and checks that it is the one the tenant knows.
func openKey(keys keystore.Store, label, kid string) (keystore.Key, error) {
	key, err := keys.Open(label)
	if err != nil {
		return nil, err
	}
	if key.KID() != kid {
		return nil, errors.New("the key file does not hold the enrolled key")
	}
	return key, nil
}

// blocked removes the offline policy when the tenant said that this computer
// is blocked, and passes err on.
func (s *session) blocked(err error) error {
	if errors.Is(err, client.ErrDeviceBlocked) {
		return errors.Join(err, s.store.Clear())
	}
	return err
}

type statusReport struct {
	Enrolled         bool       `json:"enrolled"`
	Version          string     `json:"version"`
	Issuer           string     `json:"issuer"`
	DeviceID         string     `json:"device_id"`
	Binding          string     `json:"binding"`
	DeviceKeyID      string     `json:"device_key_id"`
	DeviceKeyOK      bool       `json:"device_key_ok"`
	DeviceState      string     `json:"device_state"`
	HeartbeatSeconds int        `json:"heartbeat_seconds"`
	LastHeartbeatAt  *time.Time `json:"last_heartbeat_at"`
	UserKeys         []string   `json:"user_keys"`
	// OfflinePolicy is "ok", "none" or "unusable".
	OfflinePolicy          string     `json:"offline_policy"`
	OfflinePolicyExpiresAt *time.Time `json:"offline_policy_expires_at"`
}

// status reads local files only.
func (a *app) status(args []string) error {
	fs, stateFlag := a.flags("status")
	asJSON := fs.Bool("json", false, "print the status as JSON")
	if err := parse(fs, args); err != nil {
		return err
	}
	path, err := statePath(*stateFlag)
	if err != nil {
		return usageError(err.Error())
	}
	rep := statusReport{Version: version, UserKeys: []string{}, OfflinePolicy: "none", DeviceState: "unknown"}
	st, err := state.Load(path)
	if errors.Is(err, state.ErrNotEnrolled) {
		if *asJSON {
			if err := a.printJSON(rep); err != nil {
				return err
			}
		}
		return usageError(err.Error())
	}
	if err != nil {
		return err
	}
	rep.Enrolled, rep.Issuer, rep.DeviceID, rep.Binding = true, st.Issuer, st.DeviceID, string(st.Binding)
	rep.DeviceKeyID, rep.HeartbeatSeconds, rep.LastHeartbeatAt = st.DeviceKeyID, st.HeartbeatSeconds, st.LastHeartbeatAt
	if st.DeviceState != "" {
		rep.DeviceState = string(st.DeviceState)
	}
	for _, u := range st.Users {
		rep.UserKeys = append(rep.UserKeys, u.UserKeyID)
	}
	if keys, err := keystore.Open(st.Binding, keysDir(path)); err == nil {
		_, err = openKey(keys, st.DeviceKeyLabel, st.DeviceKeyID)
		rep.DeviceKeyOK = err == nil
	}
	switch ps, err := offline.NewStore(filepath.Dir(path), st.Issuer, st.DeviceID).Status(a.now()); {
	case err == nil:
		rep.OfflinePolicy, rep.OfflinePolicyExpiresAt = "ok", &ps.Policy.ExpiresAt
	case !errors.Is(err, offline.ErrNoPolicy):
		rep.OfflinePolicy = "unusable"
	}
	if *asJSON {
		if err := a.printJSON(rep); err != nil {
			return err
		}
	} else {
		a.printStatus(&rep)
	}
	if !rep.DeviceKeyOK || (st.DeviceState != "" && st.DeviceState != client.StateActive) {
		return &exitError{code: exitProblem}
	}
	return nil
}

func (a *app) printJSON(v any) error {
	enc := json.NewEncoder(a.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (a *app) printStatus(r *statusReport) {
	last, policy, key := "never", r.OfflinePolicy, "ok"
	if r.LastHeartbeatAt != nil {
		last = r.LastHeartbeatAt.UTC().Format(time.RFC3339)
	}
	if r.OfflinePolicyExpiresAt != nil {
		policy += ", expires " + r.OfflinePolicyExpiresAt.Format(time.RFC3339)
	}
	if !r.DeviceKeyOK {
		key = "missing or not usable"
	}
	a.rows([][2]string{
		{"issuer", r.Issuer}, {"device", r.DeviceID}, {"state in tenant", r.DeviceState},
		{"key binding", r.Binding}, {"device key id", r.DeviceKeyID}, {"device key", key},
		{"last heartbeat", last}, {"heartbeat every", fmt.Sprintf("%d s", r.HeartbeatSeconds)},
		{"people's keys", list(r.UserKeys)}, {"offline policy", policy}, {"version", r.Version},
	})
}

func (a *app) rows(rows [][2]string) {
	for _, r := range rows {
		fmt.Fprintf(a.out, "%-20s %s\n", r[0]+":", clean(r[1]))
	}
}

func list(v []string) string {
	if len(v) == 0 {
		return "none"
	}
	return strings.Join(v, ", ")
}

func (a *app) heartbeat(args []string) error {
	fs, stateFlag := a.flags("heartbeat")
	if err := parse(fs, args); err != nil {
		return err
	}
	s, err := a.open(*stateFlag)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext()
	defer cancel()
	var res *client.HeartbeatResult
	err = s.background(a.now, func() (err error) {
		res, err = s.dev.Heartbeat(ctx, version, posture.Read())
		return err
	})
	if errors.Is(err, client.ErrDeviceBlocked) {
		// The tenant may refuse a blocked computer instead of naming its state.
		return errors.Join(s.blocked(err), s.saveHeartbeat(client.StateBlocked, 0, a.now()))
	}
	if err != nil {
		return err
	}
	// Close offline access first: it matters more than the state file.
	if res.State != client.StateActive {
		err = s.store.Clear()
	} else {
		err = s.store.Revoke(res.SignOut)
	}
	if err := errors.Join(err, s.saveHeartbeat(res.State, res.HeartbeatSeconds, a.now())); err != nil {
		return err
	}
	a.log.Info("heartbeat sent", "event", "desktop_heartbeat", "device_id", s.st.DeviceID, "state", string(res.State), "sign_out", len(res.SignOut))
	a.rows([][2]string{{"state", string(res.State)}, {"sign out", list(res.SignOut)}, {"heartbeat every", fmt.Sprintf("%d s", res.HeartbeatSeconds)}})
	if res.State != client.StateActive {
		return &exitError{code: exitProblem}
	}
	return nil
}

// saveHeartbeat records the tenant's state; seconds 0 keeps the interval.
func (s *session) saveHeartbeat(ds client.DeviceState, seconds int, now time.Time) error {
	return state.Update(s.path, func(st *state.State) error {
		at := now.UTC().Truncate(time.Second)
		st.DeviceState, st.LastHeartbeatAt = ds, &at
		if seconds > 0 {
			st.HeartbeatSeconds = seconds
		}
		return nil
	})
}

func (a *app) policyShow(args []string) error {
	fs, stateFlag := a.flags("policy show")
	if err := parse(fs, args); err != nil {
		return err
	}
	s, err := a.open(*stateFlag)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext()
	defer cancel()
	var p *offline.Policy
	err = s.background(a.now, func() (err error) {
		p, err = s.store.Refresh(ctx, s.dev, a.now())
		return err
	})
	if err != nil {
		return err
	}
	a.rows([][2]string{
		{"signature", "verified with tenant key " + p.KeyID},
		{"issued", p.IssuedAt.Format(time.RFC3339)}, {"expires", p.ExpiresAt.Format(time.RFC3339)},
		{"offline logins", fmt.Sprintf("at most %d with each person's key between online logins", p.MaxOfflineLogins)},
		{"people", fmt.Sprintf("%d", len(p.Users))},
	})
	for _, u := range p.Users {
		fmt.Fprintf(a.out, "  %s  %s  administrator: %s  groups: %s\n", clean(u.UserKeyID), clean(u.Login), yesNo(u.Administrator), clean(list(u.Groups)))
	}
	return nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (a *app) userAdd(args []string) error {
	fs, stateFlag := a.flags("user add")
	login := fs.String("login", "", "the person's login name in the tenant")
	passFile := fs.String("pass-file", "", "read the person's access pass from this file; - reads standard input")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *login == "" {
		return usageError("--login is required")
	}
	s, err := a.open(*stateFlag)
	if err != nil {
		return err
	}
	pass, err := a.readSecret("--pass-file", *passFile)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext()
	defer cancel()
	nonce, err := s.dev.Nonce(ctx)
	if err != nil {
		return s.blocked(err)
	}
	label, err := newLabel("user")
	if err != nil {
		return err
	}
	key, err := s.keys.Create(label)
	if err != nil {
		return err
	}
	res, err := s.dev.AddUserKey(ctx, key, *login, nonce, string(s.keys.Binding()), pass)
	if err != nil {
		_ = s.keys.Delete(label)
		return s.blocked(err)
	}
	err = state.Update(s.path, func(st *state.State) error {
		if st.DeviceID != s.st.DeviceID || st.User(res.UserKeyID) != nil {
			return errors.New("the state file changed or already holds this key")
		}
		st.Users = append(st.Users, state.User{UserKeyID: res.UserKeyID, UserID: res.UserID, KeyLabel: label, KeyID: key.KID()})
		return nil
	})
	if err != nil {
		_ = s.keys.Delete(label)
		return fmt.Errorf("the tenant registered key %s but it could not be saved; remove it in the tenant: %w", res.UserKeyID, err)
	}
	a.log.Info("user key registered", "event", "desktop_user_key_added", "device_id", s.st.DeviceID)
	fmt.Fprintf(a.out, "registered user key %s\n", res.UserKeyID)
	return nil
}

func (a *app) login(args []string) error {
	fs, stateFlag := a.flags("login")
	userKeyID := fs.String("user-key", "", "the user key id printed by user add")
	eventName := fs.String("event", "", "login, unlock, elevation, remote or ssh")
	if err := parse(fs, args); err != nil {
		return err
	}
	event := proof.Event(*eventName)
	if *userKeyID == "" || !event.Valid() {
		return usageError("--user-key and --event login|unlock|elevation|remote|ssh are required")
	}
	s, err := a.open(*stateFlag)
	if err != nil {
		return err
	}
	u := s.st.User(*userKeyID)
	if u == nil {
		return usageError("this user key is not on this computer (see " + program + " status)")
	}
	if s.st.DeviceState != "" && s.st.DeviceState != client.StateActive {
		return fmt.Errorf("%w; every login is refused until a heartbeat says that it is active again", client.ErrDeviceBlocked)
	}
	key, err := openKey(s.keys, u.KeyLabel, u.KeyID)
	if err != nil {
		return fmt.Errorf("user key: %w", err)
	}
	ctx, cancel := commandContext()
	defer cancel()
	var res *client.LoginResult
	nonce, err := s.dev.Nonce(ctx)
	if err == nil {
		res, err = s.dev.Login(ctx, key, u.UserKeyID, nonce, event)
	}
	if client.Offline(err) {
		return a.offlineLogin(s, u.UserKeyID, key, event)
	}
	if err != nil {
		return s.blocked(err)
	}
	if res.Decision == client.Allow && res.User.ID != u.UserID {
		return errors.New("the tenant answered for another person; the login is refused")
	}
	a.log.Info("login decided", "event", "desktop_login_decision", "device_id", s.st.DeviceID, "login_event", string(event), "decision", string(res.Decision))
	rows := [][2]string{{"decision", string(res.Decision)}, {"reason", res.Reason}}
	if res.Decision == client.Allow {
		rows = append(rows, [2]string{"person", res.User.Login}, [2]string{"administrator", yesNo(res.Rights.Administrator)}, [2]string{"groups", list(res.Rights.Groups)})
	}
	a.rows(rows)
	if res.Decision != client.Allow {
		return &exitError{code: exitProblem}
	}
	// The decision stands; a policy that does not verify is only not kept.
	if res.OfflinePolicy != "" {
		if _, err := s.store.Accept(ctx, s.dev, res.OfflinePolicy, a.now()); err != nil && !errors.Is(err, offline.ErrOlder) {
			reason := "not_stored"
			var ve *offline.VerifyError
			if errors.As(err, &ve) {
				reason = ve.Reason
			}
			a.log.Warn("offline policy not stored", "event", "desktop_offline_policy_refused", "reason", reason)
			fmt.Fprintf(a.errOut, "%s: the offline policy that came with the answer was not kept\n", program)
		}
	}
	if err := s.store.OnlineLogin(u.UserKeyID); err != nil {
		a.log.Warn("offline count not reset", "event", "desktop_offline_count_not_reset")
		fmt.Fprintf(a.errOut, "%s: the count of offline logins could not be reset\n", program)
	}
	return nil
}
