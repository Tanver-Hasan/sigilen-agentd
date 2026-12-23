package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/ifkey"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius/wire"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/status"
)

const radiusConfigUsage = "RADIUS interface config file (JSON); empty leaves the RADIUS interface off"

// radiusInterface is the RADIUS interface of a running agent.
type radiusInterface struct {
	keys *ifkey.Ring
	srv  *radius.Server
	reg  *status.Registry
	stop func()
}

// startRadius loads the config, opens the listener and serves it until ctx
// is cancelled. stop shuts it down and waits for requests in progress.
func startRadius(ctx context.Context, configPath, stateDir, connectorID string, reg *status.Registry) (*radiusInterface, error) {
	cfg, err := radius.LoadConfig(configPath)
	if err != nil {
		return nil, fmt.Errorf("RADIUS config: %w", err)
	}
	if cfg.ConnectorID != connectorID {
		return nil, errors.New("RADIUS config: connector_id does not match the enrolled connector")
	}
	// The interface key lives beside the state file: created on first use,
	// refused (never repaired) when not owner-only.
	keys, err := ifkey.LoadOrCreate(filepath.Join(stateDir, ifkey.FileName), ifkey.Options{})
	if err != nil {
		return nil, fmt.Errorf("network login interface key: %w", err)
	}
	client, err := netauth.New(netauth.Config{Issuer: cfg.Issuer, ConnectorID: cfg.ConnectorID, Signer: keys, Permits: cfg.ReturnedAttributes})
	if err != nil {
		return nil, fmt.Errorf("RADIUS config: %w", err)
	}
	conn, err := radius.Listen(ctx, cfg.Addr())
	if err != nil {
		return nil, err
	}
	srv := radius.New(conn, radius.Options{
		Tenant: client, Secrets: radius.OpenSecrets(stateDir), Workers: cfg.Workers, RatePerMinute: cfg.RatePerMinute,
		Logger: slog.Default(), Reporter: reg, OnTick: func() { reg.LoopTick(status.LoopRadiusDevices) },
	})
	reg.ExpectLoop(status.LoopRadiusDevices, radius.RefreshInterval)
	reg.EnableRadius(conn.LocalAddr().String(), status.RadiusPermits(cfg.ReturnedAttributes), srv.ListState)
	r := &radiusInterface{keys: keys, srv: srv, reg: reg}
	r.reportKeys()
	if cfg.AllowAllInterfaces && cfg.Addr().Addr().IsUnspecified() {
		slog.Warn("the RADIUS interface listens on every interface of this host", "event", "agentd_radius_all_interfaces")
	}
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(sctx); err != nil {
			slog.Error("RADIUS interface stopped", "event", "agentd_radius_failed", "error_kind", "serve")
		}
	}()
	r.stop = func() {
		cancel()
		<-done
	}
	slog.Info("RADIUS interface enabled", "event", "agentd_radius_enabled", "connector_id", connectorID)
	return r, nil
}

func (r *radiusInterface) reportKeys() {
	keys := r.keys.Keys()
	prevKID := ""
	var prevNotAfter *time.Time
	if len(keys) > 1 {
		prevKID, prevNotAfter = keys[1].KID, keys[1].NotAfter
	}
	r.reg.RadiusInterfaceKey(keys[0].KID, keys[0].CreatedAt, prevKID, prevNotAfter, r.keys.SigningKID())
}

// heartbeatKeys re-reads the key file, so that a rotation is published
// within one heartbeat, and returns the heartbeat's interface_keys.
func (r *radiusInterface) heartbeatKeys() []heartbeat.InterfaceKey {
	if err := r.keys.Refresh(); err != nil {
		slog.Error("network login interface key refresh failed", "event", "agentd_interface_key_refresh_failed", "error_kind", "key_file")
	}
	r.reportKeys()
	return heartbeatInterfaceKeys(r.keys.Keys())
}

// keysHook is the heartbeat's interface_keys hook, like responseKeysHook. A
// confirmed key also makes the server ask for its first device list, which
// the tenant refuses until it knows the key.
func (r *radiusInterface) keysHook() func(kids []string, result string) {
	last := ""
	return func(kids []string, result string) {
		changed := result != last
		last = result
		if !heartbeat.KeysAccepted(result) {
			if result == heartbeat.KeysResultRejected && changed {
				slog.Warn("control plane rejected the network login interface keys", "event", "agentd_interface_keys_rejected")
			}
			return
		}
		before := r.keys.SigningKID()
		r.keys.Confirm(kids)
		r.reportKeys()
		if after := r.keys.SigningKID(); after != before {
			slog.Info("network login requests are now signed with a key the control plane confirmed", "event", "agentd_interface_key_confirmed", "kid", after)
		}
		r.srv.RefreshSoon()
	}
}

func heartbeatInterfaceKeys(keys []ifkey.PublicKey) []heartbeat.InterfaceKey {
	out := make([]heartbeat.InterfaceKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, heartbeat.InterfaceKey{KID: k.KID, CreatedAt: k.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
			JWK: heartbeat.InterfaceJWK{Kty: "EC", Crv: "P-256", X: base64.RawURLEncoding.EncodeToString(k.X), Y: base64.RawURLEncoding.EncodeToString(k.Y)}})
	}
	return out
}

const radiusUsage = `usage: sigilen-agentd radius client add <device-id> [--rotate] [--state <path>]
       sigilen-agentd radius client list [--state <path>] [--json]
       sigilen-agentd radius client remove <device-id> [--state <path>]
       sigilen-agentd radius test --device <device-id> --user <name> [--password-file <path|->]
                             [--code-file <path|->] [--radius-config <path>] [--state <path>]
       sigilen-agentd radius key show|rotate [--state <path>] [--json]`

// cmdRadius runs the "radius" commands.
func cmdRadius(args []string, out io.Writer) error {
	if len(args) >= 1 && args[0] == "test" {
		return cmdRadiusTest(args[1:], out)
	}
	if len(args) >= 2 {
		switch args[0] + " " + args[1] {
		case "client add":
			return cmdRadiusClientAdd(args[2:], out)
		case "client list":
			return cmdRadiusClientList(args[2:], out)
		case "client remove":
			return cmdRadiusClientRemove(args[2:], out)
		case "key show", "key rotate":
			return cmdRadiusKey(args[1], args[2:], out)
		}
	}
	return &exitError{code: 2, msg: radiusUsage}
}

// parseWithID parses flags before and after one device id.
func parseWithID(fs *flag.FlagSet, args []string) (string, error) {
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	id := fs.Arg(0)
	if fs.NArg() > 1 {
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return "", err
		}
		if fs.NArg() > 0 {
			return "", &exitError{code: 2, msg: "give one device id"}
		}
	}
	if id == "" {
		return "", &exitError{code: 2, msg: "a device id is required: copy it from the device's page in the Sigilen console"}
	}
	return id, nil
}

// openSecrets returns the folder of shared secrets beside the state file.
func openSecrets(statePath string) (radius.Secrets, error) {
	path, err := statePathOrDefault(statePath)
	if err != nil {
		return radius.Secrets{}, err
	}
	return radius.OpenSecrets(filepath.Dir(path)), nil
}

func cmdRadiusClientAdd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("radius client add", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (the shared secrets live beside it)")
	rotate := fs.Bool("rotate", false, "replace the device's shared secret; the old one stops working on this host")
	id, err := parseWithID(fs, args)
	if err != nil {
		return err
	}
	secrets, err := openSecrets(*statePath)
	if err != nil {
		return err
	}
	sec, err := secrets.Add(id, *rotate)
	if errors.Is(err, radius.ErrSecretExists) {
		return fmt.Errorf("%w; pass --rotate to replace it (the device stops working until it has the new secret)", err)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "device:        %s\n", id)
	fmt.Fprintf(out, "shared secret: %s\n", sec.Text)
	fmt.Fprintf(out, "fingerprint:   %s\n\n", sec.Fingerprint())
	fmt.Fprintln(out, "The shared secret is shown only now. Enter it in the network device's RADIUS settings.")
	fmt.Fprintln(out, "Enter the fingerprint in the Sigilen console. Sigilen never receives the shared secret itself.")
	fmt.Fprintln(out, "A running agent serves the device within a minute after the console has the fingerprint.")
	return nil
}

func cmdRadiusClientList(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("radius client list", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (the shared secrets live beside it)")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return &exitError{code: 2, msg: "radius client list takes no arguments"}
	}
	secrets, err := openSecrets(*statePath)
	if err != nil {
		return err
	}
	ids, err := secrets.List()
	if err != nil {
		return err
	}
	type client struct {
		ID          string     `json:"id"`
		Fingerprint string     `json:"fingerprint,omitempty"`
		CreatedAt   *time.Time `json:"created_at,omitempty"`
		Error       string     `json:"error,omitempty"`
	}
	clients := make([]client, 0, len(ids))
	bad := 0
	for _, id := range ids {
		c := client{ID: id}
		if sec, err := secrets.Load(id); err != nil {
			c.Error = err.Error()
			bad++
		} else {
			c.Fingerprint, c.CreatedAt = sec.Fingerprint(), &sec.CreatedAt
		}
		clients = append(clients, c)
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"clients": clients}); err != nil {
			return err
		}
	} else if len(clients) == 0 {
		fmt.Fprintln(out, "no shared secrets on this host")
	} else {
		for _, c := range clients {
			if c.Error != "" {
				fmt.Fprintf(out, "%s  unusable: %s\n", c.ID, c.Error)
			} else {
				fmt.Fprintf(out, "%s  %s  created %s\n", c.ID, c.Fingerprint, c.CreatedAt.Format(time.RFC3339))
			}
		}
	}
	if bad > 0 {
		return &exitError{code: 1}
	}
	return nil
}

func cmdRadiusClientRemove(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("radius client remove", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (the shared secrets live beside it)")
	id, err := parseWithID(fs, args)
	if err != nil {
		return err
	}
	secrets, err := openSecrets(*statePath)
	if err != nil {
		return err
	}
	if err := secrets.Remove(id); err != nil {
		return err
	}
	fmt.Fprintf(out, "removed the shared secret of %s; a running agent stops serving the device within a minute\n", id)
	return nil
}

const radiusTestWarning = "This is a real sign-in as this user. A wrong password counts toward the account's lockout policy."

// maxTestSteps bounds the challenges that one "radius test" answers; the
// tenant gives up on a push after fewer.
const maxTestSteps = 10

// readChallengeAnswer is readRadiusSecretLine for the answer to a challenge,
// which may be empty. ended is true when standard input has no further line.
func readChallengeAnswer(file, prompt string) (answer []byte, ended bool, err error) {
	if file == "-" {
		in := &countingReader{r: stdinReader}
		answer, err = readLine(io.LimitReader(in, 2048))
		ended = in.n == 0
	} else {
		answer, err = readRadiusSecretLine("code-file", file, prompt)
	}
	if errors.Is(err, errEmptyPassword) {
		return []byte{}, ended, nil
	}
	return answer, ended, err
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// readRadiusSecretLine reads a password or code from file (- is standard
// input) or, without a file, from a no-echo prompt on the terminal.
func readRadiusSecretLine(flagName, file, prompt string) ([]byte, error) {
	if file == "" {
		if !stdinIsTerminalFn() {
			return nil, fmt.Errorf("standard input is not a terminal; pass --%s - to read from it", flagName)
		}
		return promptPasswordFn(prompt)
	}
	r := stdinReader
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			return nil, fmt.Errorf("--%s: %w", flagName, err)
		}
		defer f.Close()
		r = f
	}
	line, err := readLine(io.LimitReader(r, 2048))
	if err != nil {
		return nil, fmt.Errorf("--%s: %w", flagName, err)
	}
	return line, nil
}

// cmdRadiusTest sends a sign-in to the running agent's RADIUS listener, as
// the network device would, and prints the outcome code. It succeeds only
// on Access-Accept.
func cmdRadiusTest(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("radius test", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (the shared secrets live beside it)")
	configPath := fs.String("radius-config", os.Getenv(radius.EnvConfig), "RADIUS interface config file (for the listener's address)")
	device := fs.String("device", "", "id of the network device to test as")
	user := fs.String("user", "", "the user name to sign in with")
	passwordFile := fs.String("password-file", "", "read the password from this file; - reads standard input (default: prompt on the terminal)")
	codeFile := fs.String("code-file", "", "read the answer to a challenge (a one-time code, or anything for a push approval) from this file, once; - reads a line of standard input for each challenge")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *configPath == "" || *device == "" || *user == "" {
		return &exitError{code: 2, msg: "--device, --user and --radius-config (or " + radius.EnvConfig + ") are required; the password is never an argument"}
	}
	cfg, err := radius.LoadConfig(*configPath)
	if err != nil {
		return fmt.Errorf("RADIUS config: %w", err)
	}
	secrets, err := openSecrets(*statePath)
	if err != nil {
		return err
	}
	sec, err := secrets.Load(*device)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, radiusTestWarning)
	password, err := readRadiusSecretLine("password-file", *passwordFile, "Password: ")
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	defer clear(password)
	to := cfg.Addr()
	if to.Addr().IsUnspecified() {
		loop := netip.IPv6Loopback()
		if to.Addr().Is4() {
			loop = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		to = netip.AddrPortFrom(loop, to.Port())
	}
	ctx := context.Background()
	res, err := radius.Probe(ctx, to, sec, *user, password, nil)
	if err != nil {
		return err
	}
	show := func() {
		fmt.Fprintf(out, "outcome: %s\n", res.Outcome)
		if res.Outcome == radius.ProbeChallenge {
			fmt.Fprintf(out, "message: %s\n", heartbeat.Printable(res.Prompt, wire.MaxValue))
		}
	}
	show()
	answers := *codeFile != "" || *passwordFile == ""
	for step := 0; answers && res.Outcome == radius.ProbeChallenge && step < maxTestSteps; step++ {
		answer, ended, err := readChallengeAnswer(*codeFile, "Answer: ")
		if err != nil {
			return &exitError{code: 2, msg: err.Error()}
		}
		if ended {
			break
		}
		res, err = radius.Probe(ctx, to, sec, *user, answer, res.State)
		clear(answer)
		if err != nil {
			return err
		}
		show()
		// A file holds one answer.
		answers = *codeFile == "" || *codeFile == "-"
	}
	switch res.Outcome {
	case radius.ProbeAccept:
		return nil
	case radius.ProbeChallenge:
		return &exitError{code: 1, msg: "the challenge above is not answered; run the test on a terminal, or pass the answer with --code-file (- reads one line for each challenge)"}
	case radius.ProbeNoAnswer:
		return &exitError{code: 1, msg: "no answer. The agent answers only a device that the console lists as enabled, with this secret's fingerprint, " +
			"and from its source addresses: to test from this host, " + to.Addr().String() + " must be one of them. \"sigilen-agentd status\" shows why requests were dropped"}
	}
	return &exitError{code: 1}
}

func cmdRadiusKey(sub string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("radius key "+sub, flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (the key lives beside it)")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return &exitError{code: 2, msg: "radius key " + sub + " takes no arguments"}
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return err
	}
	do := ifkey.Load
	if sub == "rotate" {
		do = ifkey.Rotate
	}
	ring, err := do(filepath.Join(filepath.Dir(path), ifkey.FileName), ifkey.Options{})
	if errors.Is(err, ifkey.ErrNoKey) {
		return errors.New("no interface key yet: it is created when the agent starts with --radius-config, or by \"radius key rotate\"")
	}
	if err != nil {
		return err
	}
	keys := ring.Keys()
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"interface_keys": heartbeatInterfaceKeys(keys)})
	}
	if sub == "rotate" {
		fmt.Fprintln(out, "rotated the network login interface key")
	}
	for i, k := range keys {
		label := "interface key, current"
		if i > 0 {
			label = "interface key, previous (published; signs until the new key is confirmed)"
		}
		fmt.Fprintf(out, "%s:\n", label)
		fmt.Fprintf(out, "  kid:         %s\n", k.KID)
		fmt.Fprintf(out, "  algorithm:   ES256 (P-256)\n")
		fmt.Fprintf(out, "  x:           %s\n", base64.RawURLEncoding.EncodeToString(k.X))
		fmt.Fprintf(out, "  y:           %s\n", base64.RawURLEncoding.EncodeToString(k.Y))
		fmt.Fprintf(out, "  created:     %s\n", k.CreatedAt.UTC().Format(time.RFC3339))
		if k.NotAfter != nil {
			fmt.Fprintf(out, "  valid until: %s (then deleted)\n", k.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	if sub == "rotate" {
		fmt.Fprintln(out, "\nA running agent picks the new key up and publishes it to the control plane on its next heartbeat (within 30 s).")
	}
	return nil
}
