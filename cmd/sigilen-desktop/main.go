// sigilen-desktop is the computer login client (preview). It enrolls a
// computer with a Sigilen tenant, registers people's keys on it and asks the
// tenant for login decisions with signed requests. It does not hook into the
// operating system's login yet.
//
// It is a separate program from sigilen-agentd: it starts no tunnel, no
// directory bridge and no console, and shares only internal packages for
// secret files and outbound HTTPS.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
	"unicode"
)

const program = "sigilen-desktop"

// envLogLevel sets the level of the JSON logs on standard error.
const envLogLevel = "SIGILEN_DESKTOP_LOG_LEVEL"

// Exit codes, as in sigilen-agentd.
const (
	exitOK      = 0
	exitProblem = 1 // an error, or an answer other than "allow" or "active"
	exitUsage   = 2 // a usage error, or not enrolled (status)
)

func main() {
	a := &app{in: os.Stdin, out: os.Stdout, errOut: os.Stderr, now: time.Now}
	os.Exit(a.run(os.Args[1:]))
}

// app is one run of the program.
type app struct {
	in     io.Reader
	out    io.Writer
	errOut io.Writer
	now    func() time.Time
	log    *slog.Logger
}

// exitError ends the program with an exit code and an optional message on
// standard error.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return fmt.Sprintf("exit %d: %s", e.code, e.msg) }

func usageError(msg string) error { return &exitError{code: exitUsage, msg: msg} }

const usageText = `sigilen-desktop — Sigilen computer login client (preview, not for production)

Usage:
  sigilen-desktop enroll      --issuer <https url> --code-file <path|-> [--display-name <name>] [--state <path>]
  sigilen-desktop status      [--json] [--state <path>]
  sigilen-desktop heartbeat   [--state <path>]
  sigilen-desktop policy show [--state <path>]
  sigilen-desktop user add    --login <login> --pass-file <path|-> [--state <path>]
  sigilen-desktop login       --user-key <id> --event login|unlock|elevation|remote|ssh [--state <path>]
  sigilen-desktop offline-log upload [--state <path>]
  sigilen-desktop version

It does not change how you log in to this computer: login is a test command
that prints the tenant's decision, or the stored offline policy's when the
tenant cannot answer.`

func (a *app) run(args []string) int {
	level := slog.LevelWarn
	if v := os.Getenv(envLogLevel); v != "" {
		if err := level.UnmarshalText([]byte(v)); err != nil {
			fmt.Fprintf(a.errOut, "%s: %s must be debug, info, warn or error\n", program, envLogLevel)
			return exitUsage
		}
	}
	a.log = slog.New(slog.NewJSONHandler(a.errOut, &slog.HandlerOptions{Level: level}))

	err := a.dispatch(args)
	var exit *exitError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &exit):
		if exit.msg != "" {
			fmt.Fprintf(a.errOut, "%s: %s\n", program, exit.msg)
		}
		return exit.code
	}
	fmt.Fprintf(a.errOut, "%s: %v\n", program, err)
	return exitProblem
}

func (a *app) dispatch(args []string) error {
	if len(args) == 0 {
		return usageError("a command is required\n" + usageText)
	}
	name, rest := args[0], args[1:]
	switch name {
	case "policy", "user", "offline-log":
		sub := map[string]string{"policy": "show", "user": "add", "offline-log": "upload"}[name]
		if len(rest) == 0 || rest[0] != sub {
			return usageError("usage: " + program + " " + name + " " + sub + " [flags]")
		}
		name, rest = name+" "+sub, rest[1:]
	}
	switch name {
	case "enroll":
		return a.enroll(rest)
	case "status":
		return a.status(rest)
	case "heartbeat":
		return a.heartbeat(rest)
	case "policy show":
		return a.policyShow(rest)
	case "user add":
		return a.userAdd(rest)
	case "login":
		return a.login(rest)
	case "offline-log upload":
		return a.offlineLogUpload(rest)
	case "version", "--version", "-v":
		fmt.Fprintln(a.out, program, version)
		return nil
	case "help", "--help", "-h", "-help":
		fmt.Fprintln(a.out, usageText)
		return nil
	}
	return usageError("unknown command\n" + usageText)
}

// flags returns a flag set that prints its errors to standard error.
func (a *app) flags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	return fs, fs.String("state", "", "state file path (default SIGILEN_DESKTOP_STATE, else ~/.sigilen-desktop/state.json)")
}

// parse refuses positional arguments without repeating them: one may be a
// secret that was put on the command line by mistake.
func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &exitError{code: exitUsage} // the flag set printed the reason
	}
	if fs.NArg() > 0 {
		return usageError(fs.Name() + " takes flags only; codes and passes are read from a file or standard input")
	}
	return nil
}

// maxSecretBytes bounds a code or access pass.
const maxSecretBytes = 4 << 10

// readSecret reads a one-time code or pass from file, or from standard input
// for "-". flagName is for messages, which never quote the content.
func (a *app) readSecret(flagName, file string) (string, error) {
	if file == "" {
		return "", usageError(flagName + " is required (- reads standard input)")
	}
	r := a.in
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			return "", fmt.Errorf("%s: %w", flagName, err)
		}
		defer f.Close()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxSecretBytes+1))
	defer clear(raw)
	if err != nil {
		return "", errors.New(flagName + ": read failed")
	}
	if len(raw) > maxSecretBytes {
		return "", errors.New(flagName + ": the content is too large")
	}
	v := strings.TrimSpace(string(raw))
	if v == "" {
		return "", errors.New(flagName + ": the content is empty")
	}
	return v, nil
}

// clean makes server text safe for a terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}
