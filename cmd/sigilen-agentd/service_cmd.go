package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/winsvc"
)

// windowsServiceName is the service's name (the systemd unit's, too).
const windowsServiceName = "sigilen-agentd"

const serviceUsage = "usage: sigilen-agentd service run --log-file <path> [run flags]"

// cmdService is the entry point the Windows service manager starts. It is
// "run" with the service manager's stop request in place of a signal, and a
// log file in place of standard error, which a service does not have.
func cmdService(args []string) error {
	logPath, runArgs, err := parseServiceArgs(args)
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	started := false
	err = winsvc.Run(windowsServiceName, func(ctx context.Context) error {
		started = true
		return runLogged(ctx, logPath, func(ctx context.Context, out *rotatingFile) error {
			return runAgent(ctx, runArgs, out)
		})
	})
	if errors.Is(err, winsvc.ErrNotService) {
		return &exitError{code: 2, msg: "service run is started by the Windows service manager only; use run"}
	}
	if err != nil && started {
		return &exitError{code: 1} // already in the log file
	}
	return err
}

// parseServiceArgs splits "run --log-file <path> [run flags]". --log-file
// comes first and is required: without it a service that cannot start would
// leave no trace of why.
func parseServiceArgs(args []string) (logPath string, runArgs []string, err error) {
	if len(args) < 2 || args[0] != "run" {
		return "", nil, errors.New(serviceUsage)
	}
	name, value, inline := strings.Cut(strings.TrimPrefix(args[1], "-"), "=")
	rest := args[2:]
	if name != "-log-file" && name != "log-file" {
		return "", nil, errors.New(serviceUsage)
	}
	if !inline {
		if len(rest) == 0 {
			return "", nil, errors.New(serviceUsage)
		}
		value, rest = rest[0], rest[1:]
	}
	if value == "" {
		return "", nil, errors.New(serviceUsage)
	}
	return value, rest, nil
}

// runLogged runs fn with the log file open and logs the error that ended it.
func runLogged(ctx context.Context, logPath string, fn func(context.Context, *rotatingFile) error) error {
	out, err := openRotatingFile(logPath, maxServiceLogBytes)
	if err != nil {
		return err
	}
	defer out.Close()
	// Until run installs its own logger, and if it never gets that far.
	slog.SetDefault(slog.New(slog.NewJSONHandler(out, nil)))
	err = fn(ctx, out)
	if err != nil {
		slog.Error("agent failed", "event", "agentd_service_failed", "error", err.Error())
	}
	return err
}

// maxServiceLogBytes is the size at which the service's log file is rotated;
// one older file is kept.
const maxServiceLogBytes = 10 << 20

// rotatingFile appends to path and, before it would pass max bytes, renames
// it to path + ".1", replacing the previous one.
type rotatingFile struct {
	mu   sync.Mutex
	path string
	max  int64
	size int64
	f    *os.File
}

func openRotatingFile(path string, limit int64) (*rotatingFile, error) {
	r := &rotatingFile{path: path, max: limit}
	if err := r.open(); err != nil {
		return nil, fmt.Errorf("log file: %w", err)
	}
	return r, nil
}

func (r *rotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f, r.size = f, fi.Size()
	return nil
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil && r.size > 0 && r.size+int64(len(p)) > r.max {
		_ = r.f.Close()
		r.f = nil
		if err := os.Rename(r.path, r.path+".1"); err != nil {
			// Another program holds the file: keep appending and try again
			// after another max bytes.
			if err := r.open(); err != nil {
				return 0, err
			}
			r.size = 0
		}
	}
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
