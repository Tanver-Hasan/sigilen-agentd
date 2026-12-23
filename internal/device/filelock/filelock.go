// Package filelock serialises processes that change the same local files.
// The lock belongs to an open file, so the operating system releases it when
// the holder exits, however it exits. It is advisory on Unix.
package filelock

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

const (
	wait  = 5 * time.Second
	retry = 10 * time.Millisecond
)

// ErrBusy means that another process held the lock for too long.
var ErrBusy = errors.New("another process is using this computer's login files")

// errHeld is returned by tryLock while someone else holds the lock.
var errHeld = errors.New("held")

// With runs f while holding the lock file at path, which is created (empty,
// owner-only) if needed and stays. It waits a few seconds for another
// holder, then returns ErrBusy without running f. It is not re-entrant.
func With(path string, f func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return with(ctx, path, f)
}

func with(ctx context.Context, path string, f func() error) error {
	if err := localfile.CreateOwnerOnly(path, nil); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("lock: %w", err)
	}
	for {
		unlock, err := tryLock(path)
		if err == nil {
			defer unlock()
			return f()
		}
		if !errors.Is(err, errHeld) {
			return fmt.Errorf("lock: %w", err)
		}
		select {
		case <-ctx.Done():
			return ErrBusy
		case <-time.After(retry):
		}
	}
}
