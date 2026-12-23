package filelock

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

func TestWithExcludesOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "x.lock")
	n, max := 0, 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			err := With(path, func() error {
				mu.Lock()
				n++
				if n > max {
					max = n
				}
				mu.Unlock()
				time.Sleep(2 * time.Millisecond)
				mu.Lock()
				n--
				mu.Unlock()
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if max != 1 {
		t.Fatalf("%d holders at once", max)
	}
	if err := localfile.CheckOwnerOnly(path); err != nil {
		t.Fatal(err)
	}
}

func TestBusyLockDoesNotRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	err := With(path, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		return with(ctx, path, func() error { t.Error("ran without the lock"); return nil })
	})
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("err = %v", err)
	}
	want := errors.New("from f")
	if err := With(path, func() error { return want }); err != want {
		t.Fatalf("err = %v", err)
	}
}
