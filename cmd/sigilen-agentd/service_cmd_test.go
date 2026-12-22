package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestParseServiceArgs(t *testing.T) {
	for _, tc := range []struct {
		args []string
		log  string
		run  []string
		ok   bool
	}{
		{[]string{"run", "--log-file", "a.log", "--state", "s.json"}, "a.log", []string{"--state", "s.json"}, true},
		{[]string{"run", "-log-file=a.log"}, "a.log", []string{}, true},
		{[]string{"run", "--log-file=a=b.log", "--log-level", "debug"}, "a=b.log", []string{"--log-level", "debug"}, true},
		{nil, "", nil, false},
		{[]string{"run"}, "", nil, false},
		{[]string{"run", "--state", "s.json"}, "", nil, false},
		{[]string{"run", "--log-file"}, "", nil, false},
		{[]string{"run", "--log-file="}, "", nil, false},
		{[]string{"install", "--log-file", "a.log"}, "", nil, false},
	} {
		log, run, err := parseServiceArgs(tc.args)
		if (err == nil) != tc.ok || log != tc.log || !slices.Equal(run, tc.run) {
			t.Errorf("%q: got %q %q %v", tc.args, log, run, err)
		}
	}
}

// Started by hand, the command names the one to use and starts nothing.
func TestServiceRunOutsideTheServiceManager(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	err := cmdService([]string{"run", "--log-file", path})
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != 2 || !strings.Contains(exit.msg, "use run") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the agent was started")
	}
	assertNeutral(t, "service error", exit.msg+serviceUsage)
}

// A service that cannot start leaves the reason in its log file.
func TestServiceLogsWhyItStopped(t *testing.T) {
	orig := slog.Default()
	t.Cleanup(func() { slog.SetDefault(orig) })
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	err := runLogged(context.Background(), path, func(ctx context.Context, out *rotatingFile) error {
		return runAgent(ctx, []string{"--state", filepath.Join(dir, "missing.json")}, out)
	})
	if err == nil {
		t.Fatal("run without a state file succeeded")
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), `"event":"agentd_service_failed"`) || !strings.Contains(string(b), "enroll") {
		t.Fatalf("log = %s", b)
	}
}

func TestRotatingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	r, err := openRotatingFile(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if _, err := r.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(p)
		return string(b)
	}
	write("aaaaaa\n")
	write("bbbbbb\n")
	write("cccccc\n") // the second rotation replaces the older file
	if read(path) != "cccccc\n" || read(path+".1") != "bbbbbb\n" {
		t.Fatalf("log %q, older %q", read(path), read(path+".1"))
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopening appends and counts what is there.
	r, err = openRotatingFile(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	write("dddddd\n")
	if read(path) != "dddddd\n" || read(path+".1") != "cccccc\n" {
		t.Fatalf("after reopen: log %q, older %q", read(path), read(path+".1"))
	}
	if fi, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("mode: %v %v", fi, err)
	}
}
