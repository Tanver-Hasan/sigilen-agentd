package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/config"
)

// "enroll --skip-if-enrolled" can run at every start: it spends a code only
// when there is no state file.
func TestEnrollSkipIfEnrolled(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"connector_id":"conn_new","agent_token":"FAKE-AGENT-0001","transport_token":"FAKE-TRANSPORT-0001"}`))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	code := filepath.Join(dir, "code")
	if err := os.WriteFile(code, []byte(enrollCode), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func() error {
		return cmdEnroll([]string{"--skip-if-enrolled", "--code-file", code, "--control-plane", srv.URL, "--state", path})
	}

	// No state yet: enrolls.
	if err := run(); err != nil || calls.Load() != 1 {
		t.Fatalf("first run: %v, %d calls", err, calls.Load())
	}
	before, _ := os.ReadFile(path)

	// Enrolled: succeeds without a request, even when the code is gone.
	if err := os.Remove(code); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil || calls.Load() != 1 {
		t.Fatalf("second run: %v, %d calls", err, calls.Load())
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the state file changed")
	}

	// A damaged state file is an error: no code is spent, nothing replaced.
	if err := os.WriteFile(path, []byte(`{"connector_id":"conn_new"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(code, []byte(enrollCode), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil || calls.Load() != 1 {
		t.Fatalf("damaged state: err = %v, %d calls", err, calls.Load())
	}
}

func TestAlreadyEnrolledWarnsAboutAnotherControlPlane(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := config.Save(path, &config.State{ConnectorID: "conn_1", TunnelToken: "FAKE-TRANSPORT-0001",
		AgentToken: "FAKE-AGENT-0001", ControlPlane: "https://cp.example"}); err != nil {
		t.Fatal(err)
	}
	for cp, warn := range map[string]bool{"https://cp.example/": false, "": false, "https://other.example": true} {
		var out bytes.Buffer
		done, err := alreadyEnrolled(path, cp, &out)
		if !done || err != nil {
			t.Fatalf("%q: %v %v", cp, done, err)
		}
		if got := strings.Contains(out.String(), "warning"); got != warn {
			t.Errorf("%q: output %q", cp, out.String())
		}
		assertNoSecrets(t, out.String())
	}
}
