package heartbeat

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// The interface_keys member, its bound and its answer (network login wire
// format 1.0, section 1).
func TestInterfaceKeys(t *testing.T) {
	cp := newControlPlane(t)
	s, _ := newSender(cp.srv.URL)
	type call struct {
		kids   string
		result string
	}
	var calls []call
	s.SetInterfaceKeysHook(func(kids []string, result string) { calls = append(calls, call{strings.Join(kids, ","), result}) })
	s.SetResponseKeysHook(func([]string, string) { t.Error("the bridge's hook was called for interface keys") })
	key := func(kid string) InterfaceKey {
		return InterfaceKey{KID: kid, JWK: InterfaceJWK{Kty: "EC", Crv: "P-256", X: "x-" + kid, Y: "y-" + kid}, CreatedAt: "2026-12-23T10:00:00Z"}
	}
	keys := []InterfaceKey{key("new"), key("old"), key("extra")}
	for _, c := range []struct{ reply, want string }{
		{`{"ok":true,"interface_keys":"stored"}`, KeysResultStored},
		{`{"ok":true,"interface_keys":"unchanged"}`, KeysResultUnchanged},
		{`{"ok":true,"interface_keys":"rejected"}`, KeysResultRejected},
		{`{"ok":true,"interface_keys":"absent"}`, KeysResultAbsent},
		{`{"ok":true,"interface_keys":"cleared"}`, KeysResultCleared},
		{`{"ok":true,"interface_keys":"Stored","bridge_response_keys":"stored"}`, KeysResultUnknown},
		{`{"ok":true,"bridge_response_keys":"stored"}`, KeysResultUnknown},
		{``, KeysResultUnknown},
	} {
		calls = nil
		cp.set(http.StatusOK, c.reply, "")
		s.send(context.Background(), Payload{InterfaceKeys: keys})
		if len(calls) != 1 || calls[0] != (call{"new,old", c.want}) {
			t.Fatalf("reply %s: calls = %+v", c.reply, calls)
		}
	}
	calls = nil
	cp.set(http.StatusUnauthorized, `{"interface_keys":"stored"}`, "")
	s.send(context.Background(), Payload{InterfaceKeys: keys})
	cp.set(http.StatusOK, `{"interface_keys":"cleared"}`, "")
	s.send(context.Background(), Payload{})
	if len(calls) != 0 {
		t.Fatalf("hook called without keys or for a failed heartbeat: %+v", calls)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	want := `{"version":"1.4.0","interface_keys":[` +
		`{"kid":"new","jwk":{"kty":"EC","crv":"P-256","x":"x-new","y":"y-new"},"created_at":"2026-12-23T10:00:00Z"},` +
		`{"kid":"old","jwk":{"kty":"EC","crv":"P-256","x":"x-old","y":"y-old"},"created_at":"2026-12-23T10:00:00Z"}]}`
	if string(cp.bodies[0]) != want {
		t.Fatalf("body = %s", cp.bodies[0])
	}
	if last := string(cp.bodies[len(cp.bodies)-1]); strings.Contains(last, "interface_keys") {
		t.Fatalf("interface_keys sent without keys: %s", last)
	}
}
