package doctor

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/netauthtest"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/radius"
)

func TestRadiusChecks(t *testing.T) {
	tenant := netauthtest.New(t, "conn_1")
	https := httptest.NewTLSServer(tenant)
	defer https.Close()
	dir := t.TempDir()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := int(netip.MustParseAddrPort(conn.LocalAddr().String()).Port())
	run := func(change map[string]any, connector string) map[string]string {
		t.Helper()
		cfg := map[string]any{"bind_address": "127.0.0.1", "port": port, "issuer": https.URL, "connector_id": "conn_1"}
		for k, v := range change {
			cfg[k] = v
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "radius.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, r := range radiusChecks(context.Background(), Options{RadiusConfig: path, StateDir: dir, ConnectorID: connector, HTTPClient: https.Client()}) {
			got[r.Name] = r.Status
			if (r.Status == StatusFail || r.Status == StatusWarn) && r.Hint == "" {
				t.Errorf("%s has no hint", r.Name)
			}
		}
		return got
	}
	expect := func(what string, got map[string]string, want map[string]string) {
		t.Helper()
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s is %q, want %q", what, k, got[k], v)
			}
		}
	}
	expect("port in use by another program, no secrets", run(nil, "conn_1"),
		map[string]string{"radius_config": StatusOK, "radius_bind": StatusFail, "radius_clients": StatusWarn, "radius_tenant": StatusOK})
	_ = conn.Close()
	if _, err := radius.OpenSecrets(dir).Add("dev-1", false); err != nil {
		t.Fatal(err)
	}
	expect("ready", run(nil, "conn_1"),
		map[string]string{"radius_config": StatusOK, "radius_bind": StatusOK, "radius_clients": StatusOK, "radius_tenant": StatusOK, "file_access:radius-client:dev-1": StatusOK})
	expect("address of another host", run(map[string]any{"bind_address": "192.0.2.1"}, "conn_1"), map[string]string{"radius_bind": StatusFail})
	expect("other connector", run(nil, "conn_2"),
		map[string]string{"radius_config": StatusFail, "radius_bind": StatusSkipped, "radius_clients": StatusSkipped, "radius_tenant": StatusSkipped})
	expect("all interfaces", run(map[string]any{"bind_address": "0.0.0.0", "allow_all_interfaces": true}, "conn_1"), map[string]string{"radius_config": StatusWarn})
	expect("tenant unreachable", run(map[string]any{"issuer": "https://127.0.0.1:1"}, "conn_1"), map[string]string{"radius_tenant": StatusFail})
}
