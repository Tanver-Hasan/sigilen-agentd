package main

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/netauth/ifkey"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/status"
)

// interfaceKeys is the one key ring that signs the requests of every network
// login interface of a running agent (RADIUS, LDAP) to the tenant.
type interfaceKeys struct {
	ring *ifkey.Ring
	reg  *status.Registry
	// confirmed is called after each heartbeat whose keys the control plane
	// accepted: an interface then asks for its first list, which the tenant
	// refuses until it knows the key.
	confirmed []func()
}

// openInterfaceKeys loads the key, which lives beside the state file:
// created on first use, refused (never repaired) when not owner-only.
func openInterfaceKeys(stateDir string, reg *status.Registry) (*interfaceKeys, error) {
	ring, err := ifkey.LoadOrCreate(filepath.Join(stateDir, ifkey.FileName), ifkey.Options{})
	if err != nil {
		return nil, fmt.Errorf("network login interface key: %w", err)
	}
	k := &interfaceKeys{ring: ring, reg: reg}
	k.report()
	return k, nil
}

func (k *interfaceKeys) report() {
	keys := k.ring.Keys()
	prevKID := ""
	var prevNotAfter *time.Time
	if len(keys) > 1 {
		prevKID, prevNotAfter = keys[1].KID, keys[1].NotAfter
	}
	k.reg.InterfaceKey(keys[0].KID, keys[0].CreatedAt, prevKID, prevNotAfter, k.ring.SigningKID())
}

// heartbeatKeys re-reads the key file, so that a rotation is published
// within one heartbeat, and returns the heartbeat's interface_keys.
func (k *interfaceKeys) heartbeatKeys() []heartbeat.InterfaceKey {
	if err := k.ring.Refresh(); err != nil {
		slog.Error("network login interface key refresh failed", "event", "agentd_interface_key_refresh_failed", "error_kind", "key_file")
	}
	k.report()
	return heartbeatInterfaceKeys(k.ring.Keys())
}

// hook is the heartbeat's interface_keys hook, like responseKeysHook.
func (k *interfaceKeys) hook() func(kids []string, result string) {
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
		before := k.ring.SigningKID()
		k.ring.Confirm(kids)
		k.report()
		if after := k.ring.SigningKID(); after != before {
			slog.Info("network login requests are now signed with a key the control plane confirmed", "event", "agentd_interface_key_confirmed", "kid", after)
		}
		for _, f := range k.confirmed {
			f()
		}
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
