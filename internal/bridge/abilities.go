package bridge

import (
	"context"
	"slices"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldapconn"
)

// Abilities are what this bridge can do beyond the first four routes, as
// GET /v1/health lists them. The Worker uses a route only when its ability
// is listed; a bridge without the member has none of them.
const (
	// AbilityPasswordChange: POST /v1/change-password.
	AbilityPasswordChange = "password_change"
	// AbilityPasswordReset: POST /v1/reset-password.
	AbilityPasswordReset = "password_reset"
	// AbilityDirectorySync: POST /v1/directory-changes.
	AbilityDirectorySync = "directory_sync"
	// AbilityTokenGroups: "nested" groups come from tokenGroups
	// (nested_groups_method).
	AbilityTokenGroups = "token_groups"
)

// abilities lists what the configuration and the directory allow, sorted.
// All of them need Active Directory; password writes also need LDAPS.
func (s *Server) abilities(ctx context.Context) []string {
	out := []string{}
	r, ok := s.dir.(rootDSEReader)
	if !ok || s.cred == nil {
		return out
	}
	ri, err := s.rootInfo(ctx, r.RootDSE)
	if err != nil || ri.kind != KindActiveDirectory {
		return out
	}
	out = append(out, AbilityDirectorySync)
	if s.keys != nil && s.cfg.LDAP.tlsMode == ldapconn.ModeLDAPS {
		if len(s.cfg.LoginAttributes) > 0 {
			out = append(out, AbilityPasswordChange)
		}
		if s.reset != nil {
			out = append(out, AbilityPasswordReset)
		}
	}
	if s.cfg.NestedGroupsMethod == NestedTokenGroups {
		out = append(out, AbilityTokenGroups)
	}
	slices.Sort(out)
	return out
}
