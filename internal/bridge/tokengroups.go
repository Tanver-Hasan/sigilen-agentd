package bridge

import (
	"context"
	"strings"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldapconn"
)

// sidBatch is how many security ids one search resolves.
const sidBatch = 50

// tokenGroups returns the groups under the base DN whose SID is in the
// user's tokenGroups: one base read of the user, then one indexed search
// for each sidBatch SIDs, never more than limit groups. A SID with no group
// under the base DN (built-in groups, other domains) is left out.
func (s *Server) tokenGroups(ctx context.Context, sess ldapconn.Session, dn string, limit int) ([]ldapconn.Entry, bool, error) {
	// tokenGroups is constructed: it is returned only by a base search that
	// names it.
	e, err := readEntry(ctx, sess, dn, []string{"tokenGroups"})
	if err != nil {
		return nil, false, err
	}
	sids, more, err := s.allValues(ctx, sess, dn, e, "tokenGroups", HardMaxNestedGroupLimit)
	if err != nil {
		return nil, false, err
	}
	var out []ldapconn.Entry
	for start := 0; start < len(sids); start += sidBatch {
		var b strings.Builder
		b.WriteString("(&(objectClass=group)(|")
		for _, sid := range sids[start:min(start+sidBatch, len(sids))] {
			b.WriteString("(objectSid=" + escapeBytes(sid) + ")")
		}
		b.WriteString("))")
		found, _, err := sess.SearchAll(ctx, s.groupRequest(b.String()), sidBatch)
		if err != nil {
			return nil, false, err
		}
		if out = append(out, found...); len(out) > limit {
			return out[:limit], true, nil
		}
	}
	return out, more, nil
}
