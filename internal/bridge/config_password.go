package bridge

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldapconn"
)

// Values of nested_groups_method: how "nested" groups are found on Active
// Directory.
const (
	// NestedInChain (default): one LDAP_MATCHING_RULE_IN_CHAIN search. It
	// finds every kind of group and gets slow in a large directory.
	NestedInChain = "in_chain"
	// NestedTokenGroups: the user's tokenGroups, computed by the domain
	// controller. Fast at any size; security groups only, and it follows the
	// nesting of the primary group.
	NestedTokenGroups = "token_groups"
)

// PasswordResetConfig turns on POST /v1/reset-password. The account is a
// separate one with the Reset Password right over the people who may use
// self-service reset and nothing else; it is never ldap.bind_dn, so that
// sign-in never runs with that right. Not set (the default): the route
// answers 503 not_configured and the ability is not listed.
type PasswordResetConfig struct {
	BindDN           string `json:"bind_dn"`
	BindPasswordFile string `json:"bind_password_file"`
	BindPasswordEnv  string `json:"bind_password_env"`

	bindPassword string
}

func (c *Config) validateWorkforce(secrets bool) error {
	switch c.NestedGroupsMethod {
	case "":
		c.NestedGroupsMethod = NestedInChain
	case NestedInChain, NestedTokenGroups:
	default:
		return fmt.Errorf("nested_groups_method must be %q or %q", NestedInChain, NestedTokenGroups)
	}
	p := c.PasswordReset
	if p == nil {
		return nil
	}
	if c.LDAP.tlsMode != ldapconn.ModeLDAPS {
		return errors.New("password_reset needs ldap.url to use ldaps://")
	}
	dn, err := ldap.ParseDN(p.BindDN)
	if err != nil || strings.TrimSpace(p.BindDN) == "" {
		return errors.New("password_reset.bind_dn is not a valid DN")
	}
	if svc, err := ldap.ParseDN(c.LDAP.BindDN); err == nil && svc.EqualFold(dn) {
		return errors.New("password_reset.bind_dn must be another account than ldap.bind_dn")
	}
	src := LDAPConfig{BindPasswordFile: p.BindPasswordFile, BindPasswordEnv: p.BindPasswordEnv}
	if !secrets {
		err = src.checkPasswordSource()
	} else {
		p.bindPassword, err = src.loadPassword()
	}
	if err != nil {
		return fmt.Errorf("password_reset: %w", err)
	}
	return nil
}

// resetDirectoryConfig is DirectoryConfig with the reset account.
func (c *Config) resetDirectoryConfig(log *slog.Logger) ldapconn.Config {
	d := c.DirectoryConfig(log)
	d.BindDN, d.BindPassword = c.PasswordReset.BindDN, c.PasswordReset.bindPassword
	return d
}
