package ldapconn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
)

// controlPolicyHints is LDAP_SERVER_POLICY_HINTS_OID ([MS-ADTS]
// 3.1.1.3.4.1.27): a password set with it obeys the password history and
// minimum age too, which a plain administrative reset skips.
const controlPolicyHints = "1.2.840.113556.1.4.2239"

// policyHintsValue is PolicyHintsRequestValue ::= SEQUENCE { Flags INTEGER }
// with Flags 1.
const policyHintsValue = "\x30\x03\x02\x01\x01"

// ErrPasswordNeedsLDAPS: a password is written only over LDAPS.
var ErrPasswordNeedsLDAPS = errors.New("ldapconn: password operations need ldaps")

// ErrOutcomeUnknown: the connection failed after the write was sent, so the
// password may or may not have changed. Never retried.
var ErrOutcomeUnknown = errors.New("ldapconn: password write outcome unknown")

// ModifyError is a password write the directory refused. Diagnostic follows
// the rule of BindError.Diagnostic: never logged, never returned.
type ModifyError struct {
	Code       uint16
	Diagnostic string
}

func (e *ModifyError) Error() string {
	return fmt.Sprintf("ldapconn: password write refused (result %d)", e.Code)
}

// PasswordSession is a Session that can write Active Directory passwords.
type PasswordSession interface {
	Session
	// ChangePassword is the user's own change ([MS-ADTS] 3.1.1.3.1.5): one
	// modify that deletes the old unicodePwd value and adds the new one. The
	// directory checks the old password and its whole password policy; the
	// bound account needs no right over the user.
	ChangePassword(ctx context.Context, dn string, oldPassword, newPassword []byte) error
	// ResetPassword replaces unicodePwd with the policy hints control,
	// marked critical: a directory that cannot enforce the password history
	// refuses the write. The bound account needs the Reset Password right.
	ResetPassword(ctx context.Context, dn string, newPassword []byte) error
}

var _ PasswordSession = (*session)(nil)

// encodePassword is the unicodePwd form: the password in double quotes, in
// UTF-16LE. The strings go-ldap needs cannot be overwritten; they become
// unreachable when the call returns (as in BindUser).
func encodePassword(p []byte) string {
	units := utf16.Encode([]rune(`"` + string(p) + `"`))
	b := make([]byte, 0, len(units)*2)
	for _, u := range units {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	out := string(b)
	clear(b)
	clear(units)
	return out
}

func (s *session) ChangePassword(ctx context.Context, dn string, oldPassword, newPassword []byte) error {
	if dn == "" || len(oldPassword) == 0 || len(newPassword) == 0 {
		return ErrEmptyCredentials
	}
	req := ldap.NewModifyRequest(dn, nil)
	req.Delete("unicodePwd", []string{encodePassword(oldPassword)})
	req.Add("unicodePwd", []string{encodePassword(newPassword)})
	return s.writePassword(ctx, req)
}

func (s *session) ResetPassword(ctx context.Context, dn string, newPassword []byte) error {
	if dn == "" || len(newPassword) == 0 {
		return ErrEmptyCredentials
	}
	req := ldap.NewModifyRequest(dn, []ldap.Control{ldap.NewControlString(controlPolicyHints, true, policyHintsValue)})
	req.Replace("unicodePwd", []string{encodePassword(newPassword)})
	return s.writePassword(ctx, req)
}

func (s *session) writePassword(ctx context.Context, req *ldap.ModifyRequest) error {
	if s.c.cfg.Mode != ModeLDAPS {
		return ErrPasswordNeedsLDAPS
	}
	ctx, cancel := context.WithTimeout(ctx, s.c.cfg.OperationTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = s.conn.Close() })
	defer stop()
	err := s.conn.Modify(req)
	if err == nil {
		return nil
	}
	var le *ldap.Error
	if errors.As(err, &le) && le.ResultCode < ldap.ErrorNetwork {
		diag := ""
		if le.Err != nil {
			diag = le.Err.Error()
		}
		return &ModifyError{Code: le.ResultCode, Diagnostic: diag}
	}
	return ErrOutcomeUnknown
}
