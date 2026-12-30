package ldaptest

import (
	"encoding/binary"
	"strconv"
	"strings"
	"unicode/utf16"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// dropConnection makes modify close the connection without an answer.
const dropConnection = 0xffff

// ResetDN may replace passwords, like an account with the Reset Password
// right; ServiceDN may not.
const (
	ResetDN   = "CN=svc-reset,OU=Service,DC=corp,DC=example"
	ResetPass = "Reset-Fake-Pass-1"
)

// PasswordRules is what the server enforces for one entry's unicodePwd.
type PasswordRules struct {
	MinLength int
	// Used are earlier passwords (the history).
	Used []string
	// Denied: "User cannot change password".
	Denied bool
	// Locked answers every change like a locked account.
	Locked bool
	// Drop closes the connection instead of answering.
	Drop bool
}

// policyHintsOID is the control a reset must carry for the history to apply.
const policyHintsOID = "1.2.840.113556.1.4.2239"

func quoted(raw []byte) (string, bool) {
	if len(raw)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	s := string(utf16.Decode(u))
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	return s[1 : len(s)-1], true
}

// modify implements only unicodePwd, with Active Directory's rules: delete
// the old value and add the new one in one request (anyone, a change), or
// replace (ResetDN only, a reset). Diagnostics follow Active Directory's
// form.
func (s *Server) modify(p, op *ber.Packet, boundAs string) (uint16, string) {
	diag := func(code string) string {
		return code + ": SvcErr: DSID-031A12D2, problem 5003 (WILL_NOT_PERFORM), data 0\n"
	}
	if boundAs == "" {
		return ldap.LDAPResultInsufficientAccessRights, diag("00000005")
	}
	e := s.find(ber.DecodeString(op.Children[0].Data.Bytes()))
	if e == nil {
		return ldap.LDAPResultNoSuchObject, ""
	}
	var oldPw, newPw string
	var hasOld, replace bool
	for _, c := range op.Children[1].Children {
		kind, _ := c.Children[0].Value.(int64)
		attr := ber.DecodeString(c.Children[1].Children[0].Data.Bytes())
		vals := c.Children[1].Children[1].Children
		if !strings.EqualFold(attr, "unicodePwd") || len(vals) != 1 {
			return ldap.LDAPResultUnwillingToPerform, diag("00002077")
		}
		v, ok := quoted(vals[0].Data.Bytes())
		if !ok {
			return ldap.LDAPResultUnwillingToPerform, diag("0000001F")
		}
		switch kind {
		case ldap.DeleteAttribute:
			oldPw, hasOld = v, true
		case ldap.AddAttribute:
			newPw = v
		case ldap.ReplaceAttribute:
			newPw, replace = v, true
		}
	}
	hints := false
	if len(p.Children) > 2 {
		for _, c := range p.Children[2].Children {
			if ber.DecodeString(c.Children[0].Data.Bytes()) == policyHintsOID {
				hints = true
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := e.Changes
	switch {
	case r.Drop:
		return dropConnection, ""
	case replace && !strings.EqualFold(boundAs, ResetDN), !replace && r.Denied, !replace && !hasOld:
		return ldap.LDAPResultInsufficientAccessRights, "00000005: SecErr: DSID-031A11EF, problem 4003 (INSUFF_ACCESS_RIGHTS), data 0\n"
	case r.Locked:
		return ldap.LDAPResultConstraintViolation, diag("00000775")
	case !replace && oldPw != e.Password:
		return ldap.LDAPResultConstraintViolation, "00000056: AtrErr: DSID-03191083, #1:\n\t0: 00000056: DSID-03191083, problem 1005 (CONSTRAINT_ATT_TYPE), data 0, Att 9005a (unicodePwd)\n"
	}
	used := newPw == e.Password
	for _, u := range r.Used {
		used = used || u == newPw
	}
	if len([]rune(newPw)) < r.MinLength || used && (!replace || hints) {
		return ldap.LDAPResultConstraintViolation, "0000052D: AtrErr: DSID-03191083, #1:\n\t0: 0000052D: DSID-03191083, problem 1005 (CONSTRAINT_ATT_TYPE), data 0, Att 9005a (unicodePwd)\n"
	}
	e.Password, e.BindCode, e.BindDiag = newPw, 0, ""
	s.usn++
	e.Attrs["uSNChanged"] = b(strconv.Itoa(s.usn))
	return 0, ""
}

// PasswordOf returns the entry's password, for tests.
func (s *Server) PasswordOf(dn string) string {
	e := s.find(dn)
	if e == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return e.Password
}

// SetPasswordRules sets the rules of the entry dn.
func (s *Server) SetPasswordRules(dn string, r PasswordRules) {
	if e := s.find(dn); e != nil {
		s.mu.Lock()
		e.Changes = r
		s.mu.Unlock()
	}
}

// Remove deletes the entry dn.
func (s *Server) Remove(dn string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, e := range s.entries {
		if strings.EqualFold(e.DN, dn) {
			s.entries = append(s.entries[:i:i], s.entries[i+1:]...)
			s.usn++
			return
		}
	}
}

// NewUser is a fixture user (enabled) for tests that add their own.
func NewUser(dn, sam string, n uint32) *Entry {
	e := user(dn, sam, 0, 100000+n)
	id := GUID(0xe0)
	binary.BigEndian.PutUint32(id[12:], n)
	e.Attrs["objectGUID"] = [][]byte{id}
	e.Attrs["userAccountControl"] = b("512")
	return e
}
