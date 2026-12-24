// Package dn is the one place that reads and writes distinguished names for
// the LDAP interface. It parses RFC 4514 strings and matches them with the
// fixed layout of an application's tree:
//
//	<base>                       the application, ou=<name>,dc=...
//	cn=service,<base>            its service account
//	ou=people,<base>             container
//	uid=<uid>,ou=people,<base>   a person
//	ou=groups,<base>             container
//	cn=<cn>,ou=groups,<base>     a group
//
// Sigilen gets a typed reference (Ref) and never a DN, so there is no second
// parser that could read one differently. More than one attribute in an RDN,
// an OID as attribute type, a #hex value, an empty value and the obsolete
// forms of RFC 2253 (quotes, semicolons) are refused.
//
// Standard library only.
package dn

import (
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// MaxValue is the most bytes a value may have after unescaping.
	MaxValue = 256
	maxDN    = 4096
)

// ErrMalformed is a string that is not a DN this package accepts.
var ErrMalformed = errors.New("dn: malformed")

// rdn is one attribute and value; typ is in lower case.
type rdn struct{ typ, value string }

// DN is a parsed name, the entry's own RDN first.
type DN []rdn

// Root reports whether the name is empty (the root DSE).
func (d DN) Root() bool { return len(d) == 0 }

// Parse reads an RFC 4514 string.
func Parse(s string) (DN, error) {
	if len(s) > maxDN || !utf8.ValidString(s) {
		return nil, ErrMalformed
	}
	if strings.Trim(s, " ") == "" {
		return nil, nil
	}
	var out DN
	for {
		r, rest, more, err := parseRDN(s)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
		if !more {
			return out, nil
		}
		s = rest
	}
}

// parseRDN reads up to the next comma that is not escaped. more is false
// when there was none.
func parseRDN(s string) (r rdn, rest string, more bool, err error) {
	typ, s, ok := strings.Cut(s, "=")
	r.typ = strings.ToLower(strings.Trim(typ, " "))
	if !ok || !keyword(r.typ) {
		return r, "", false, ErrMalformed
	}
	s = strings.TrimLeft(s, " ")
	if strings.HasPrefix(s, "#") {
		return r, "", false, ErrMalformed
	}
	var value []byte
	keep := 0 // the value's length up to its last byte that is not an unescaped space
	i := 0
scan:
	for ; i < len(s); i++ {
		c := s[i]
		switch c {
		case ',':
			more = true
			break scan
		case '\\':
			b, n := unescape(s[i+1:])
			if n == 0 {
				return r, "", false, ErrMalformed
			}
			value = append(value, b)
			keep = len(value)
			i += n
			continue
		case '+', '"', ';', '<', '>':
			return r, "", false, ErrMalformed
		}
		value = append(value, c)
		if c != ' ' {
			keep = len(value)
		}
	}
	r.value = string(value[:keep])
	if !ValidValue(r.value) {
		return r, "", false, ErrMalformed
	}
	if more {
		rest = s[i+1:]
	}
	return r, rest, more, nil
}

// unescape reads what follows a backslash: one special character or two hex
// digits. n is how many bytes it took, 0 when neither is there.
func unescape(s string) (b byte, n int) {
	if s == "" {
		return 0, 0
	}
	if strings.IndexByte(` "#+,;<=>\`, s[0]) >= 0 {
		return s[0], 1
	}
	if len(s) < 2 {
		return 0, 0
	}
	hi, ok1 := hexDigit(s[0])
	lo, ok2 := hexDigit(s[1])
	if !ok1 || !ok2 {
		return 0, 0
	}
	return hi<<4 | lo, 2
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// keyword reports whether s (lower case) is an attribute's short name.
func keyword(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (i == 0 || (c < '0' || c > '9') && c != '-') {
			return false
		}
	}
	return s != ""
}

// ValidValue reports whether s can be a name here: 1 to MaxValue bytes of
// UTF-8 without a character below U+0020.
func ValidValue(s string) bool {
	return s != "" && len(s) <= MaxValue && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 })
}

// Kind is what a DN names in an application's tree.
type Kind int

// The kinds. None is a DN outside the tree.
const (
	None Kind = iota
	Root
	App
	People
	Groups
	Service
	User
	Group
)

// Ref is a typed reference. Name is the uid of a User or the cn of a Group,
// as written, unescaped.
type Ref struct {
	Kind Kind
	Name string
}

// Base is the DN of one application.
type Base struct {
	text string
	rdns DN
}

var basePattern = regexp.MustCompile(`^ou=[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?(,dc=[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){1,6}$`)

// ParseBase reads an application's base DN, which has one fixed form
// without escapes.
func ParseBase(s string) (Base, error) {
	if !basePattern.MatchString(s) {
		return Base{}, ErrMalformed
	}
	rdns, err := Parse(s)
	return Base{s, rdns}, err
}

// String returns the base DN.
func (b Base) String() string { return b.text }

// OU returns the application's short name.
func (b Base) OU() string { return b.rdns[0].value }

// Ref says what d names in the application's tree. Types and fixed names
// match in any letter case.
func (b Base) Ref(d DN) Ref {
	if d.Root() {
		return Ref{Kind: Root}
	}
	above := len(d) - len(b.rdns)
	if len(b.rdns) == 0 || above < 0 || above > 2 {
		return Ref{}
	}
	for i, r := range b.rdns {
		if !d[above+i].is(r.typ, r.value) {
			return Ref{}
		}
	}
	switch above {
	case 0:
		return Ref{Kind: App}
	case 1:
		switch {
		case d[0].is("ou", "people"):
			return Ref{Kind: People}
		case d[0].is("ou", "groups"):
			return Ref{Kind: Groups}
		case d[0].is("cn", "service"):
			return Ref{Kind: Service}
		}
	case 2:
		switch {
		case d[0].typ == "uid" && d[1].is("ou", "people"):
			return Ref{User, d[0].value}
		case d[0].typ == "cn" && d[1].is("ou", "groups"):
			return Ref{Group, d[0].value}
		}
	}
	return Ref{}
}

func (r rdn) is(typ, value string) bool { return r.typ == typ && strings.EqualFold(r.value, value) }

// Render writes the DN of r, "" for Root and None.
func (b Base) Render(r Ref) string {
	switch r.Kind {
	case App:
		return b.text
	case People:
		return "ou=people," + b.text
	case Groups:
		return "ou=groups," + b.text
	case Service:
		return "cn=service," + b.text
	case User:
		return "uid=" + escape(r.Name) + ",ou=people," + b.text
	case Group:
		return "cn=" + escape(r.Name) + ",ou=groups," + b.text
	}
	return ""
}

func escape(s string) string {
	var out strings.Builder
	for i := range len(s) {
		c := s[i]
		if strings.IndexByte(`"+,;<>\`, c) >= 0 || c == '#' && i == 0 || c == ' ' && (i == 0 || i == len(s)-1) {
			out.WriteByte('\\')
		}
		out.WriteByte(c)
	}
	return out.String()
}
