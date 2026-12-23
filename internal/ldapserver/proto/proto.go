// Package proto reads LDAP requests and writes LDAP responses (RFC 4511),
// for the subset that the LDAP interface answers. Requests are decoded into
// fixed structs under hard limits; nothing generic is built.
//
// Three outcomes of reading a request are kept apart:
//
//   - an error: the bytes are not a message this package accepts. The caller
//     answers with a Notice of Disconnection and closes (RFC 4511 section
//     4.1.1).
//   - a well-formed request with something this server does not do, or that
//     is over a limit: Search.Unsupported or an unknown critical control.
//     The caller refuses the one request.
//   - a request to answer.
//
// Slices in a request share the message's memory, so the caller can wipe a
// password by clearing the message.
//
// Standard library and package ber only.
package proto

import (
	"errors"
	"io"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/ber"
)

// Limits on a request.
const (
	// MaxMessage is the most bytes of one request, header included.
	MaxMessage = 64 << 10
	// MaxDepth is the most levels of constructed elements in a message, the
	// message itself included.
	MaxDepth = 12
	// MaxFilterNodes and MaxFilterDepth bound a filter, MaxFilterItems the
	// members of one AND or OR, MaxFilterValue one value.
	MaxFilterNodes = 32
	MaxFilterDepth = 6
	MaxFilterItems = 16
	MaxFilterValue = 256
	// MaxAttributes and MaxAttributeName bound the requested attributes.
	MaxAttributes    = 32
	MaxAttributeName = 64

	maxControls     = 4
	maxControlValue = 1 << 10
	maxOID          = 128
)

// ErrMalformed is a message that cannot be read.
var ErrMalformed = errors.New("proto: malformed LDAP message")

// Op is a request's operation.
type Op int

// The operations.
const (
	OpBind Op = iota + 1
	OpUnbind
	OpSearch
	OpModify
	OpAdd
	OpDelete
	OpModifyDN
	OpCompare
	OpAbandon
	OpExtended
)

type opTags struct {
	request  ber.Tag
	response ber.Tag // 0: the operation has no response
}

// Protocol operation tags, RFC 4511 section 4.2 onwards. A search's response
// here is SearchResultDone.
var ops = map[Op]opTags{
	OpBind:     {0x60, 0x61},
	OpUnbind:   {0x42, 0},
	OpSearch:   {0x63, 0x65},
	OpModify:   {0x66, 0x67},
	OpAdd:      {0x68, 0x69},
	OpDelete:   {0x4a, 0x6b},
	OpModifyDN: {0x6c, 0x6d},
	OpCompare:  {0x6e, 0x6f},
	OpAbandon:  {0x50, 0},
	OpExtended: {0x77, tagExtendedResponse},
}

const (
	tagSearchEntry      ber.Tag = 0x64
	tagExtendedResponse ber.Tag = 0x78
	tagControls         ber.Tag = 0xa0
	tagResponseName     ber.Tag = 0x8a
	tagResponseValue    ber.Tag = 0x8b
)

// Object identifiers.
const (
	OIDPagedResults        = "1.2.840.113556.1.4.319"
	OIDWhoAmI              = "1.3.6.1.4.1.4203.1.11.3"
	OIDPasswordModify      = "1.3.6.1.4.1.4203.1.11.1"
	OIDStartTLS            = "1.3.6.1.4.1.1466.20037"
	oidNoticeDisconnection = "1.3.6.1.4.1.1466.20036"
)

// Message is one request.
type Message struct {
	ID int32
	Op Op
	// Bind, Search and Extended are set for their operation only.
	Bind     *Bind
	Search   *Search
	Extended *Extended
	// Paged is the paged results control, nil without one.
	Paged *Paged
	// UnknownCritical says that a control this server does not know was
	// marked critical, Critical that any control was.
	UnknownCritical bool
	Critical        bool
}

// Bind is a bind request.
type Bind struct {
	Version int32
	Name    []byte
	// Simple is false for SASL and every other method.
	Simple   bool
	Password []byte
}

// Extended is an extended request.
type Extended struct {
	OID      string
	HasValue bool
}

// Paged is the request form of the paged results control (RFC 2696).
type Paged struct {
	Size   int32
	Cookie []byte
}

// ReadMessage reads one request from r. begun is called once its first byte
// is there. The caller clears raw, which holds all of the request, when it is
// done. An error is ErrMalformed, or r's own (io.EOF between messages).
func ReadMessage(r io.Reader, begun func()) (m *Message, raw []byte, err error) {
	raw, err = ber.ReadElement(r, ber.Sequence, MaxMessage, begun)
	if errors.Is(err, ber.ErrMalformed) || errors.Is(err, ber.ErrTooLarge) {
		return nil, nil, ErrMalformed
	}
	if err != nil {
		return nil, nil, err
	}
	if m, err = decode(raw); err != nil {
		clear(raw)
		return nil, nil, ErrMalformed
	}
	return m, raw, nil
}

// decode reads the content of an LDAPMessage.
func decode(content []byte) (*Message, error) {
	// The message is the first level.
	if err := ber.Check(content, MaxDepth); err != nil {
		return nil, err
	}
	r := ber.NewReader(content)
	m := &Message{}
	var err error
	if m.ID, err = r.Int(ber.Integer); err != nil || m.ID == 0 {
		return nil, ErrMalformed
	}
	tag, body, err := r.Next()
	if err != nil {
		return nil, err
	}
	for op, t := range ops {
		if t.request == tag {
			m.Op = op
		}
	}
	switch m.Op {
	case OpBind:
		m.Bind, err = decodeBind(body)
	case OpSearch:
		m.Search, err = decodeSearch(body)
	case OpExtended:
		m.Extended, err = decodeExtended(body)
	case OpUnbind:
		if len(body) != 0 {
			err = ErrMalformed
		}
	case 0:
		err = ErrMalformed
	}
	if err != nil {
		return nil, err
	}
	if !r.Empty() {
		controls, err := r.Expect(tagControls)
		if err != nil || !r.Empty() {
			return nil, ErrMalformed
		}
		if err := m.decodeControls(controls); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func decodeBind(body []byte) (*Bind, error) {
	r := ber.NewReader(body)
	b := &Bind{}
	var err error
	if b.Version, err = r.Int(ber.Integer); err != nil {
		return nil, err
	}
	if b.Name, err = r.Expect(ber.OctetString); err != nil {
		return nil, err
	}
	tag, credentials, err := r.Next()
	// simple [0] is a primitive value and sasl [3] a constructed one.
	if err != nil || tag&0xc0 != 0x80 || tag == 0xa0 || tag == 0x83 || !r.Empty() {
		return nil, ErrMalformed
	}
	if tag == 0x80 {
		b.Simple, b.Password = true, credentials
	}
	return b, nil
}

func decodeExtended(body []byte) (*Extended, error) {
	r := ber.NewReader(body)
	name, err := r.Expect(0x80)
	if err != nil || len(name) == 0 || len(name) > maxOID {
		return nil, ErrMalformed
	}
	e := &Extended{OID: string(name)}
	if !r.Empty() {
		if _, err := r.Expect(0x81); err != nil || !r.Empty() {
			return nil, ErrMalformed
		}
		e.HasValue = true
	}
	return e, nil
}

func (m *Message) decodeControls(content []byte) error {
	r := ber.NewReader(content)
	for n := 0; !r.Empty(); n++ {
		item, err := r.Expect(ber.Sequence)
		if err != nil || n == maxControls {
			return ErrMalformed
		}
		c := ber.NewReader(item)
		oid, err := c.Expect(ber.OctetString)
		if err != nil || len(oid) == 0 || len(oid) > maxOID {
			return ErrMalformed
		}
		critical := false
		if c.Peek() == ber.Boolean {
			if critical, err = c.Bool(); err != nil {
				return err
			}
		}
		var value []byte
		if !c.Empty() {
			if value, err = c.Expect(ber.OctetString); err != nil || len(value) > maxControlValue || !c.Empty() {
				return ErrMalformed
			}
		}
		m.Critical = m.Critical || critical
		if string(oid) != OIDPagedResults {
			m.UnknownCritical = m.UnknownCritical || critical
			continue
		}
		if m.Paged != nil {
			return ErrMalformed
		}
		if m.Paged, err = decodePaged(value); err != nil {
			return err
		}
	}
	return nil
}

func decodePaged(value []byte) (*Paged, error) {
	if err := ber.Check(value, 1+1); err != nil {
		return nil, err
	}
	outer := ber.NewReader(value)
	content, err := outer.Expect(ber.Sequence)
	if err != nil || !outer.Empty() {
		return nil, ErrMalformed
	}
	r := ber.NewReader(content)
	p := &Paged{}
	if p.Size, err = r.Int(ber.Integer); err != nil {
		return nil, err
	}
	if p.Cookie, err = r.Expect(ber.OctetString); err != nil || !r.Empty() {
		return nil, ErrMalformed
	}
	return p, nil
}
