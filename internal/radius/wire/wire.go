// Package wire reads and writes RADIUS packets (RFC 2865) for the agent's
// RADIUS interface, with the standard library only.
//
// # MD5 exception
//
// This is the only package in the repository that may use MD5 or HMAC-MD5.
// The owner approved it on 23 December 2026 for the three places where the
// RADIUS protocol itself requires them, and for nothing else:
//
//   - the Response Authenticator (RFC 2865 section 3);
//   - User-Password hiding (RFC 2865 section 5.2);
//   - the Message-Authenticator attribute (RFC 3579 section 3.2).
//
// TestMD5StaysInThisPackage fails if any other package imports crypto/md5.
// Neither MD5 nor a RADIUS shared secret protects anything on the way to
// Sigilen: that is HTTPS and ES256 signatures (package netauth).
//
// # What it does not do
//
// CHAP, MS-CHAP and EAP are recognised (Packet.Method) so that the server
// can refuse them; none of them is implemented.
package wire

import (
	"encoding/binary"
	"errors"
	"slices"
)

// Packet size limits (RFC 2865 section 3).
const (
	MinPacket = 20
	MaxPacket = 4096
	// MaxValue is the longest attribute value.
	MaxValue = 253
	// MaxPassword is the longest User-Password (RFC 2865 section 5.2).
	MaxPassword = 128
)

// Code is the packet type.
type Code byte

// Packet types used by the interface.
const (
	AccessRequest   Code = 1
	AccessAccept    Code = 2
	AccessReject    Code = 3
	AccessChallenge Code = 11
)

// AttrType is an attribute's type.
type AttrType byte

// Attribute types used by the interface.
const (
	UserName             AttrType = 1
	UserPassword         AttrType = 2
	CHAPPassword         AttrType = 3
	NASIPAddress         AttrType = 4
	NASPort              AttrType = 5
	ServiceType          AttrType = 6
	FilterID             AttrType = 11
	ReplyMessage         AttrType = 18
	State                AttrType = 24
	Class                AttrType = 25
	VendorSpecific       AttrType = 26
	SessionTimeout       AttrType = 27
	IdleTimeout          AttrType = 28
	CallingStationID     AttrType = 31
	NASIdentifier        AttrType = 32
	ProxyState           AttrType = 33
	TunnelType           AttrType = 64
	TunnelMediumType     AttrType = 65
	TunnelPassword       AttrType = 69
	EAPMessage           AttrType = 79
	MessageAuthenticator AttrType = 80
	TunnelPrivateGroupID AttrType = 81
)

// Errors. A caller drops the packet without an answer on any of them.
var (
	ErrMalformed = errors.New("radius: malformed packet")
	ErrTooLarge  = errors.New("radius: packet or attribute too large")
	ErrNeverSent = errors.New("radius: attribute is never sent")
)

// Attribute is one attribute. In a parsed packet Value points into the
// packet's own copy of the datagram.
type Attribute struct {
	Type  AttrType
	Value []byte
}

// Packet is one parsed packet.
type Packet struct {
	Code          Code
	Identifier    byte
	Authenticator [16]byte
	Attributes    []Attribute

	raw []byte // exactly Length octets, owned by the packet
}

// single lists the attributes that RFC 2865 section 5.44 and RFC 3579
// section 3.3 allow at most once and that this program reads. A packet that
// repeats one is ambiguous, so it is malformed.
var single = map[AttrType]bool{
	UserName: true, UserPassword: true, CHAPPassword: true, NASIPAddress: true, NASPort: true, State: true,
	SessionTimeout: true, CallingStationID: true, NASIdentifier: true, MessageAuthenticator: true,
}

// Parse reads one datagram. Octets past the packet's Length are padding and
// ignored; a datagram shorter than its Length is malformed (RFC 2865
// section 3). The packet keeps a copy, so the caller may reuse datagram.
func Parse(datagram []byte) (*Packet, error) {
	if len(datagram) < MinPacket {
		return nil, ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(datagram[2:4]))
	if n < MinPacket || n > MaxPacket || n > len(datagram) {
		return nil, ErrMalformed
	}
	p := &Packet{Code: Code(datagram[0]), Identifier: datagram[1], raw: append([]byte(nil), datagram[:n]...)}
	copy(p.Authenticator[:], p.raw[4:20])
	seen := map[AttrType]bool{}
	for rest := p.raw[MinPacket:]; len(rest) > 0; {
		if len(rest) < 2 || rest[1] < 2 || int(rest[1]) > len(rest) {
			return nil, ErrMalformed
		}
		a := Attribute{Type: AttrType(rest[0]), Value: rest[2:rest[1]:rest[1]]}
		if single[a.Type] {
			if seen[a.Type] {
				return nil, ErrMalformed
			}
			seen[a.Type] = true
		}
		p.Attributes = append(p.Attributes, a)
		rest = rest[rest[1]:]
	}
	return p, nil
}

// Get returns the first attribute of type t.
func (p *Packet) Get(t AttrType) ([]byte, bool) {
	for _, a := range p.Attributes {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

// All returns every value of type t, in order.
func (p *Packet) All(t AttrType) [][]byte {
	var out [][]byte
	for _, a := range p.Attributes {
		if a.Type == t {
			out = append(out, a.Value)
		}
	}
	return out
}

// Wipe zeroes the packet's copy of the datagram, which holds the hidden
// password. Every Value taken from the packet becomes zero with it.
func (p *Packet) Wipe() { clear(p.raw) }

// Method is how a request proves the user's identity.
type Method string

// Methods. Only PAP is supported.
const (
	MethodPAP    Method = "pap"
	MethodCHAP   Method = "chap"
	MethodMSCHAP Method = "mschap"
	MethodEAP    Method = "eap"
	MethodNone   Method = "none"
)

// Method returns the request's method. A request that carries CHAP-Password,
// EAP-Message or an MS-CHAP attribute is never PAP, even when it has a
// User-Password too.
func (p *Packet) Method() Method {
	pap := false
	for _, a := range p.Attributes {
		switch a.Type {
		case EAPMessage:
			return MethodEAP
		case CHAPPassword:
			return MethodCHAP
		case VendorSpecific:
			if msCHAP(a.Value) {
				return MethodMSCHAP
			}
		case UserPassword:
			pap = true
		}
	}
	if pap {
		return MethodPAP
	}
	return MethodNone
}

const vendorMicrosoft = 311

// msCHAP reports whether a Vendor-Specific value holds an MS-CHAP attribute
// (RFC 2548 section 2). Other Microsoft attributes, which some devices also
// send with PAP, do not count; a Microsoft value that cannot be read does.
func msCHAP(v []byte) bool {
	if len(v) < 4 || binary.BigEndian.Uint32(v) != vendorMicrosoft {
		return false
	}
	for rest := v[4:]; len(rest) > 0; {
		if len(rest) < 2 || rest[1] < 2 || int(rest[1]) > len(rest) {
			return true
		}
		switch rest[0] {
		case 1, 2, 3, 4, 5, 6, 10, 11, 25, 26, 27:
			return true
		}
		rest = rest[rest[1]:]
	}
	return false
}

// Uint32 returns the four-octet value of an integer attribute such as
// Session-Timeout.
func Uint32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// encode writes a packet whose first attribute is a zeroed
// Message-Authenticator (at offset macAt).
func encode(code Code, id byte, authenticator [16]byte, attrs []Attribute) ([]byte, error) {
	b := append([]byte{byte(code), id, 0, 0}, authenticator[:]...)
	b = append(b, byte(MessageAuthenticator), 2+macSize)
	b = append(b, make([]byte, macSize)...)
	for _, a := range attrs {
		if len(a.Value) > MaxValue {
			return nil, ErrTooLarge
		}
		b = append(b, byte(a.Type), byte(2+len(a.Value)))
		b = append(b, a.Value...)
	}
	if len(b) > MaxPacket {
		return nil, ErrTooLarge
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	return b, nil
}

// macAt is where the Message-Authenticator value starts in a packet made by
// encode.
const macAt = MinPacket + 2

// Response builds a signed answer to req: Message-Authenticator first, then
// attrs, then req's Proxy-State attributes unchanged and in order (RFC 2865
// section 5.33). It refuses the attributes that are never sent (see
// neverSent).
func Response(code Code, req *Packet, secret []byte, attrs ...Attribute) ([]byte, error) {
	if slices.ContainsFunc(attrs, neverSent) {
		return nil, ErrNeverSent
	}
	all := append([]Attribute(nil), attrs...)
	for _, v := range req.All(ProxyState) {
		all = append(all, Attribute{ProxyState, v})
	}
	// The Message-Authenticator is computed with the Request Authenticator in
	// place, the Response Authenticator over the result.
	b, err := encode(code, req.Identifier, req.Authenticator, all)
	if err != nil {
		return nil, err
	}
	copy(b[macAt:], messageMAC(b, secret))
	ra := responseAuthenticator(b, req.Authenticator, secret)
	copy(b[4:20], ra[:])
	return b, nil
}

// Request builds a signed Access-Request with a hidden password, as a device
// does. "radius test" and tests use it.
// A nil password leaves User-Password out (tests of the refused methods).
func Request(id byte, authenticator [16]byte, secret, password []byte, attrs ...Attribute) ([]byte, error) {
	if password != nil {
		hidden, err := HidePassword(password, authenticator, secret)
		if err != nil {
			return nil, err
		}
		attrs = append([]Attribute{{UserPassword, hidden}}, attrs...)
	}
	b, err := encode(AccessRequest, id, authenticator, attrs)
	if err != nil {
		return nil, err
	}
	copy(b[macAt:], messageMAC(b, secret))
	return b, nil
}
