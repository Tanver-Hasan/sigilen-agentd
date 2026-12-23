package wire

import (
	"crypto/hmac"
	"crypto/md5" // the recorded exception: see the package comment
	"crypto/subtle"
)

const macSize = md5.Size

// messageMAC is HMAC-MD5 over packet, whose Message-Authenticator value must
// be zero and whose authenticator field must hold the Request Authenticator
// (RFC 3579 section 3.2).
func messageMAC(packet, secret []byte) []byte {
	m := hmac.New(md5.New, secret)
	m.Write(packet)
	return m.Sum(nil)
}

// responseAuthenticator is MD5(Code+ID+Length+RequestAuth+Attributes+Secret)
// (RFC 2865 section 3). packet's own authenticator field is ignored.
func responseAuthenticator(packet []byte, request [16]byte, secret []byte) [16]byte {
	h := md5.New()
	h.Write(packet[:4])
	h.Write(request[:])
	h.Write(packet[MinPacket:])
	h.Write(secret)
	return [16]byte(h.Sum(nil))
}

// VerifyRequest reports whether the request carries a Message-Authenticator
// that is right for secret. Without one it is false.
func (p *Packet) VerifyRequest(secret []byte) bool {
	return p.verifyMAC(p.Authenticator, secret)
}

// VerifyResponse reports whether the packet is an authentic answer to a
// request with the given Request Authenticator: both the Response
// Authenticator and the Message-Authenticator must be right, and the latter
// must be the first attribute.
func (p *Packet) VerifyResponse(request [16]byte, secret []byte) bool {
	want := responseAuthenticator(p.raw, request, secret)
	if subtle.ConstantTimeCompare(want[:], p.Authenticator[:]) != 1 {
		return false
	}
	return len(p.Attributes) > 0 && p.Attributes[0].Type == MessageAuthenticator && p.verifyMAC(request, secret)
}

func (p *Packet) verifyMAC(authenticator [16]byte, secret []byte) bool {
	got, ok := p.Get(MessageAuthenticator)
	if !ok || len(got) != macSize || len(secret) == 0 {
		return false
	}
	b := append([]byte(nil), p.raw...)
	defer clear(b)
	copy(b[4:20], authenticator[:])
	at := MinPacket
	for AttrType(b[at]) != MessageAuthenticator {
		at += int(b[at+1])
	}
	clear(b[at+2 : at+2+macSize])
	return hmac.Equal(messageMAC(b, secret), got)
}

// HidePassword hides a password as RFC 2865 section 5.2 says: padded with
// zeros to a multiple of 16 octets (at least 16) and XORed with a chain of
// MD5(secret + previous block).
func HidePassword(password []byte, authenticator [16]byte, secret []byte) ([]byte, error) {
	if len(password) > MaxPassword {
		return nil, ErrTooLarge
	}
	out := make([]byte, max(16, (len(password)+15)/16*16))
	copy(out, password)
	prev := authenticator[:]
	for i := 0; i < len(out); i += 16 {
		xorPad(out[i:i+16], secret, prev)
		prev = out[i : i+16]
	}
	return out, nil
}

// Password returns the request's User-Password without its hiding and its
// zero padding. The caller zeroes it after use. The result is right only for
// a packet that passed VerifyRequest with the same secret.
func (p *Packet) Password(secret []byte) ([]byte, error) {
	hidden, ok := p.Get(UserPassword)
	if !ok || len(hidden) < 16 || len(hidden) > MaxPassword || len(hidden)%16 != 0 {
		return nil, ErrMalformed
	}
	out := append(make([]byte, 0, MaxPassword), hidden...)
	prev := p.Authenticator[:]
	for i := 0; i < len(out); i += 16 {
		xorPad(out[i:i+16], secret, prev)
		prev = hidden[i : i+16]
	}
	n := len(out)
	for n > 0 && out[n-1] == 0 {
		n--
	}
	return out[:n], nil
}

func xorPad(block, secret, prev []byte) {
	h := md5.New()
	h.Write(secret)
	h.Write(prev)
	var sum [md5.Size]byte
	h.Sum(sum[:0])
	subtle.XORBytes(block, block, sum[:])
	clear(sum[:])
}
