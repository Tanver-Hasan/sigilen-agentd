// Package ber reads and writes the part of BER that LDAP uses (RFC 4511
// section 5.1), for bytes from a peer that is not trusted.
//
// It is strict where LDAP is: definite lengths only, one-byte tags only,
// strings in one piece, no universal type that LDAP does not use. It accepts
// a length written with more bytes than it needs, up to four, because real
// clients (Windows, Java) send those and BER allows it. No length is
// believed before it is compared with the bytes that hold it, and nothing is
// allocated for a length that is too large. It builds no tree: Check walks a
// message once, then a Reader hands out its elements.
//
// Standard library only.
package ber

import (
	"errors"
	"io"
)

// Tag is an element's identifier octet.
type Tag byte

// Universal tags that LDAP uses.
const (
	Boolean     Tag = 0x01
	Integer     Tag = 0x02
	OctetString Tag = 0x04
	Enumerated  Tag = 0x0a
	Sequence    Tag = 0x30
	Set         Tag = 0x31
)

const (
	constructed = 0x20
	classMask   = 0xc0
	numberMask  = 0x1f
)

var (
	// ErrMalformed is any breach of the encoding rules.
	ErrMalformed = errors.New("ber: malformed element")
	// ErrTooLarge is an element over the caller's limit.
	ErrTooLarge = errors.New("ber: element is too large")
)

// ReadElement reads one element of type want from r and returns its content.
// It reads the header first, and nothing more when the whole element would
// have more than most bytes. begun is called once the first byte is there.
// io.EOF means that r ended before an element began.
func ReadElement(r io.Reader, want Tag, most int, begun func()) ([]byte, error) {
	var head [6]byte
	if _, err := io.ReadFull(r, head[:1]); err != nil {
		return nil, err
	}
	begun()
	if Tag(head[0]) != want {
		return nil, ErrMalformed
	}
	if err := fill(r, head[1:2]); err != nil {
		return nil, err
	}
	size, headLen := int64(head[1]), 2
	if head[1] >= 0x80 {
		n := int(head[1] & 0x7f)
		if n < 1 || n > 4 {
			return nil, ErrMalformed
		}
		if err := fill(r, head[2:2+n]); err != nil {
			return nil, err
		}
		size, headLen = 0, 2+n
		for _, b := range head[2:headLen] {
			size = size<<8 | int64(b)
		}
	}
	if size > int64(most-headLen) {
		return nil, ErrTooLarge
	}
	content := make([]byte, size)
	if err := fill(r, content); err != nil {
		clear(content)
		return nil, err
	}
	return content, nil
}

func fill(r io.Reader, b []byte) error {
	_, err := io.ReadFull(r, b)
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// Reader hands out the elements in the content of a constructed element. The
// slices it returns share the memory it was given.
type Reader struct{ rest []byte }

// NewReader returns a reader of content.
func NewReader(content []byte) *Reader { return &Reader{content} }

// Empty reports whether no element is left.
func (r *Reader) Empty() bool { return len(r.rest) == 0 }

// Peek returns the next element's tag, 0 when none is left.
func (r *Reader) Peek() Tag {
	if r.Empty() {
		return 0
	}
	return Tag(r.rest[0])
}

// Next returns the next element.
func (r *Reader) Next() (Tag, []byte, error) {
	b := r.rest
	if len(b) < 2 || b[0]&numberMask == numberMask {
		return 0, nil, ErrMalformed
	}
	size, at := uint32(b[1]), 2
	if b[1] >= 0x80 {
		n := int(b[1] & 0x7f)
		if n < 1 || n > 4 || len(b) < 2+n {
			return 0, nil, ErrMalformed
		}
		size, at = 0, 2+n
		for _, c := range b[2:at] {
			size = size<<8 | uint32(c)
		}
	}
	if uint64(size) > uint64(len(b)-at) {
		return 0, nil, ErrMalformed
	}
	end := at + int(size)
	r.rest = b[end:]
	return Tag(b[0]), b[at:end:end], nil
}

// Expect returns the next element's content when its tag is want.
func (r *Reader) Expect(want Tag) ([]byte, error) {
	tag, content, err := r.Next()
	if err != nil || tag != want {
		return nil, ErrMalformed
	}
	return content, nil
}

// Int reads the next element, of type tag, as a number from 0 to 2^31-1.
func (r *Reader) Int(tag Tag) (int32, error) {
	content, err := r.Expect(tag)
	if err != nil || len(content) == 0 || len(content) > 4 || content[0] >= 0x80 {
		return 0, ErrMalformed
	}
	v := int32(0)
	for _, b := range content {
		v = v<<8 | int32(b)
	}
	return v, nil
}

// Bool reads the next element as a BOOLEAN; every value but zero is true.
func (r *Reader) Bool() (bool, error) {
	content, err := r.Expect(Boolean)
	if err != nil || len(content) != 1 {
		return false, ErrMalformed
	}
	return content[0] != 0, nil
}

// Check walks every element in content, down to depth levels of
// constructed elements, and refuses anything that LDAP's encoding rules do
// not allow, also in parts that the caller will never decode.
func Check(content []byte, depth int) error {
	for r := NewReader(content); !r.Empty(); {
		tag, inner, err := r.Next()
		if err != nil {
			return err
		}
		if tag&classMask == 0 && !universal(tag, len(inner)) {
			return ErrMalformed
		}
		if tag&constructed == 0 {
			continue
		}
		if depth <= 1 {
			return ErrMalformed
		}
		if err := Check(inner, depth-1); err != nil {
			return err
		}
	}
	return nil
}

func universal(tag Tag, size int) bool {
	switch tag {
	case OctetString, Sequence, Set:
		return true
	case Boolean:
		return size == 1
	case Integer, Enumerated:
		return size >= 1 && size <= 4
	}
	return false
}

// Append appends an element to dst, with the shortest length.
func Append(dst []byte, tag Tag, content []byte) []byte {
	dst = append(dst, byte(tag))
	switch n := len(content); {
	case n < 0x80:
		dst = append(dst, byte(n))
	case n < 1<<8:
		dst = append(dst, 0x81, byte(n))
	case n < 1<<16:
		dst = append(dst, 0x82, byte(n>>8), byte(n))
	case n < 1<<24:
		dst = append(dst, 0x83, byte(n>>16), byte(n>>8), byte(n))
	default:
		dst = append(dst, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(dst, content...)
}

// AppendString is Append for text.
func AppendString(dst []byte, tag Tag, s string) []byte { return Append(dst, tag, []byte(s)) }

// AppendInt appends a number that is not negative, in the fewest bytes.
func AppendInt(dst []byte, tag Tag, v int32) []byte {
	content := []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	for len(content) > 1 && content[0] == 0 && content[1] < 0x80 {
		content = content[1:]
	}
	return Append(dst, tag, content)
}
