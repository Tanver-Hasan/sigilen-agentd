package ber

import (
	"bytes"
	"errors"
	"io"
	"testing"

	asn1ber "github.com/go-asn1-ber/asn1-ber"
)

func TestReadElement(t *testing.T) {
	for name, c := range map[string]struct {
		in   []byte
		want error
	}{
		"empty content":             {[]byte{0x30, 0}, nil},
		"short length":              {[]byte{0x30, 2, 5, 6}, nil},
		"length longer than needed": {[]byte{0x30, 0x84, 0, 0, 0, 2, 5, 6}, nil},
		"nothing":                   {nil, io.EOF},
		"ends in the length":        {[]byte{0x30}, io.ErrUnexpectedEOF},
		"ends in a long length":     {[]byte{0x30, 0x82, 1}, io.ErrUnexpectedEOF},
		"ends in the content":       {[]byte{0x30, 2, 5}, io.ErrUnexpectedEOF},
		"another tag":               {[]byte{0x31, 0}, ErrMalformed},
		"indefinite length":         {[]byte{0x30, 0x80, 0, 0}, ErrMalformed},
		"five length bytes":         {[]byte{0x30, 0x85, 0, 0, 0, 0, 0}, ErrMalformed},
		"over the limit":            {[]byte{0x30, 99}, ErrTooLarge},
		"four gigabytes":            {[]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, ErrTooLarge},
	} {
		begun := false
		if _, err := ReadElement(bytes.NewReader(c.in), Sequence, 100, func() { begun = true }); !errors.Is(err, c.want) || begun != (len(c.in) > 0) {
			t.Errorf("%s: %v, begun %v", name, err, begun)
		}
	}
	// The limit counts the header.
	full := Append(nil, Sequence, make([]byte, 98))
	if _, err := ReadElement(bytes.NewReader(full), Sequence, 100, func() {}); err != nil || len(full) != 100 {
		t.Errorf("exactly the limit: %v", err)
	}
	if _, err := ReadElement(bytes.NewReader(full), Sequence, 99, func() {}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("one over the limit: %v", err)
	}
}

func TestCheck(t *testing.T) {
	nest := func(levels int) []byte {
		var b []byte
		for range levels {
			b = Append(nil, Sequence, b)
		}
		return b
	}
	for name, c := range map[string]struct {
		in []byte
		ok bool
	}{
		"nothing":                     {nil, true},
		"boolean, integer, string":    {[]byte{1, 1, 0xff, 2, 1, 5, 4, 0}, true},
		"three levels":                {nest(2), true},
		"four levels":                 {nest(3), false},
		"multi-byte tag":              {[]byte{0x1f, 0x81, 1, 0}, false},
		"multi-byte context tag":      {[]byte{0xbf, 0x20, 0}, false},
		"constructed string":          {[]byte{0x24, 2, 4, 0}, false},
		"indefinite length":           {[]byte{0x30, 0x80, 0, 0}, false},
		"end of contents":             {[]byte{0, 0}, false},
		"passes its parent":           {[]byte{0x30, 3, 4, 2, 1}, false},
		"huge length":                 {[]byte{4, 0x84, 0xff, 0xff, 0xff, 0xff}, false},
		"length ends early":           {[]byte{4, 0x82, 1}, false},
		"only a tag":                  {[]byte{4}, false},
		"universal type LDAP lacks":   {[]byte{0x13, 1, 'a'}, false},
		"empty integer":               {[]byte{2, 0}, false},
		"integer of five bytes":       {[]byte{2, 5, 0, 0, 0, 0, 1}, false},
		"boolean of two bytes":        {[]byte{1, 2, 0, 0}, false},
		"error behind a good element": {[]byte{0x30, 4, 4, 0, 4, 9}, false},
	} {
		if err := Check(c.in, 3); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNumbersAndLengths(t *testing.T) {
	for _, v := range []int32{0, 1, 127, 128, 255, 256, 65535, 65536, 1<<31 - 1} {
		b := AppendInt(nil, Integer, v)
		if got, err := NewReader(b).Int(Integer); err != nil || got != v {
			t.Errorf("%d: %d, %v", v, got, err)
		}
		if n, err := asn1ber.ParseInt64(b[2:]); err != nil || n != int64(v) {
			t.Errorf("%d: the other decoder reads %d, %v", v, n, err)
		}
	}
	for _, bad := range [][]byte{{2, 1, 0x80}, {2, 0}, {4, 1, 1}, {2, 5, 0, 0, 0, 0, 1}, nil} {
		if _, err := NewReader(bad).Int(Integer); err == nil {
			t.Errorf("% x is a number", bad)
		}
	}
	for _, n := range []int{0, 127, 128, 255, 256, 65535, 65536, 1 << 24} {
		b := Append(nil, OctetString, make([]byte, n))
		r := NewReader(b)
		if got, err := r.Expect(OctetString); err != nil || len(got) != n || !r.Empty() {
			t.Errorf("%d bytes: %d, %v", n, len(got), err)
		}
		if p, err := asn1ber.DecodePacketErr(b); err != nil || len(p.ByteValue) != n {
			t.Errorf("%d bytes: the other decoder: %v", n, err)
		}
	}
}

// Whatever Check accepts, the independent decoder accepts too.
func FuzzCheck(f *testing.F) {
	f.Add([]byte{1, 1, 0xff, 2, 1, 5, 4, 0})
	f.Add([]byte{0x30, 0x84, 0, 0, 0, 2, 4, 0})
	f.Add([]byte{0x30, 0x80, 0, 0})
	f.Add([]byte{0xa0, 3, 0x87, 1, 'a'})
	f.Fuzz(func(t *testing.T, content []byte) {
		if Check(content, 12) != nil {
			return
		}
		whole := Append(nil, Sequence, content)
		p, err := asn1ber.DecodePacketErr(whole)
		if err != nil {
			t.Fatalf("the other decoder refuses % x: %v", whole, err)
		}
		n := 0
		for r := NewReader(content); !r.Empty(); n++ {
			tag, _, err := r.Next()
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Children[n]; Tag(got.ClassType)|Tag(got.TagType)|Tag(got.Tag) != tag {
				t.Fatalf("element %d has tag %#x here", n, tag)
			}
		}
		if n != len(p.Children) {
			t.Fatalf("%d elements here, %d there", n, len(p.Children))
		}
	})
}
