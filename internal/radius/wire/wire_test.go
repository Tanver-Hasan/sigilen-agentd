package wire

import (
	"bytes"
	"encoding/hex"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The examples of RFC 2865 section 7. Shared secret "xyzzy5461".
const (
	rfcSecret = "xyzzy5461"
	// Section 7.1: user nemo, password arctangent, and the Access-Accept.
	rfcRequest = `01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb
		98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d
		93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06 c0 a8
		01 10 05 06 00 00 00 03`
	rfcAccept = `02 00 00 26 86 fe 22 0e 76 24 ba 2a 10 05 f6 bf
		9b 55 e0 b2 06 06 00 00 00 01 0f 06 00 00 00 00
		0e 06 c0 a8 01 03`
	// Section 7.3: user mopsy, password challenge, and the Access-Challenge.
	rfcRequest2 = `01 02 00 39 f3 a4 7a 1f 6a 6d 76 71 0b 94 7a b9
		30 41 a0 39 01 07 6d 6f 70 73 79 02 12 33 65 75
		73 77 82 89 b5 70 88 5e 15 08 48 25 c5 04 06 c0
		a8 01 10 05 06 00 00 00 07`
	rfcChallenge = `0b 02 00 4e 36 f3 c8 76 4a e8 c7 11 57 40 3c 0c
		71 ff 9c 45 12 30 43 68 61 6c 6c 65 6e 67 65 20
		33 32 37 36 39 34 33 30 2e 20 20 45 6e 74 65 72
		20 72 65 73 70 6f 6e 73 65 20 61 74 20 70 72 6f
		6d 70 74 2e 18 0a 33 32 37 36 39 34 33 30`
)

// Message-Authenticator vectors. RFC 3579 has no example packet with values,
// so these are the RFC 2865 section 7.1 packets with the attribute added,
// computed with OpenSSL 3.0.13 (packet bytes with a zeroed value on standard
// input):
//
//	openssl dgst -md5 -mac HMAC -macopt hexkey:78797a7a7935343631
//
// and, for the answer's Response Authenticator, "openssl dgst -md5" over the
// packet (Request Authenticator in place) followed by the secret.
const (
	macRequest = `01 00 00 4a 0f 40 3f 94 73 97 80 57 bd 83 d5 cb
		98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d
		93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06 c0 a8
		01 10 05 06 00 00 00 03 50 12 63 b7 8a 6b 9d 2f
		14 99 89 fb f5 7e a2 1d 19 4c`
	macAccept = `02 00 00 38 c1 3e 8f 5e 21 42 6d f8 a8 ff fc c5
		56 9c e9 fc 50 12 04 12 13 86 28 01 30 d5 ef 8e
		d8 07 2b a8 05 8d 06 06 00 00 00 01 0f 06 00 00
		00 00 0e 06 c0 a8 01 03`
)

func mustParse(t testing.TB, b []byte) *Packet {
	t.Helper()
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRFC2865Examples(t *testing.T) {
	for _, c := range []struct{ request, answer, user, password string }{
		{rfcRequest, rfcAccept, "nemo", "arctangent"},
		{rfcRequest2, rfcChallenge, "mopsy", "challenge"},
	} {
		req := mustParse(t, unhex(t, c.request))
		if u, _ := req.Get(UserName); req.Code != AccessRequest || string(u) != c.user || req.Method() != MethodPAP {
			t.Fatalf("request = %+v", req)
		}
		pw, err := req.Password([]byte(rfcSecret))
		if err != nil || string(pw) != c.password {
			t.Fatalf("password %q, %v", pw, err)
		}
		hidden, err := HidePassword([]byte(c.password), req.Authenticator, []byte(rfcSecret))
		if want, _ := req.Get(UserPassword); err != nil || !bytes.Equal(hidden, want) {
			t.Fatalf("hidden %x, %v", hidden, err)
		}
		raw := unhex(t, c.answer)
		ans := mustParse(t, raw)
		if ans.Identifier != req.Identifier || responseAuthenticator(raw, req.Authenticator, []byte(rfcSecret)) != ans.Authenticator {
			t.Fatal("response authenticator does not match the RFC")
		}
		// The RFC 2865 examples have no Message-Authenticator, so this
		// interface accepts neither.
		if req.VerifyRequest([]byte(rfcSecret)) || ans.VerifyResponse(req.Authenticator, []byte(rfcSecret)) {
			t.Fatal("a packet without a Message-Authenticator was accepted")
		}
	}
	if m, _ := mustParse(t, unhex(t, rfcChallenge)).Get(State); string(m) != "32769430" {
		t.Fatalf("state = %q", m)
	}
}

func TestMessageAuthenticatorVectors(t *testing.T) {
	secret := []byte(rfcSecret)
	raw := unhex(t, macRequest)
	req := mustParse(t, raw)
	if !req.VerifyRequest(secret) || req.VerifyRequest([]byte("other")) || req.VerifyRequest(nil) {
		t.Fatal("request verification")
	}
	got, err := Response(AccessAccept, req, secret,
		Attribute{6, Uint32(1)}, Attribute{15, Uint32(0)}, Attribute{14, []byte{192, 168, 1, 3}})
	if err != nil || !bytes.Equal(got, unhex(t, macAccept)) {
		t.Fatalf("answer = %x, %v", got, err)
	}
	if !mustParse(t, got).VerifyResponse(req.Authenticator, secret) {
		t.Fatal("answer does not verify")
	}
	// Any changed octet breaks both directions.
	for i := range raw {
		b := bytes.Clone(raw)
		b[i] ^= 1
		if p, err := Parse(b); err == nil && p.VerifyRequest(secret) {
			t.Fatalf("request with octet %d changed was accepted", i)
		}
	}
	for i := range got {
		b := bytes.Clone(got)
		b[i] ^= 1
		if p, err := Parse(b); err == nil && p.VerifyResponse(req.Authenticator, secret) {
			t.Fatalf("answer with octet %d changed was accepted", i)
		}
	}
}

func TestResponseKeepsProxyStateAndOrder(t *testing.T) {
	secret := []byte("0123456789abcdef")
	var ra [16]byte
	raw, err := Request(7, ra, secret, []byte("pw"), Attribute{ProxyState, []byte("one")}, Attribute{UserName, []byte("u")}, Attribute{ProxyState, []byte("two")})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Response(AccessReject, mustParse(t, raw), secret, Attribute{ReplyMessage, []byte("no")})
	if err != nil {
		t.Fatal(err)
	}
	p := mustParse(t, b)
	var types []AttrType
	for _, a := range p.Attributes {
		types = append(types, a.Type)
	}
	ps := p.All(ProxyState)
	if len(types) != 4 || types[0] != MessageAuthenticator || types[1] != ReplyMessage || string(ps[0]) != "one" || string(ps[1]) != "two" {
		t.Fatalf("attributes %v %q", types, ps)
	}
	// An answer whose Message-Authenticator is not first is refused.
	moved := append(bytes.Clone(b[:20]), b[38:]...)
	moved = append(moved, b[20:38]...)
	at := len(moved) - 16
	clear(moved[at:])
	copy(moved[4:20], ra[:])
	copy(moved[at:], messageMAC(moved, secret))
	auth := responseAuthenticator(moved, ra, secret)
	copy(moved[4:20], auth[:])
	if mustParse(t, moved).VerifyResponse(ra, secret) {
		t.Fatal("accepted a Message-Authenticator that is not first")
	}
}

func TestPasswordLengths(t *testing.T) {
	secret := []byte("0123456789abcdef")
	ra := [16]byte{1, 2, 3}
	for _, n := range []int{0, 1, 15, 16, 17, 32, 127, 128} {
		pw := bytes.Repeat([]byte("x"), n)
		raw, err := Request(1, ra, secret, pw)
		if err != nil {
			t.Fatal(err)
		}
		p := mustParse(t, raw)
		if h, _ := p.Get(UserPassword); len(h) != max(16, (n+15)/16*16) {
			t.Fatalf("%d: hidden length %d", n, len(h))
		}
		if got, err := p.Password(secret); err != nil || !bytes.Equal(got, pw) {
			t.Fatalf("%d: %q %v", n, got, err)
		}
		p.Wipe()
		if bytes.Contains(p.raw, []byte{0x50}) {
			t.Fatal("packet not wiped")
		}
	}
	if _, err := Request(1, ra, secret, make([]byte, 129)); err == nil {
		t.Fatal("a 129-octet password was accepted")
	}
	for _, n := range []int{0, 15, 17, 144} {
		p := &Packet{Attributes: []Attribute{{UserPassword, make([]byte, n)}}}
		if _, err := p.Password(secret); err == nil {
			t.Fatalf("hidden length %d accepted", n)
		}
	}
	if _, err := (&Packet{}).Password(secret); err == nil {
		t.Fatal("missing password accepted")
	}
}

func packet(attrs ...byte) []byte {
	b := append([]byte{1, 1, 0, 0}, make([]byte, 16)...)
	b = append(b, attrs...)
	b[2], b[3] = byte(len(b)>>8), byte(len(b))
	return b
}

func TestParseMalformed(t *testing.T) {
	withLength := func(b []byte, n int) []byte {
		b[2], b[3] = byte(n>>8), byte(n)
		return b
	}
	big := packet(make([]byte, 4100)...)
	for name, b := range map[string][]byte{
		"empty":                       {},
		"19 octets":                   make([]byte, 19),
		"length below 20":             withLength(packet(), 19),
		"length zero":                 withLength(packet(), 0),
		"length past datagram":        withLength(packet(), 21),
		"length above 4096":           withLength(big, 4097),
		"attribute without length":    packet(1),
		"attribute length 0":          packet(1, 0),
		"attribute length 1":          packet(1, 1),
		"attribute past the end":      packet(1, 4, 'a'),
		"last attribute cut":          packet(1, 3, 'a', 2, 18, 0),
		"two User-Name":               packet(1, 3, 'a', 1, 3, 'b'),
		"two User-Password":           packet(2, 3, 0, 2, 3, 0),
		"two State":                   packet(24, 3, 0, 24, 3, 0),
		"two Message-Authenticator":   packet(80, 3, 0, 80, 3, 0),
		"two NAS-Identifier":          packet(32, 3, 0, 32, 3, 0),
		"attribute beyond the Length": withLength(packet(1, 3, 'a'), 21),
	} {
		if p, err := Parse(b); err == nil {
			t.Errorf("%s: accepted as %+v", name, p)
		}
	}
	// Padding past Length is ignored, repeatable attributes repeat.
	p := mustParse(t, append(packet(33, 3, 'a', 33, 3, 'b'), 0xff, 0xff))
	if len(p.Attributes) != 2 || len(p.raw) != 26 {
		t.Fatalf("%+v", p)
	}
	largest := packet()
	for len(largest)+255 <= MaxPacket {
		largest = append(largest, append([]byte{33, 255}, make([]byte, 253)...)...)
	}
	mustParse(t, withLength(largest, len(largest)))
}

func TestBuildLimits(t *testing.T) {
	req := mustParse(t, packet())
	if _, err := Response(AccessReject, req, []byte("s"), Attribute{ReplyMessage, make([]byte, 254)}); err == nil {
		t.Fatal("a 254-octet value was accepted")
	}
	var many []Attribute
	for range 17 {
		many = append(many, Attribute{ReplyMessage, make([]byte, 253)})
	}
	if _, err := Response(AccessReject, req, []byte("s"), many...); err == nil {
		t.Fatal("a packet above 4096 octets was built")
	}
}

func TestMethod(t *testing.T) {
	pap := []byte{2, 3, 0}
	ms := func(sub ...byte) []byte { return append([]byte{26, byte(6 + len(sub)), 0, 0, 1, 55}, sub...) }
	for name, c := range map[string]struct {
		attrs []byte
		want  Method
	}{
		"pap":                       {pap, MethodPAP},
		"none":                      {[]byte{1, 3, 'a'}, MethodNone},
		"chap":                      {[]byte{3, 3, 0}, MethodCHAP},
		"chap beside pap":           {append(bytes.Clone(pap), 3, 3, 0), MethodCHAP},
		"eap beside pap":            {append(bytes.Clone(pap), 79, 3, 0), MethodEAP},
		"ms-chap response":          {ms(1, 3, 0), MethodMSCHAP},
		"ms-chap challenge":         {append(bytes.Clone(pap), ms(11, 3, 0)...), MethodMSCHAP},
		"ms-chap2 response second":  {append(bytes.Clone(pap), ms(18, 3, 0, 25, 3, 0)...), MethodMSCHAP},
		"unreadable microsoft":      {append(bytes.Clone(pap), ms(18, 9, 0)...), MethodMSCHAP},
		"microsoft version is fine": {append(bytes.Clone(pap), ms(18, 3, 0)...), MethodPAP},
		"other vendor type 1":       {append(bytes.Clone(pap), 26, 9, 0, 0, 0, 9, 1, 3, 0), MethodPAP},
	} {
		if got := mustParse(t, packet(c.attrs...)).Method(); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{rfcRequest, rfcAccept, rfcRequest2, rfcChallenge, macRequest, macAccept} {
		f.Add(unhex(f, s))
	}
	f.Add(packet(26, 9, 0, 0, 1, 55, 1, 3, 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := Parse(b)
		if err != nil {
			return
		}
		n := MinPacket
		for _, a := range p.Attributes {
			n += 2 + len(a.Value)
		}
		if n != len(p.raw) || n > len(b) || n > MaxPacket {
			t.Fatalf("attributes cover %d of %d octets", n, len(p.raw))
		}
		p.Method()
		p.VerifyRequest([]byte("s"))
		p.VerifyResponse([16]byte{}, []byte("s"))
		_, _ = p.Password([]byte("s"))
		if ans, err := Response(AccessReject, p, []byte("s")); err == nil && !mustParse(t, ans).VerifyResponse(p.Authenticator, []byte("s")) {
			t.Fatal("own answer does not verify")
		}
		p.Wipe()
	})
}

// The owner's MD5 exception is for this package alone (see the package
// comment).
func TestMD5StaysInThisPackage(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	files, here := 0, 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return err
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, i := range f.Imports {
			if path, _ := strconv.Unquote(i.Path.Value); path != "crypto/md5" {
				continue
			}
			rel, _ := filepath.Rel(root, p)
			if filepath.ToSlash(rel) != "internal/radius/wire/md5.go" {
				t.Errorf("%s imports crypto/md5; only internal/radius/wire/md5.go may", rel)
			}
			here++
		}
		return nil
	})
	if err != nil || files < 100 || here != 1 {
		t.Fatalf("scanned %d files, %d imports: %v", files, here, err)
	}
}
