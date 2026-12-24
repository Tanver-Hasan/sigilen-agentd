package proto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"go/build"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	asn1ber "github.com/go-asn1-ber/asn1-ber"
	ldap "github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/ber"
)

var update = flag.Bool("update", false, "rewrite testdata/messages.json")

const vectorsPath = "testdata/messages.json"

// vector is one request and what this package makes of it.
type vector struct {
	Name string `json:"name"`
	// Request and Response are hex. Response is what the server answers to
	// the request on a new connection of an application that knows no such
	// bind, "" for no answer.
	Request  string `json:"request"`
	Outcome  string `json:"outcome"` // request, unsupported or malformed
	Result   int32  `json:"result"`  // the response's result code, -1 without a response
	Response string `json:"response"`
}

// Requests are built with the independent encoder.

func envelope(id int64, op *asn1ber.Packet, controls ...ldap.Control) *asn1ber.Packet {
	p := asn1ber.NewSequence("")
	p.AppendChild(asn1ber.NewInteger(asn1ber.ClassUniversal, asn1ber.TypePrimitive, asn1ber.TagInteger, id, ""))
	p.AppendChild(op)
	if len(controls) > 0 {
		c := asn1ber.Encode(asn1ber.ClassContext, asn1ber.TypeConstructed, 0, nil, "")
		for _, x := range controls {
			c.AppendChild(x.Encode())
		}
		p.AppendChild(c)
	}
	return p
}

func application(tag asn1ber.Tag, kind asn1ber.Type) *asn1ber.Packet {
	return asn1ber.Encode(asn1ber.ClassApplication, kind, tag, nil, "")
}

func str(s string) *asn1ber.Packet {
	return asn1ber.NewString(asn1ber.ClassUniversal, asn1ber.TypePrimitive, asn1ber.TagOctetString, s, "")
}

func integer(v int64) *asn1ber.Packet {
	return asn1ber.NewInteger(asn1ber.ClassUniversal, asn1ber.TypePrimitive, asn1ber.TagInteger, v, "")
}

func enumerated(v int64) *asn1ber.Packet {
	return asn1ber.NewInteger(asn1ber.ClassUniversal, asn1ber.TypePrimitive, asn1ber.TagEnumerated, v, "")
}

func bindOp(version int64, name, password string) *asn1ber.Packet {
	p := application(0, asn1ber.TypeConstructed)
	p.AppendChild(integer(version))
	p.AppendChild(str(name))
	p.AppendChild(asn1ber.NewString(asn1ber.ClassContext, asn1ber.TypePrimitive, 0, password, ""))
	return p
}

func searchOp(t testing.TB, base string, scope int64, filter string, attributes ...string) *asn1ber.Packet {
	t.Helper()
	f, err := ldap.CompileFilter(filter)
	if err != nil {
		t.Fatalf("%s: %v", filter, err)
	}
	p := application(3, asn1ber.TypeConstructed)
	p.AppendChild(str(base))
	p.AppendChild(enumerated(scope))
	p.AppendChild(enumerated(0))
	p.AppendChild(integer(0))
	p.AppendChild(integer(0))
	p.AppendChild(asn1ber.NewBoolean(asn1ber.ClassUniversal, asn1ber.TypePrimitive, asn1ber.TagBoolean, false, ""))
	p.AppendChild(f)
	names := asn1ber.NewSequence("")
	for _, a := range attributes {
		names.AppendChild(str(a))
	}
	p.AppendChild(names)
	return p
}

func extendedOp(oid string) *asn1ber.Packet {
	p := application(23, asn1ber.TypeConstructed)
	p.AppendChild(asn1ber.NewString(asn1ber.ClassContext, asn1ber.TypePrimitive, 0, oid, ""))
	return p
}

func paging(size uint32, cookie string) *ldap.ControlPaging {
	c := ldap.NewControlPaging(size)
	c.SetCookie([]byte(cookie))
	return c
}

func buildVectors(t testing.TB) []vector {
	const (
		appDN   = "ou=jenkins,dc=example,dc=com"
		service = "cn=service," + appDN
		people  = "ou=people," + appDN
		alice   = "(&(objectClass=inetOrgPerson)(uid=alice))"
		request = "request"
		refused = "unsupported"
		bad     = "malformed"
	)
	var out []vector
	raw := func(name, outcome string, in []byte, code ResultCode, response []byte) {
		result := int32(code)
		if response == nil {
			result = -1
		}
		out = append(out, vector{name, hex.EncodeToString(in), outcome, result, hex.EncodeToString(response)})
	}
	add := func(name, outcome string, op Op, p *asn1ber.Packet, code ResultCode, controls ...ldap.Control) {
		response := Result(1, op, code)
		if outcome == bad {
			response = NoticeOfDisconnection(code)
		}
		raw(name, outcome, envelope(1, p, controls...).Bytes(), code, response)
	}
	sasl := application(0, asn1ber.TypeConstructed)
	sasl.AppendChild(integer(3))
	sasl.AppendChild(str(""))
	mechanism := asn1ber.Encode(asn1ber.ClassContext, asn1ber.TypeConstructed, 3, nil, "")
	mechanism.AppendChild(str("PLAIN"))
	sasl.AppendChild(mechanism)

	add("bind_v3_simple", request, OpBind, bindOp(3, "cn=nobody,"+appDN, "EXAMPLE-secret"), InvalidCredentials)
	add("bind_v2", request, OpBind, bindOp(2, service, "EXAMPLE-secret"), ProtocolError)
	add("bind_sasl", request, OpBind, sasl, AuthMethodNotSupported)
	add("bind_anonymous", request, OpBind, bindOp(3, "", ""), InappropriateAuthentication)
	add("bind_empty_password", request, OpBind, bindOp(3, service, ""), UnwillingToPerform)
	add("bind_unknown_critical_control", request, OpBind, bindOp(3, service, "EXAMPLE-secret"), UnavailableCriticalExtension,
		ldap.NewControlString("1.2.3.4", true, ""))

	add("search_before_bind", request, OpSearch, searchOp(t, people, 2, alice, "cn", "mail"), InsufficientAccessRights)
	add("search_paged_first", request, OpSearch, searchOp(t, people, 2, alice), InsufficientAccessRights, paging(100, ""))
	add("search_paged_next", request, OpSearch, searchOp(t, people, 2, alice), InsufficientAccessRights, paging(100, "EXAMPLE-cursor-0001"))
	plain := searchOp(t, people, 2, alice)
	long := func(tag byte, content []byte) []byte { // the lengths that Windows writes
		return append([]byte{tag, 0x84, 0, 0, byte(len(content) >> 8), byte(len(content))}, content...)
	}
	raw("search_long_form_lengths", request, long(0x30, append([]byte{2, 1, 1}, long(0x63, plain.Bytes()[2:])...)),
		InsufficientAccessRights, Result(1, OpSearch, InsufficientAccessRights))
	add("search_root_dse_other_filter", request, OpSearch, searchOp(t, "", 0, "(cn=x)"), Success)
	add("search_root_dse_scope_sub", request, OpSearch, searchOp(t, "", 2, "(objectClass=*)"), NoSuchObject)
	add("search_root_dse_unsupported_filter", refused, OpSearch, searchOp(t, "", 0, "(cn>=x)"), UnwillingToPerform)
	add("search_unknown_critical_control", request, OpSearch, searchOp(t, people, 2, alice), UnavailableCriticalExtension,
		ldap.NewControlString("1.2.840.113556.1.4.473", true, "x"))

	raw("whoami_before_bind", request, envelope(1, extendedOp(OIDWhoAmI)).Bytes(), InsufficientAccessRights, ExtendedResult(1, InsufficientAccessRights, "", ""))
	raw("starttls", request, envelope(1, extendedOp(OIDStartTLS)).Bytes(), OperationsError, ExtendedResult(1, OperationsError, OIDStartTLS, ""))
	raw("password_modify", request, envelope(1, extendedOp(OIDPasswordModify)).Bytes(), UnwillingToPerform, ExtendedResult(1, UnwillingToPerform, "", ""))
	raw("extended_unknown", request, envelope(1, extendedOp("1.2.3.4")).Bytes(), ProtocolError, ExtendedResult(1, ProtocolError, "", ""))

	addOp := application(8, asn1ber.TypeConstructed)
	addOp.AppendChild(str("uid=x," + people))
	addOp.AppendChild(asn1ber.NewSequence(""))
	add("add", request, OpAdd, addOp, UnwillingToPerform)
	modify := application(6, asn1ber.TypeConstructed)
	modify.AppendChild(str("uid=x," + people))
	modify.AppendChild(asn1ber.NewSequence(""))
	add("modify", request, OpModify, modify, UnwillingToPerform)
	add("delete", request, OpDelete, asn1ber.NewString(asn1ber.ClassApplication, asn1ber.TypePrimitive, 10, "uid=x,"+people, ""), UnwillingToPerform)
	rename := application(12, asn1ber.TypeConstructed)
	rename.AppendChild(str("uid=x," + people))
	rename.AppendChild(str("uid=y"))
	rename.AppendChild(asn1ber.NewBoolean(asn1ber.ClassUniversal, asn1ber.TypePrimitive, asn1ber.TagBoolean, true, ""))
	add("modify_dn", request, OpModifyDN, rename, UnwillingToPerform)
	compare := application(14, asn1ber.TypeConstructed)
	compare.AppendChild(str("uid=x," + people))
	ava := asn1ber.NewSequence("")
	ava.AppendChild(str("cn"))
	ava.AppendChild(str("x"))
	compare.AppendChild(ava)
	add("compare", request, OpCompare, compare, UnwillingToPerform)

	raw("unbind", request, envelope(1, application(2, asn1ber.TypePrimitive)).Bytes(), 0, nil)

	notice := NoticeOfDisconnection(ProtocolError)
	malformed := func(name string, in []byte) { raw(name, bad, in, ProtocolError, notice) }
	head := func(size int) []byte { return []byte{0x30, 0x84, 0, byte(size >> 16), byte(size >> 8), byte(size)} }
	malformed("message_too_large", head(MaxMessage+1-6))
	malformed("indefinite_length", []byte{0x30, 0x80, 2, 1, 1, 0x42, 0, 0, 0})
	nested := asn1ber.Encode(asn1ber.ClassContext, asn1ber.TypeConstructed, 3, nil, "")
	for range MaxDepth - 2 {
		outer := asn1ber.NewSequence("")
		if len(nested.Children) == 0 {
			outer.AppendChild(str(""))
		} else {
			outer.AppendChild(nested.Children[0])
		}
		nested = asn1ber.Encode(asn1ber.ClassContext, asn1ber.TypeConstructed, 3, nil, "")
		nested.AppendChild(outer)
	}
	deep := application(0, asn1ber.TypeConstructed)
	deep.AppendChild(integer(3))
	deep.AppendChild(str(""))
	deep.AppendChild(nested)
	malformed("depth_13", envelope(1, deep).Bytes())
	malformed("message_id_zero", envelope(0, bindOp(3, "", "")).Bytes())
	malformed("unknown_operation", envelope(1, application(25, asn1ber.TypeConstructed)).Bytes())
	malformed("trailing_bytes", ber.Append(nil, ber.Sequence, append(envelope(1, bindOp(3, "", "")).Bytes()[2:], 4, 0)))
	malformed("five_controls", envelope(1, searchOp(t, people, 2, alice), ldap.NewControlString("1.1", false, ""), ldap.NewControlString("1.2", false, ""),
		ldap.NewControlString("1.3", false, ""), ldap.NewControlString("1.4", false, ""), ldap.NewControlString("1.5", false, "")).Bytes())
	malformed("paging_twice", envelope(1, searchOp(t, people, 2, alice), paging(1, ""), paging(1, "")).Bytes())
	malformed("not_ldap", []byte("GET / HTTP/1.1\r\n\r\n"))
	return out
}

func read(b []byte) (*Message, error) {
	m, _, err := ReadMessage(bytes.NewReader(b), func() {})
	return m, err
}

func TestVectors(t *testing.T) {
	list := buildVectors(t)
	want, err := json.MarshalIndent(map[string]any{
		"description": "LDAP requests and the response of the LDAP interface to each as the first request of a connection. The requests are encoded by go-asn1-ber.",
		"vectors":     list}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.WriteFile(vectorsPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), want) {
		t.Fatal(vectorsPath + " changed; if that is intended, run the test with -update")
	}
	for _, v := range list {
		in, _ := hex.DecodeString(v.Request)
		m, err := read(in)
		outcome := "request"
		switch {
		case errors.Is(err, ErrMalformed):
			outcome = "malformed"
		case err != nil:
			t.Errorf("%s: %v", v.Name, err)
			continue
		case m.Search != nil && m.Search.Unsupported:
			outcome = "unsupported"
		}
		if outcome != v.Outcome {
			t.Errorf("%s: %s, want %s", v.Name, outcome, v.Outcome)
		}
		if v.Result < 0 {
			continue
		}
		response, _ := hex.DecodeString(v.Response)
		p, err := asn1ber.DecodePacketErr(response)
		if err != nil || len(p.Children) != 2 || p.Children[1].Children[0].Value.(int64) != int64(v.Result) {
			t.Errorf("%s: the other decoder reads the response as %v, %v", v.Name, p, err)
		}
	}
}

func TestDecodeFields(t *testing.T) {
	m, err := read(envelope(7, bindOp(3, "cn=x", "pä ss")).Bytes())
	if err != nil || m.ID != 7 || m.Op != OpBind || m.Bind.Version != 3 || string(m.Bind.Name) != "cn=x" || !m.Bind.Simple || string(m.Bind.Password) != "pä ss" {
		t.Fatalf("bind: %+v, %v", m, err)
	}
	op := searchOp(t, "ou=x", 1, `(&(|(uid=a\2ab)(cn=ab*))(!(mail=*)))`, "cn", "*")
	op.Children[3], op.Children[4] = integer(5), integer(6)
	op.Children[5] = asn1ber.NewBoolean(asn1ber.ClassUniversal, asn1ber.TypePrimitive, asn1ber.TagBoolean, true, "")
	p := envelope(1<<31-1, asn1ber.DecodePacket(rebuild(op)), paging(50, "abc"), ldap.NewControlString("1.2.3", false, "x"))
	m, err = read(p.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	s := m.Search
	if m.ID != 1<<31-1 || string(s.Base) != "ou=x" || s.Scope != ScopeOne || s.SizeLimit != 5 || s.TimeLimit != 6 || !s.TypesOnly ||
		!slices.Equal(s.Attributes, []string{"cn", "*"}) || m.Paged.Size != 50 || string(m.Paged.Cookie) != "abc" || m.Critical || m.UnknownCritical || s.FilterNodes != 6 {
		t.Fatalf("search: %+v %+v", m, s)
	}
	if got := describe(s.Filter); got != "(&(|(uid=a*b)(cn=ab*))(!(mail=*)))" || s.Filter.Items[0].Items[0].Kind != Equal {
		t.Fatalf("filter: %s", got)
	}
}

// rebuild encodes a packet again after its children were replaced.
func rebuild(p *asn1ber.Packet) []byte {
	var content []byte
	for _, c := range p.Children {
		content = append(content, c.Bytes()...)
	}
	return ber.Append(nil, ber.Tag(p.ClassType)|ber.Tag(p.TagType)|ber.Tag(p.Tag), content)
}

func describe(f Filter) string {
	var b strings.Builder
	b.WriteByte('(')
	switch f.Kind {
	case And, Or, Not:
		b.WriteByte(map[FilterKind]byte{And: '&', Or: '|', Not: '!'}[f.Kind])
		for _, i := range f.Items {
			b.WriteString(describe(i))
		}
	case Equal:
		b.WriteString(f.Attribute + "=" + string(f.Value))
	case Prefix:
		b.WriteString(f.Attribute + "=" + string(f.Value) + "*")
	case Present:
		b.WriteString(f.Attribute + "=*")
	}
	b.WriteByte(')')
	return b.String()
}

func TestFilterLimits(t *testing.T) {
	or := func(n int) string { return "(|" + strings.Repeat("(cn=x)", n) + ")" }
	for name, c := range map[string]struct {
		filter string
		ok     bool
	}{
		"depth 6":                {"(!(!(!(!(!(cn=x))))))", true},
		"depth 7":                {"(!(!(!(!(!(!(cn=x)))))))", false},
		"16 items":               {or(16), true},
		"17 items":               {or(17), false},
		"32 nodes":               {"(&" + or(16) + or(13) + ")", true},
		"33 nodes":               {"(&" + or(16) + or(14) + ")", false},
		"longest value":          {"(cn=" + strings.Repeat("x", 256) + ")", true},
		"value too long":         {"(cn=" + strings.Repeat("x", 257) + ")", false},
		"prefix too long":        {"(cn=" + strings.Repeat("x", 257) + "*)", false},
		"middle part":            {"(cn=*x*)", false},
		"final part":             {"(cn=*x)", false},
		"initial and final part": {"(cn=x*y)", false},
		"greater or equal":       {"(cn>=x)", false},
		"less or equal":          {"(cn<=x)", false},
		"approximate":            {"(cn~=x)", false},
		"extensible":             {"(cn:dn:2.4.6.8.10:=x)", false},
		"inside an OR":           {"(|(uid=a)(cn=*x))", false},
	} {
		m, err := read(envelope(1, searchOp(t, "", 2, c.filter)).Bytes())
		if err != nil || m.Search.Unsupported == c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*asn1ber.Packet) *asn1ber.Packet{
		"scope 3":            func(p *asn1ber.Packet) *asn1ber.Packet { p.Children[1] = enumerated(3); return p },
		"33 attributes":      func(*asn1ber.Packet) *asn1ber.Packet { return searchOp(t, "", 2, "(cn=x)", make([]string, 33)...) },
		"attribute too long": func(*asn1ber.Packet) *asn1ber.Packet { return searchOp(t, "", 2, "(cn=x)", strings.Repeat("a", 65)) },
	} {
		op := rebuild(change(searchOp(t, "", 2, "(cn=x)")))
		m, err := read(envelope(1, asn1ber.DecodePacket(op)).Bytes())
		if err != nil || !m.Search.Unsupported {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An empty AND is RFC 4526's absolute true.
	empty := searchOp(t, "", 2, "(cn=x)")
	empty.Children[6] = asn1ber.Encode(asn1ber.ClassContext, asn1ber.TypeConstructed, 0, nil, "")
	if m, err := read(envelope(1, asn1ber.DecodePacket(rebuild(empty))).Bytes()); err != nil || !m.Search.Unsupported {
		t.Errorf("empty AND: %v", err)
	}
}

func TestResponses(t *testing.T) {
	var all []byte
	all = append(all, Entry(3, "uid=alice,ou=people", []Attribute{{"cn", []string{"Alice"}}, {"mail", nil}})...)
	all = append(all, SearchDone(3, Success, []byte("next"))...)
	r := bytes.NewReader(all)
	p, err := asn1ber.ReadPacket(r)
	if err != nil {
		t.Fatal(err)
	}
	entry := p.Children[1]
	if entry.Tag != 4 || entry.Children[0].Value != "uid=alice,ou=people" || entry.Children[1].Children[0].Children[1].Children[0].Value != "Alice" ||
		len(entry.Children[1].Children[1].Children[1].Children) != 0 {
		t.Fatalf("entry: %v", entry)
	}
	if p, err = asn1ber.ReadPacket(r); err != nil {
		t.Fatal(err)
	}
	c, err := ldap.DecodeControl(p.Children[2].Children[0])
	if paged, ok := c.(*ldap.ControlPaging); err != nil || !ok || string(paged.Cookie) != "next" || paged.PagingSize != 0 {
		t.Fatalf("control: %v, %v", c, err)
	}
	if _, err := asn1ber.ReadPacket(r); !errors.Is(err, io.EOF) && err == nil {
		t.Fatal("more than two messages")
	}
	if p := asn1ber.DecodePacket(SearchDone(3, Success, nil)); len(p.Children) != 2 {
		t.Fatal("a control without paging")
	}
	if Result(1, OpUnbind, Success) != nil || Result(1, OpAbandon, Success) != nil {
		t.Fatal("a response to an operation without one")
	}
	for c := ResultCode(0); c < 90; c++ {
		p := asn1ber.DecodePacket(Result(1, OpBind, c))
		text := p.Children[1].Children[2].Value.(string)
		if p.Children[1].Children[1].Value != "" || text != "" && c != UnwillingToPerform && c != AdminLimitExceeded {
			t.Errorf("code %d carries %v", c, p.Children[1].Children)
		}
	}
}

// Every accepted request is read the same way by the independent decoder.
func FuzzReadMessage(f *testing.F) {
	for _, v := range buildVectors(f) {
		b, _ := hex.DecodeString(v.Request)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		m, raw, err := ReadMessage(bytes.NewReader(in), func() {})
		if err != nil {
			return
		}
		if len(raw) > MaxMessage {
			t.Fatalf("%d bytes accepted", len(raw))
		}
		p, err := asn1ber.DecodePacketErr(in)
		if err != nil {
			t.Fatalf("the other decoder refuses it: %v", err)
		}
		if p.Children[0].Value.(int64) != int64(m.ID) {
			t.Fatalf("message id %d", m.ID)
		}
		op := p.Children[1]
		text := func(i int) string { return string(op.Children[i].Data.Bytes()) }
		switch m.Op {
		case OpBind:
			if text(1) != string(m.Bind.Name) || m.Bind.Simple != (op.Children[2].Tag == 0) || m.Bind.Simple && text(2) != string(m.Bind.Password) {
				t.Fatalf("bind %+v", m.Bind)
			}
		case OpSearch:
			s := m.Search
			if text(0) != string(s.Base) || op.Children[1].Value.(int64) != int64(s.Scope) || op.Children[3].Value.(int64) != int64(s.SizeLimit) ||
				op.Children[5].Value.(bool) != s.TypesOnly || !s.Unsupported && len(op.Children[7].Children) != len(s.Attributes) {
				t.Fatalf("search %+v", s)
			}
			if !s.Unsupported {
				sameFilter(t, s.Filter, op.Children[6])
			}
		case OpExtended:
			if text(0) != m.Extended.OID {
				t.Fatalf("extended %+v", m.Extended)
			}
		}
		if response := Result(m.ID, m.Op, Busy); response != nil {
			if _, err := asn1ber.DecodePacketErr(response); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func sameFilter(t *testing.T, f Filter, p *asn1ber.Packet) {
	t.Helper()
	tags := map[FilterKind]asn1ber.Tag{And: 0, Or: 1, Not: 2, Equal: 3, Prefix: 4, Present: 7}
	if p.Tag != tags[f.Kind] {
		t.Fatalf("kind %d is tag %d", f.Kind, p.Tag)
	}
	switch f.Kind {
	case And, Or, Not:
		if len(p.Children) != len(f.Items) {
			t.Fatal("items")
		}
		for i := range f.Items {
			sameFilter(t, f.Items[i], p.Children[i])
		}
	case Equal:
		if string(p.Children[0].Data.Bytes()) != f.Attribute || !bytes.Equal(p.Children[1].Data.Bytes(), f.Value) {
			t.Fatal("equality")
		}
	case Prefix:
		if string(p.Children[0].Data.Bytes()) != f.Attribute || !bytes.Equal(p.Children[1].Children[0].Data.Bytes(), f.Value) {
			t.Fatal("prefix")
		}
	case Present:
		if string(p.Data.Bytes()) != f.Attribute {
			t.Fatal("presence")
		}
	}
}

func FuzzDecodeFilter(f *testing.F) {
	for _, s := range []string{"(&(objectClass=inetOrgPerson)(uid=alice))", "(|(uid=x)(sAMAccountName=x))", "(!(mail=a*))", "(cn=*)", "(cn=*x*)", "(cn>=1)", "(cn:=x)"} {
		p, err := ldap.CompileFilter(s)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p.Bytes())
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if ber.Check(in, MaxDepth) != nil {
			return
		}
		d := filterDecoder{}
		r := ber.NewReader(in)
		got, err := d.next(r, 1)
		if err != nil {
			return
		}
		var nodes, depth int
		var walk func(Filter, int)
		walk = func(f Filter, at int) {
			nodes, depth = nodes+1, max(depth, at)
			if len(f.Items) > MaxFilterItems || len(f.Value) > MaxFilterValue {
				t.Fatal("over a limit")
			}
			for _, i := range f.Items {
				walk(i, at+1)
			}
		}
		walk(got, 1)
		if nodes != d.nodes || nodes > MaxFilterNodes || depth > MaxFilterDepth {
			t.Fatalf("%d nodes (counted %d), depth %d", nodes, d.nodes, depth)
		}
		p, err := asn1ber.DecodePacketErr(in)
		if err != nil {
			t.Fatal(err)
		}
		sameFilter(t, got, p)
	})
}

// The packages that read bytes from the network import nothing but the
// standard library and each other.
func TestCodecImports(t *testing.T) {
	const here = "github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/"
	for _, name := range []string{"ber", "dn", "proto"} {
		p, err := build.ImportDir("../"+name, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range p.Imports {
			if strings.Contains(i, ".") && !slices.Contains([]string{here + "ber", here + "dn"}, i) {
				t.Errorf("%s imports %s", name, i)
			}
		}
	}
}

func TestBindMethodEncoding(t *testing.T) {
	for tag, ok := range map[ber.Tag]bool{0x80: true, 0xa0: false, 0xa3: true, 0x83: false, 0xa1: true, 0x04: false} {
		bind := ber.Append(ber.AppendInt(nil, ber.Integer, 3), ber.OctetString, nil)
		bind = ber.Append(nil, 0x60, ber.Append(bind, tag, ber.AppendString(nil, ber.OctetString, "x")))
		m, err := read(ber.Append(nil, ber.Sequence, append(ber.AppendInt(nil, ber.Integer, 1), bind...)))
		if (err == nil) != ok || ok && m.Bind.Simple != (tag == 0x80) {
			t.Errorf("method %#x: %v", tag, err)
		}
	}
}

func TestDepthLimit(t *testing.T) {
	for depth, ok := range map[int]bool{MaxDepth: true, MaxDepth + 1: false} {
		inner := ber.AppendString(nil, ber.OctetString, "")
		for range depth - 3 { // the message, the bind and its credentials
			inner = ber.Append(nil, ber.Sequence, inner)
		}
		bind := ber.Append(ber.AppendInt(nil, ber.Integer, 3), ber.OctetString, nil)
		bind = ber.Append(nil, 0x60, ber.Append(bind, 0xa3, inner))
		m, err := read(ber.Append(nil, ber.Sequence, append(ber.AppendInt(nil, ber.Integer, 1), bind...)))
		if (err == nil) != ok || ok && m.Bind.Simple {
			t.Errorf("depth %d: %v", depth, err)
		}
	}
}
