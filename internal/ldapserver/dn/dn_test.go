package dn

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	ldap "github.com/go-ldap/ldap/v3"
)

type vector struct {
	Name, DN, Kind, Value string
	Canonical             *string
}

var kinds = map[Kind]string{None: "none", Root: "root", App: "app", People: "people", Groups: "groups", Service: "service", User: "user", Group: "group"}

func vectors(t testing.TB) (Base, []vector) {
	t.Helper()
	raw, err := os.ReadFile("testdata/dn.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Base    string
		Vectors []vector
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	base, err := ParseBase(f.Base)
	if err != nil || len(f.Vectors) < 40 {
		t.Fatal(err, len(f.Vectors))
	}
	return base, f.Vectors
}

func TestVectors(t *testing.T) {
	base, list := vectors(t)
	for _, v := range list {
		d, err := Parse(v.DN)
		if v.Kind == "malformed" {
			if err == nil {
				t.Errorf("%s: accepted", v.Name)
			}
			continue
		}
		ref := base.Ref(d)
		if err != nil || kinds[ref.Kind] != v.Kind || ref.Name != v.Value {
			t.Errorf("%s: %s %q, %v", v.Name, kinds[ref.Kind], ref.Name, err)
			continue
		}
		want := v.DN
		if v.Canonical != nil {
			want = *v.Canonical
		}
		if got := base.Render(ref); ref.Kind != None && got != want {
			t.Errorf("%s: written back as %s", v.Name, got)
		}
	}
}

func TestLimits(t *testing.T) {
	base, _ := vectors(t)
	long := strings.Repeat("x", MaxValue)
	if d, err := Parse(base.Render(Ref{User, long})); err != nil || base.Ref(d).Name != long {
		t.Errorf("longest value: %v", err)
	}
	if _, err := Parse(base.Render(Ref{User, long + "x"})); err == nil {
		t.Error("a value over the limit is accepted")
	}
	if _, err := Parse(strings.Repeat("a=b,", 1100) + "a=b"); err == nil {
		t.Error("a DN over the limit is accepted")
	}
	if _, err := Parse("uid=\xff"); err == nil {
		t.Error("not UTF-8, accepted")
	}
}

func TestParseBase(t *testing.T) {
	label := strings.Repeat("a", 63)
	for s, ok := range map[string]bool{
		"ou=jenkins,dc=example,dc=com":       true,
		"ou=a,dc=b":                          true,
		"ou=a-1,dc=x-y,dc=z":                 true,
		"ou=" + label[:32] + ",dc=" + label:  true,
		"ou=" + label[:33] + ",dc=b":         false,
		"ou=a,dc=" + label + "a":             false,
		"ou=a":                               false,
		"dc=example,dc=com":                  false,
		"ou=A,dc=b":                          false,
		"ou=-a,dc=b":                         false,
		"ou=a,dc=b ":                         false,
		"ou=a, dc=b":                         false,
		"ou=a\\,b,dc=b":                      false,
		"ou=a,dc=b\n":                        false,
		"ou=a,dc=1,dc=2,dc=3,dc=4,dc=5,dc=6": true,

		"ou=a,dc=1,dc=2,dc=3,dc=4,dc=5,dc=6,dc=7": false,
		"": false,
	} {
		b, err := ParseBase(s)
		if (err == nil) != ok || ok && (b.String() != s || b.OU() == "") {
			t.Errorf("%q: %v", s, err)
		}
	}
	d, _ := Parse("ou=a,dc=b")
	if (Base{}).Ref(d).Kind != None {
		t.Error("an empty base has a tree")
	}
}

// Every accepted DN can be written back and read again without a change, and
// an independent parser reads the same names.
func FuzzParseDN(f *testing.F) {
	base, list := vectors(f)
	for _, v := range list {
		f.Add(v.DN)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, kind := range []Kind{User, Group} {
			ref := Ref{kind, s}
			if !ValidValue(s) {
				break
			}
			text := base.Render(ref)
			if d, err := Parse(text); err != nil || base.Ref(d) != ref {
				t.Fatalf("%q written as %q: %v", s, text, err)
			}
			other, err := ldap.ParseDN(text)
			if err != nil || len(other.RDNs) != 5 || other.RDNs[0].Attributes[0].Value != s {
				t.Fatalf("the other parser reads %q as %v, %v", text, other, err)
			}
		}
		d, err := Parse(s)
		if err != nil {
			return
		}
		ref := base.Ref(d)
		if ref.Kind == None {
			return
		}
		again, err := Parse(base.Render(ref))
		if err != nil || base.Ref(again) != ref {
			t.Fatalf("%q is %+v, written back as %q", s, ref, base.Render(ref))
		}
	})
}
