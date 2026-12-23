package proto

import (
	"errors"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/ber"
)

// Scope is a search's scope.
type Scope int32

// The scopes.
const (
	ScopeBase Scope = 0
	ScopeOne  Scope = 1
	ScopeSub  Scope = 2
)

// Search is a search request.
type Search struct {
	Base  []byte
	Scope Scope
	// SizeLimit and TimeLimit (seconds) are what the client asks for, 0 for
	// no limit of its own.
	SizeLimit, TimeLimit int32
	TypesOnly            bool
	Filter               Filter
	// FilterNodes counts the filter's nodes.
	FilterNodes int
	// Attributes are the requested attribute descriptions.
	Attributes []string
	// Unsupported says that the request is well-formed but uses a filter
	// form or scope this server does not have, or is over a limit. Filter
	// and Attributes are then not usable.
	Unsupported bool
}

// FilterKind is the form of one filter node.
type FilterKind int

// The supported forms. Prefix is a substring filter with an initial part
// only.
const (
	And FilterKind = iota + 1
	Or
	Not
	Equal
	Prefix
	Present
)

// Filter is one node of a search filter.
type Filter struct {
	Kind FilterKind
	// Items are the members of And and Or, and the one of Not.
	Items []Filter
	// Attribute is the attribute description, as sent.
	Attribute string
	// Value is the value of Equal and Prefix, as sent.
	Value []byte
}

// errUnsupported is a filter this server does not have, or over a limit.
var errUnsupported = errors.New("proto: unsupported filter")

func decodeSearch(body []byte) (*Search, error) {
	r := ber.NewReader(body)
	s := &Search{}
	var err error
	if s.Base, err = r.Expect(ber.OctetString); err != nil {
		return nil, err
	}
	scope, err := r.Int(ber.Enumerated)
	if err != nil {
		return nil, err
	}
	s.Scope = Scope(scope)
	s.Unsupported = scope > int32(ScopeSub)
	if deref, err := r.Int(ber.Enumerated); err != nil || deref > 3 {
		return nil, ErrMalformed
	}
	if s.SizeLimit, err = r.Int(ber.Integer); err != nil {
		return nil, err
	}
	if s.TimeLimit, err = r.Int(ber.Integer); err != nil {
		return nil, err
	}
	if s.TypesOnly, err = r.Bool(); err != nil {
		return nil, err
	}
	d := filterDecoder{}
	s.Filter, err = d.next(r, 1)
	s.FilterNodes = d.nodes
	switch {
	case errors.Is(err, errUnsupported):
		s.Unsupported = true
	case err != nil:
		return nil, err
	}
	names, err := r.Expect(ber.Sequence)
	if err != nil || !r.Empty() {
		return nil, ErrMalformed
	}
	for list := ber.NewReader(names); !list.Empty(); {
		name, err := list.Expect(ber.OctetString)
		if err != nil {
			return nil, err
		}
		if len(s.Attributes) == MaxAttributes || len(name) > MaxAttributeName {
			s.Unsupported = true
			continue
		}
		s.Attributes = append(s.Attributes, string(name))
	}
	return s, nil
}

// filterDecoder decodes one filter within the budget of nodes.
type filterDecoder struct{ nodes int }

func (d *filterDecoder) next(r *ber.Reader, depth int) (Filter, error) {
	tag, content, err := r.Next()
	if err != nil {
		return Filter{}, err
	}
	d.nodes++
	if d.nodes > MaxFilterNodes || depth > MaxFilterDepth {
		return Filter{}, errUnsupported
	}
	switch tag {
	case 0xa0:
		return d.items(And, content, depth, MaxFilterItems)
	case 0xa1:
		return d.items(Or, content, depth, MaxFilterItems)
	case 0xa2:
		f, err := d.items(Not, content, depth, 2)
		if err == nil && len(f.Items) != 1 {
			return Filter{}, ErrMalformed
		}
		return f, err
	case 0xa3:
		inner := ber.NewReader(content)
		f := Filter{Kind: Equal}
		if f.Attribute, err = description(inner, ber.OctetString); err != nil {
			return Filter{}, err
		}
		return f.value(inner, ber.OctetString)
	case 0xa4:
		inner := ber.NewReader(content)
		f := Filter{Kind: Prefix}
		if f.Attribute, err = description(inner, ber.OctetString); err != nil {
			return Filter{}, err
		}
		parts, err := inner.Expect(ber.Sequence)
		if err != nil || !inner.Empty() || len(parts) == 0 {
			return Filter{}, ErrMalformed
		}
		list := ber.NewReader(parts)
		const initial, final = 0x80, 0x82
		if first := list.Peek(); first != initial {
			if first < initial || first > final {
				return Filter{}, ErrMalformed
			}
			return Filter{}, errUnsupported
		}
		return f.value(list, initial)
	case 0x87:
		name, err := checkedDescription(content)
		return Filter{Kind: Present, Attribute: name}, err
	case 0xa5, 0xa6, 0xa8, 0xa9: // >=, <=, ~=, extensible match
		return Filter{}, errUnsupported
	}
	return Filter{}, ErrMalformed
}

func (d *filterDecoder) items(kind FilterKind, content []byte, depth, most int) (Filter, error) {
	f := Filter{Kind: kind}
	for r := ber.NewReader(content); !r.Empty(); {
		if len(f.Items) == most {
			return Filter{}, errUnsupported
		}
		item, err := d.next(r, depth+1)
		if err != nil {
			return Filter{}, err
		}
		f.Items = append(f.Items, item)
	}
	if len(f.Items) == 0 {
		return Filter{}, errUnsupported // RFC 4526's absolute true and false
	}
	return f, nil
}

// value reads f's value, the last element of r.
func (f Filter) value(r *ber.Reader, tag ber.Tag) (Filter, error) {
	v, err := r.Expect(tag)
	switch {
	case err != nil:
		return Filter{}, err
	case !r.Empty() && f.Kind == Prefix:
		return Filter{}, errUnsupported // further parts of a substring filter
	case !r.Empty():
		return Filter{}, ErrMalformed
	case len(v) > MaxFilterValue:
		return Filter{}, errUnsupported
	}
	f.Value = v
	return f, nil
}

func description(r *ber.Reader, tag ber.Tag) (string, error) {
	name, err := r.Expect(tag)
	if err != nil {
		return "", err
	}
	return checkedDescription(name)
}

func checkedDescription(name []byte) (string, error) {
	if len(name) == 0 {
		return "", ErrMalformed
	}
	for _, c := range name {
		if c <= 0x20 || c >= 0x7f {
			return "", ErrMalformed
		}
	}
	return string(name), nil
}
