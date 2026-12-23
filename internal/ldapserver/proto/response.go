package proto

import "github.com/Tanver-Hasan/sigilen-agentd/internal/ldapserver/ber"

// ResultCode is an LDAP result code (RFC 4511 section 4.1.9).
type ResultCode int32

// The result codes this server returns.
const (
	Success                      ResultCode = 0
	OperationsError              ResultCode = 1
	ProtocolError                ResultCode = 2
	TimeLimitExceeded            ResultCode = 3
	SizeLimitExceeded            ResultCode = 4
	AuthMethodNotSupported       ResultCode = 7
	AdminLimitExceeded           ResultCode = 11
	UnavailableCriticalExtension ResultCode = 12
	NoSuchObject                 ResultCode = 32
	InappropriateAuthentication  ResultCode = 48
	InvalidCredentials           ResultCode = 49
	InsufficientAccessRights     ResultCode = 50
	Busy                         ResultCode = 51
	Unavailable                  ResultCode = 52
	UnwillingToPerform           ResultCode = 53
)

var codeNames = map[ResultCode]string{
	Success: "success", OperationsError: "operations_error", ProtocolError: "protocol_error", TimeLimitExceeded: "time_limit_exceeded",
	SizeLimitExceeded: "size_limit_exceeded", AuthMethodNotSupported: "auth_method_not_supported", AdminLimitExceeded: "admin_limit_exceeded",
	UnavailableCriticalExtension: "unavailable_critical_extension", NoSuchObject: "no_such_object",
	InappropriateAuthentication: "inappropriate_authentication", InvalidCredentials: "invalid_credentials",
	InsufficientAccessRights: "insufficient_access_rights", Busy: "busy", Unavailable: "unavailable", UnwillingToPerform: "unwilling_to_perform",
}

// String returns the code's name in snake case.
func (c ResultCode) String() string {
	if n, ok := codeNames[c]; ok {
		return n
	}
	return "other"
}

// Diagnostic texts. No other text is ever sent.
const (
	textNotSupported  = "not supported"
	textGroupTooLarge = "group too large for member; use memberOf"
)

func (c ResultCode) text() string {
	switch c {
	case UnwillingToPerform:
		return textNotSupported
	case AdminLimitExceeded:
		return textGroupTooLarge
	}
	return ""
}

// result is the content of an LDAPResult: the code, an empty matchedDN and a
// fixed text.
func (c ResultCode) result() []byte {
	b := ber.AppendInt(nil, ber.Enumerated, int32(c))
	b = ber.Append(b, ber.OctetString, nil)
	return ber.AppendString(b, ber.OctetString, c.text())
}

func message(id int32, op ber.Tag, body, controls []byte) []byte {
	b := ber.AppendInt(nil, ber.Integer, id)
	b = ber.Append(b, op, body)
	if controls != nil {
		b = ber.Append(b, tagControls, controls)
	}
	return ber.Append(nil, ber.Sequence, b)
}

// Result returns the final response to a request of type op, nil for an
// operation without one.
func Result(id int32, op Op, code ResultCode) []byte {
	tag := ops[op].response
	if tag == 0 {
		return nil
	}
	return message(id, tag, code.result(), nil)
}

// SearchDone returns a SearchResultDone. A cookie that is not nil adds the
// paged results control (RFC 2696); an empty one ends the paging.
func SearchDone(id int32, code ResultCode, cookie []byte) []byte {
	var controls []byte
	if cookie != nil {
		value := ber.AppendInt(nil, ber.Integer, 0) // the total is not known
		value = ber.Append(nil, ber.Sequence, ber.Append(value, ber.OctetString, cookie))
		control := ber.AppendString(nil, ber.OctetString, OIDPagedResults)
		controls = ber.Append(nil, ber.Sequence, ber.Append(control, ber.OctetString, value))
	}
	return message(id, ops[OpSearch].response, code.result(), controls)
}

// ExtendedResult returns an extended response. name and value are left out
// when they are "".
func ExtendedResult(id int32, code ResultCode, name, value string) []byte {
	b := code.result()
	if name != "" {
		b = ber.AppendString(b, tagResponseName, name)
	}
	if value != "" {
		b = ber.AppendString(b, tagResponseValue, value)
	}
	return message(id, tagExtendedResponse, b, nil)
}

// NoticeOfDisconnection returns the unsolicited message that precedes the
// end of a session (RFC 4511 section 4.4.1).
func NoticeOfDisconnection(code ResultCode) []byte {
	return ExtendedResult(0, code, oidNoticeDisconnection, "")
}

// Attribute is one attribute of an entry.
type Attribute struct {
	Name   string
	Values []string
}

// Entry returns a SearchResultEntry.
func Entry(id int32, dn string, attributes []Attribute) []byte {
	var list []byte
	for _, a := range attributes {
		var values []byte
		for _, v := range a.Values {
			values = ber.AppendString(values, ber.OctetString, v)
		}
		item := ber.AppendString(nil, ber.OctetString, a.Name)
		list = ber.Append(list, ber.Sequence, ber.Append(item, ber.Set, values))
	}
	b := ber.AppendString(nil, ber.OctetString, dn)
	return message(id, tagSearchEntry, ber.Append(b, ber.Sequence, list), nil)
}
