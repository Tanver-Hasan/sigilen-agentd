package wire

import "encoding/binary"

// Service-Type values (RFC 2865 section 5.6).
const (
	ServiceLogin          uint32 = 1
	ServiceFramed         uint32 = 2
	ServiceAdministrative uint32 = 6
	ServiceNASPrompt      uint32 = 7
)

// Values that announce a VLAN (RFC 3580 section 3.31).
const (
	tunnelVLAN      uint32 = 13
	tunnelMedium802 uint32 = 6
)

// MaxVendorValue is the longest value of a vendor-specific attribute.
const MaxVendorValue = MaxValue - 6

// VLAN returns the three attributes that put a session into a VLAN, named by
// its number or name (RFC 3580 section 3.31). They carry no tag: the tag
// octet of the two integers is zero, and Tunnel-Private-Group-ID has none,
// which RFC 2868 section 3.6 allows when the first octet is above 0x1F.
func VLAN(id string) ([]Attribute, error) {
	if id == "" || id[0] <= 0x1f || len(id) > MaxValue {
		return nil, ErrMalformed
	}
	return []Attribute{
		{TunnelType, Uint32(tunnelVLAN)},
		{TunnelMediumType, Uint32(tunnelMedium802)},
		{TunnelPrivateGroupID, []byte(id)},
	}, nil
}

// Vendor returns a Vendor-Specific attribute that holds one vendor attribute
// (RFC 2865 section 5.26). The value is sent as it is: attributes that RADIUS
// would encrypt are not supported, and Microsoft's (vendor 311) are refused.
func Vendor(vendor uint32, kind byte, value []byte) (Attribute, error) {
	if vendor == 0 || vendor >= 1<<24 || kind == 0 || len(value) == 0 {
		return Attribute{}, ErrMalformed
	}
	if vendor == vendorMicrosoft {
		return Attribute{}, ErrNeverSent
	}
	if len(value) > MaxVendorValue {
		return Attribute{}, ErrTooLarge
	}
	v := binary.BigEndian.AppendUint32(make([]byte, 0, 6+len(value)), vendor)
	v = append(v, kind, byte(2+len(value)))
	return Attribute{VendorSpecific, append(v, value...)}, nil
}

// neverSent reports whether an answer may never carry a: Tunnel-Password and
// the attributes of vendor 311 (among them the MPPE keys) need RADIUS's own
// encryption, which is MD5 beyond the recorded exception.
func neverSent(a Attribute) bool {
	return a.Type == TunnelPassword ||
		a.Type == VendorSpecific && (len(a.Value) < 4 || binary.BigEndian.Uint32(a.Value) == vendorMicrosoft)
}
