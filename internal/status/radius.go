package status

import (
	"maps"
	"slices"
	"time"
)

// Radius is the RADIUS interface's state (see the package comment).
type Radius struct {
	Enabled   bool   `json:"enabled"`
	Listen    string `json:"listen"`
	Listening bool   `json:"listening"`
	// Serving is false when no device is answered: no device list was ever
	// confirmed, or the last confirmation is too old.
	Serving         bool       `json:"serving"`
	ListConfirmedAt *time.Time `json:"list_confirmed_at"`
	ListErrorKind   string     `json:"list_error_kind"`
	DevicesListed   int        `json:"devices_listed"`
	DevicesServed   int        `json:"devices_served"`
	DevicesInvalid  int        `json:"devices_invalid"`
	// NotServed is why a listed device is not served, by device id.
	NotServed map[string]string `json:"not_served"`
	// ReturnedAttributes is what this host's config lets the tenant return.
	ReturnedAttributes RadiusPermits  `json:"returned_attributes"`
	Requests           RadiusRequests `json:"requests"`
	// InterfaceKey is the key that signs the agent's requests to the tenant.
	InterfaceKey ResponseKey `json:"interface_key"`
}

// RadiusPermits says which privileged attributes an Access-Accept may carry.
type RadiusPermits struct {
	VLAN        bool     `json:"vlan"`
	ServiceType bool     `json:"service_type"`
	VendorIDs   []uint32 `json:"vendor_ids"`
}

// RadiusRequests counts RADIUS requests since the agent started.
type RadiusRequests struct {
	ByResult         map[string]uint64 `json:"by_result"`
	NoAnswerByReason map[string]uint64 `json:"no_answer_by_reason"`
	DroppedByReason  map[string]uint64 `json:"dropped_by_reason"`
	LastRequestAt    *time.Time        `json:"last_request_at"`
	LastAllowAt      *time.Time        `json:"last_allow_at"`
}

// maxCodes bounds each map of counts of a network login interface.
const maxCodes = 32

func newRadius() Radius {
	return Radius{NotServed: map[string]string{}, ReturnedAttributes: RadiusPermits{VendorIDs: []uint32{}},
		Requests: RadiusRequests{ByResult: map[string]uint64{}, NoAnswerByReason: map[string]uint64{}, DroppedByReason: map[string]uint64{}}}
}

// EnableRadius marks the RADIUS interface as configured. list is called
// (without the registry lock held) on every snapshot: whether the device
// list in force is fresh enough to serve, and when the tenant confirmed it
// (zero: never).
func (r *Registry) EnableRadius(listen string, permits RadiusPermits, list func() (serving bool, confirmedAt time.Time)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.radius.Enabled = true
	r.radius.Listen = listen
	permits.VendorIDs = append([]uint32{}, permits.VendorIDs...)
	r.radius.ReturnedAttributes = permits
	r.radiusList = list
}

// RadiusListening records that the RADIUS listener started or stopped. It
// implements radius.Reporter.
func (r *Registry) RadiusListening(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.radius.Listening = on
}

// RadiusDevices records one refresh of the device list: how many devices are
// listed, how many of them this host can serve and how many entries were
// unusable. notServed has a reason code for each listed device that is not
// served. errKind is "" when the tenant confirmed the list. It implements
// radius.Reporter.
func (r *Registry) RadiusDevices(listed, served, invalid int, notServed map[string]string, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.radius.DevicesListed, r.radius.DevicesServed, r.radius.DevicesInvalid = listed, served, invalid
	r.radius.NotServed = make(map[string]string, len(notServed))
	for id, reason := range notServed {
		r.radius.NotServed[id] = code(reason)
	}
	r.radius.ListErrorKind = code(errKind)
}

// RadiusResult counts one request that was decided or refused, or that got
// no answer (then with the reason). It implements radius.Reporter.
func (r *Registry) RadiusResult(result, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	q := &r.radius.Requests
	q.LastRequestAt = r.stamp()
	if result == "allow" {
		q.LastAllowAt = q.LastRequestAt
	}
	countCode(q.ByResult, result)
	if result == "no_answer" {
		countCode(q.NoAnswerByReason, reason)
	}
}

// RadiusDropped counts one packet dropped before a decision was asked for.
// It implements radius.Reporter.
func (r *Registry) RadiusDropped(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	countCode(r.radius.Requests.DroppedByReason, reason)
}

// InterfaceKey records the public facts of the key that signs the network
// login interfaces' requests to the tenant: the current key, during its grace
// period the previous one (previousKID "" when none), and the key that signs
// now.
func (r *Registry) InterfaceKey(kid string, createdAt time.Time, previousKID string, previousNotAfter *time.Time, signingKID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := createdAt.UTC()
	r.interfaceKey = ResponseKey{KID: kid, CreatedAt: &c, PreviousKID: previousKID, PreviousNotAfter: copyTime(previousNotAfter), SigningKID: signingKID}
}

// countCode adds one to m[c], keeping m within maxCodes codes.
func countCode(m map[string]uint64, c string) {
	if c = code(c); c == "" {
		c = "unknown"
	}
	if _, known := m[c]; !known && len(m) >= maxCodes {
		c = "other"
	}
	m[c]++
}

func copyCounts(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func copyRadius(p Radius) Radius {
	p.ListConfirmedAt = copyTime(p.ListConfirmedAt)
	p.NotServed = maps.Clone(p.NotServed)
	p.ReturnedAttributes.VendorIDs = slices.Clone(p.ReturnedAttributes.VendorIDs)
	p.Requests.ByResult = copyCounts(p.Requests.ByResult)
	p.Requests.NoAnswerByReason = copyCounts(p.Requests.NoAnswerByReason)
	p.Requests.DroppedByReason = copyCounts(p.Requests.DroppedByReason)
	p.Requests.LastRequestAt = copyTime(p.Requests.LastRequestAt)
	p.Requests.LastAllowAt = copyTime(p.Requests.LastAllowAt)
	p.InterfaceKey.CreatedAt = copyTime(p.InterfaceKey.CreatedAt)
	p.InterfaceKey.PreviousNotAfter = copyTime(p.InterfaceKey.PreviousNotAfter)
	return p
}
