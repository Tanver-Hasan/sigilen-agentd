package status

import (
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestRadiusState(t *testing.T) {
	r, _ := newTestRegistry()
	readyTunnel(r)
	if s := r.Snapshot(); s.Radius.Enabled || slices.Contains(s.Overall.Reasons, ReasonRadiusNotServing) {
		t.Fatalf("off: %+v", s.Radius)
	}
	serving, at := false, time.Time{}
	r.EnableRadius("192.0.2.1:1812", func() (bool, time.Time) { return serving, at })
	r.RadiusListening(true)
	r.RadiusDevices(3, 1, 1, "timeout")
	s := r.Snapshot()
	if !slices.Contains(s.Overall.Reasons, ReasonRadiusNotServing) || s.Radius.ListConfirmedAt != nil || s.Radius.ListErrorKind != "timeout" ||
		s.Radius.DevicesListed != 3 || s.Radius.DevicesServed != 1 || s.Radius.DevicesInvalid != 1 {
		t.Fatalf("no list: %+v %+v", s.Radius, s.Overall)
	}
	serving, at = true, time.Unix(1_800_000_000, 0)
	r.RadiusResult("allow", "")
	r.RadiusResult("no_answer", "timeout")
	for i := range 100 {
		r.RadiusDropped("reason_" + strconv.Itoa(i))
	}
	s = r.Snapshot()
	q := s.Radius.Requests
	if s.Overall.State != OverallOK || !s.Radius.Serving || !s.Radius.ListConfirmedAt.Equal(at) || q.ByResult["allow"] != 1 || q.ByResult["no_answer"] != 1 ||
		q.NoAnswerByReason["timeout"] != 1 || q.LastAllowAt == nil || len(q.DroppedByReason) != maxRadiusCodes+1 || q.DroppedByReason["other"] != 100-maxRadiusCodes {
		t.Fatalf("serving: %+v %+v", s.Radius, s.Overall)
	}
	q.ByResult["allow"] = 99
	if r.Snapshot().Radius.Requests.ByResult["allow"] != 1 {
		t.Fatal("the snapshot shares a map with the registry")
	}
	r.RadiusListening(false)
	if s := r.Snapshot(); !slices.Contains(s.Overall.Reasons, ReasonRadiusNotServing) {
		t.Fatal("a stopped listener is not reported")
	}
}
