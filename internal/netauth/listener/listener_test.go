package listener

import (
	"fmt"
	"testing"
	"time"
)

func TestRateGate(t *testing.T) {
	g := NewRateGate(2)
	now := time.Unix(1_800_000_000, 0)
	for i, want := range []bool{true, true, false} {
		if g.Allow("a", now) != want {
			t.Errorf("request %d", i)
		}
	}
	if !g.Allow("b", now) {
		t.Error("one device takes from another")
	}
	if now = now.Add(30 * time.Second); !g.Allow("a", now) || g.Allow("a", now) {
		t.Error("the bucket is not refilled evenly")
	}
	for i := range 3000 {
		g.Allow(fmt.Sprint(i), now.Add(time.Duration(i)*time.Second))
	}
	if len(g.buckets) > 1025 {
		t.Errorf("%d buckets", len(g.buckets))
	}
}
