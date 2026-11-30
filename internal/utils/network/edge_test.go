package network

import (
	"testing"
	"time"
)

func TestPickEdgeIPAndPortHop(t *testing.T) {
	if got := PickEdgeIP(""); got != "" {
		t.Fatalf("expected empty edge IP, got %q", got)
	}
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		seen[PickEdgeIP("104.16.1.1, 104.16.1.2, 104.16.1.3")] = true
	}
	if len(seen) != 3 {
		t.Fatalf("expected all 3 edge IPs to rotate, saw %v", seen)
	}

	lo, hi, ok := ParsePortHopRange("20000-20050")
	if !ok || lo != 20000 || hi != 20050 {
		t.Fatalf("unexpected port hop range: %d-%d (%v)", lo, hi, ok)
	}
	now := time.Unix(1700000000, 0)
	p1 := ActiveHopPort("tok", lo, hi, 30, now)
	p2 := ActiveHopPort("tok", lo, hi, 30, now.Add(5*time.Second))
	if p1 != p2 || p1 < lo || p1 > hi {
		t.Fatalf("ActiveHopPort inconsistent in same window: %d vs %d", p1, p2)
	}
}
