package live

import (
	"context"
	"sync"
	"testing"
)

func TestApplyECHOnlyAliveHostsAndRespectsTheCap(t *testing.T) {
	hosts := []Host{
		{Host: "alive.example", Status: StatusAlive},
		{Host: "dead.example", Status: StatusDead},
		{Host: "restricted.example", Status: StatusAliveRestricted},
	}
	var mu sync.Mutex
	called := map[string]int{}
	lookup := func(_ context.Context, name string) (bool, error) {
		mu.Lock()
		called[name]++
		mu.Unlock()
		return name == "alive.example", nil
	}
	applyECH(context.Background(), hosts, lookup, 10)
	if !hosts[0].ECHAdvertised {
		t.Error("alive host with ECH was not marked")
	}
	if hosts[1].ECHAdvertised {
		t.Error("dead host was queried")
	}
	if hosts[2].ECHAdvertised {
		t.Error("restricted host returned false but was marked true")
	}
	mu.Lock()
	if called["dead.example"] != 0 {
		t.Errorf("dead host was queried %d time(s)", called["dead.example"])
	}
	mu.Unlock()

	// The cap bounds the number of lookups, not the number of hosts.
	hosts2 := []Host{
		{Host: "a.example", Status: StatusAlive},
		{Host: "b.example", Status: StatusAlive},
		{Host: "c.example", Status: StatusAlive},
	}
	calls := 0
	applyECH(context.Background(), hosts2, func(context.Context, string) (bool, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return false, nil
	}, 2)
	mu.Lock()
	got := calls
	mu.Unlock()
	if got != 2 {
		t.Errorf("cap 2 produced %d lookups, want 2", got)
	}
}
