package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestLimiterAllow(t *testing.T) {
	l := NewLimiter(10, 10)
	defer l.Close()

	// Should allow up to burst
	for i := 0; i < 10; i++ {
		if !l.Allow() {
			t.Fatalf("Allow() returned false at %d", i)
		}
	}
	// Should reject after burst
	if l.Allow() {
		t.Fatal("Allow() should return false after burst")
	}
}

func TestLimiterRefill(t *testing.T) {
	l := NewLimiter(100, 5) // 100/sec, burst 5
	defer l.Close()

	// Exhaust
	for i := 0; i < 5; i++ {
		l.Allow()
	}
	if l.Allow() {
		t.Fatal("should be exhausted")
	}

	// Wait for refill - refill loop runs every 100ms
	time.Sleep(200 * time.Millisecond)
	if !l.Allow() {
		t.Fatal("should allow after refill")
	}
}

func TestLimiterWait(t *testing.T) {
	ctx := context.Background()
	// Use a very low rate to ensure no refill happens during test
	l := NewLimiter(0.1, 2) // 0.1/sec = 1 token per 10 seconds, burst 2
	defer l.Close()

	l.Allow()
	l.Allow()
	// This should wait until refill (which won't happen during test)
	done := make(chan bool)
	go func() {
		if err := l.Wait(ctx); err != nil {
			t.Errorf("Wait error: %v", err)
		}
		done <- true
	}()

	select {
	case <-done:
		t.Fatal("Wait returned immediately")
	case <-time.After(500 * time.Millisecond):
		// Expected - wait should block
	}

	// Use refill to wake up - increase rate temporarily
	l.SetRate(100)
	// Wait longer for refill loop to run (runs every 100ms)
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("Wait didn't return after SetRate")
	}
}

func TestLimiterWaitN(t *testing.T) {
	ctx := context.Background()
	l := NewLimiter(100, 10) // 100/sec, burst 10
	defer l.Close()

	// Wait for 5 tokens
	if err := l.WaitN(ctx, 5); err != nil {
		t.Fatalf("WaitN failed: %v", err)
	}
	// Should have 5 left
	for i := 0; i < 5; i++ {
		if !l.Allow() {
			t.Fatal("Allow() failed after WaitN")
		}
	}
}

func TestLimiterSetRate(t *testing.T) {
	l := NewLimiter(5, 5)
	defer l.Close()
	l.SetRate(20) // 20/sec
	// Note: SetRate only changes refillRate, doesn't add tokens immediately
	// We need to wait for refill
	time.Sleep(200 * time.Millisecond)
	// Now we should get tokens at new rate
	for i := 0; i < 5; i++ {
		if !l.Allow() {
			t.Fatalf("Allow() failed at %d after SetRate", i)
		}
	}
}

func TestLimiterSetBurst(t *testing.T) {
	l := NewLimiter(100, 5) // 100/sec, burst 5
	defer l.Close()
	l.SetBurst(20)
	// SetBurst only changes maxTokens, doesn't add tokens immediately
	// Need to wait for refill - 100/sec * 0.25s = 25 tokens
	time.Sleep(250 * time.Millisecond)
	// Now we should get tokens up to new burst
	for i := 0; i < 20; i++ {
		if !l.Allow() {
			t.Fatalf("Allow() failed at %d after SetBurst", i)
		}
	}
}

func TestMultiLimiter(t *testing.T) {
	ml := NewMultiLimiter()
	defer ml.Close()

	l1 := ml.GetLimiter("a", 10, 10)
	l2 := ml.GetLimiter("b", 10, 10)

	// Should be independent
	for i := 0; i < 5; i++ {
		if !l1.Allow() {
			t.Fatal("l1 exhausted early")
		}
	}
	if !l2.Allow() {
		t.Fatal("l2 should not be affected by l1")
	}

	// Same name should return same limiter
	l1b := ml.GetLimiter("a", 10, 10)
	if l1 != l1b {
		t.Fatal("GetLimiter should return same instance for same name")
	}
}

func TestDefaultMultiLimiter(t *testing.T) {
	ml := DefaultMultiLimiter()
	defer ml.Close()

	l := ml.GetLimiter("test", 10, 10)
	if l == nil {
		t.Fatal("GetLimiter returned nil")
	}
	if !l.Allow() {
		t.Fatal("Allow failed")
	}
}

func TestPenalizeLowersRateOn429(t *testing.T) {
	l := NewLimiter(10, 5)
	defer l.Close()

	before := l.Rate()
	l.Penalize(0)
	if l.Rate() >= before {
		t.Fatalf("Penalize did not lower the rate: %v -> %v", before, l.Rate())
	}

	// Repeated pushback backs off geometrically but never below the floor.
	for i := 0; i < 20; i++ {
		l.Penalize(0)
	}
	if got := l.Rate(); got != minRefillRate {
		t.Fatalf("rate = %v, want the floor %v after repeated penalties", got, minRefillRate)
	}

	// A Retry-After is honoured directly: one request per that interval.
	l2 := NewLimiter(10, 5)
	defer l2.Close()
	l2.Penalize(4 * time.Second)
	if got := l2.Rate(); got > 0.25+1e-9 {
		t.Fatalf("rate = %v, want at most 0.25 for a 4s Retry-After", got)
	}

	// A Retry-After never raises the rate: it can only slow a host down further.
	l3 := NewLimiter(10, 5)
	defer l3.Close()
	l3.Penalize(0) // 5/sec
	slower := l3.Rate()
	l3.Penalize(time.Second)
	if l3.Rate() > slower {
		t.Fatalf("a Retry-After raised the rate: %v -> %v", slower, l3.Rate())
	}

	// Penalizing a host that has no limiter yet is a no-op, not a new one.
	ml := NewMultiLimiter()
	defer ml.Close()
	ml.Penalize("never-seen", time.Second)
	if lim := ml.GetLimiter("never-seen", 10, 10); lim.Rate() != 10 {
		t.Fatalf("unknown key was penalized: rate = %v", lim.Rate())
	}
}
