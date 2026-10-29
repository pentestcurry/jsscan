package ratelimit

import (
	"context"
	"math"
	"sync"
	"time"
)

// minRefillRate is the floor a penalised limiter can be driven to: one request every
// five seconds. Below this a host is effectively refusing to talk to us, and continuing
// to ask faster only digs the hole deeper.
const minRefillRate = 0.2

type Limiter struct {
	mu         sync.Mutex
	tokens     float64
	maxTokens  float64
	refillRate float64 // tokens per second
	lastRefill time.Time
	waitQueue  []chan struct{}
	closed     bool
}

func NewLimiter(requestsPerSecond float64, burst int) *Limiter {
	if requestsPerSecond <= 0 {
		requestsPerSecond = 1
	}
	if burst <= 0 {
		burst = 1
	}
	l := &Limiter{
		tokens:     float64(burst),
		maxTokens:  float64(burst),
		refillRate: requestsPerSecond,
		lastRefill: time.Now(),
		waitQueue:  make([]chan struct{}, 0, 1000),
	}
	go l.refillLoop()
	return l
}

func (l *Limiter) refillLoop() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return
		}
		now := time.Now()
		elapsed := now.Sub(l.lastRefill).Seconds()
		l.tokens = min(l.maxTokens, l.tokens+elapsed*l.refillRate)
		l.lastRefill = now
		// Wake up waiters
		for len(l.waitQueue) > 0 && l.tokens >= 1 {
			ch := l.waitQueue[0]
			l.waitQueue = l.waitQueue[1:]
			l.tokens--
			close(ch)
		}
		l.mu.Unlock()
	}
}

func (l *Limiter) Allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tokens >= 1 {
		l.tokens--
		return true
	}
	return false
}

func (l *Limiter) Wait(ctx context.Context) error {
	l.mu.Lock()
	if l.tokens >= 1 {
		l.tokens--
		l.mu.Unlock()
		return nil
	}
	ch := make(chan struct{}, 1)
	l.waitQueue = append(l.waitQueue, ch)
	l.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		// Remove from queue
		l.mu.Lock()
		for i, c := range l.waitQueue {
			if c == ch {
				l.waitQueue = append(l.waitQueue[:i], l.waitQueue[i+1:]...)
				break
			}
		}
		l.mu.Unlock()
		return ctx.Err()
	}
}

func (l *Limiter) WaitN(ctx context.Context, n int) error {
	for i := 0; i < n; i++ {
		if err := l.Wait(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (l *Limiter) SetRate(requestsPerSecond float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if requestsPerSecond > 0 {
		l.refillRate = requestsPerSecond
	}
}

func (l *Limiter) SetBurst(burst int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if burst > 0 {
		l.maxTokens = float64(burst)
		if l.tokens > l.maxTokens {
			l.tokens = l.maxTokens
		}
	}
}

// Rate reports the current refill rate in requests per second.
func (l *Limiter) Rate() float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refillRate
}

// Penalize slows a host down after it answered 429, or after a 403 that followed a 200.
// Each call halves the refill rate, down to minRefillRate, so repeated pushback backs
// off geometrically rather than in a straight line. A Retry-After is taken as an
// instruction: the rate is set to honour that interval directly, and the burst is
// dropped so a full bucket cannot immediately undo the new rate.
func (l *Limiter) Penalize(retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if retryAfter > 0 {
		if r := 1 / retryAfter.Seconds(); r > 0 && r < l.refillRate {
			l.refillRate = math.Max(r, minRefillRate)
		}
	} else {
		l.refillRate = math.Max(l.refillRate/2, minRefillRate)
	}
	if l.tokens > 1 {
		l.tokens = 1
	}
}

func (l *Limiter) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for _, ch := range l.waitQueue {
		close(ch)
	}
	l.waitQueue = nil
}

type MultiLimiter struct {
	limiters map[string]*Limiter
	mu       sync.RWMutex
}

func NewMultiLimiter() *MultiLimiter {
	return &MultiLimiter{limiters: make(map[string]*Limiter)}
}

func (m *MultiLimiter) GetLimiter(key string, rps float64, burst int) *Limiter {
	m.mu.Lock()
	defer m.mu.Unlock()
	if lim, ok := m.limiters[key]; ok {
		return lim
	}
	lim := NewLimiter(rps, burst)
	m.limiters[key] = lim
	return lim
}

func (m *MultiLimiter) Wait(ctx context.Context, key string, rps float64, burst int) error {
	return m.GetLimiter(key, rps, burst).Wait(ctx)
}

// Penalize slows the limiter for one host. A key with no limiter yet is left alone:
// there is no rate to lower, and creating one here would impose a rate the caller
// never chose.
func (m *MultiLimiter) Penalize(key string, retryAfter time.Duration) {
	m.mu.RLock()
	lim, ok := m.limiters[key]
	m.mu.RUnlock()
	if ok {
		lim.Penalize(retryAfter)
	}
}

func (m *MultiLimiter) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, lim := range m.limiters {
		lim.Close()
	}
	m.limiters = nil
}

var defaultLimits = map[string]struct {
	rps   float64
	burst int
}{
	"crt.sh":       {rps: 1, burst: 2},
	"certspotter":  {rps: 2, burst: 5},
	"wayback":      {rps: 0.5, burst: 2},
	"hackertarget": {rps: 0.2, burst: 1},
	"anubis":       {rps: 1, burst: 2},
	"urlscan":      {rps: 1, burst: 2},
}

func DefaultMultiLimiter() *MultiLimiter {
	m := NewMultiLimiter()
	for k, v := range defaultLimits {
		m.GetLimiter(k, v.rps, v.burst)
	}
	return m
}
