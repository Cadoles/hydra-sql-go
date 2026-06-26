// Package ratelimit throttles login attempts per client IP + login. It offers a
// no-op limiter, an in-process limiter, and a Redis-backed limiter (shared
// across replicas). Redis is the only place the app uses Redis.
package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Limiter throttles attempts identified by an opaque key.
type Limiter interface {
	// Allowed reports whether another attempt for key is currently permitted.
	Allowed(ctx context.Context, key string) bool
	// Record counts a failed attempt against key.
	Record(ctx context.Context, key string)
	// Reset clears the counter for key (call after a successful login).
	Reset(ctx context.Context, key string)
}

// Noop permits everything. Used when rate limiting is disabled.
type Noop struct{}

func (Noop) Allowed(context.Context, string) bool { return true }
func (Noop) Record(context.Context, string)       {}
func (Noop) Reset(context.Context, string)        {}

// Memory is an in-process fixed-window limiter. Counters reset after the window
// elapses. Not shared across replicas — use Redis for that.
type Memory struct {
	max    int
	window time.Duration
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*counter
}

type counter struct {
	count   int
	resetAt time.Time
}

// NewMemory builds an in-process limiter.
func NewMemory(max int, window time.Duration) *Memory {
	return &Memory{max: max, window: window, now: time.Now, entries: make(map[string]*counter)}
}

func (m *Memory) current(key string) *counter {
	e := m.entries[key]
	if e == nil || m.now().After(e.resetAt) {
		return nil
	}
	return e
}

func (m *Memory) Allowed(_ context.Context, key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.current(key)
	return e == nil || e.count < m.max
}

func (m *Memory) Record(_ context.Context, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.current(key)
	if e == nil {
		e = &counter{resetAt: m.now().Add(m.window)}
		m.entries[key] = e
	}
	e.count++
}

func (m *Memory) Reset(_ context.Context, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
}

var _ Limiter = (*Memory)(nil)
var _ Limiter = Noop{}
