package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestMemoryBlocksAfterMax(t *testing.T) {
	now := time.Unix(0, 0)
	m := NewMemory(3, time.Minute)
	m.now = func() time.Time { return now }
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if !m.Allowed(ctx, "k") {
			t.Fatalf("attempt %d should be allowed", i)
		}
		m.Record(ctx, "k")
	}
	if m.Allowed(ctx, "k") {
		t.Error("4th attempt must be blocked")
	}

	// A different key is independent.
	if !m.Allowed(ctx, "other") {
		t.Error("other key must be allowed")
	}
}

func TestMemoryWindowExpiry(t *testing.T) {
	now := time.Unix(0, 0)
	m := NewMemory(1, time.Minute)
	m.now = func() time.Time { return now }
	ctx := context.Background()

	m.Record(ctx, "k")
	if m.Allowed(ctx, "k") {
		t.Fatal("should be blocked after 1 record")
	}
	now = now.Add(2 * time.Minute) // window elapses
	if !m.Allowed(ctx, "k") {
		t.Error("should be allowed again after window expiry")
	}
}

func TestMemoryReset(t *testing.T) {
	m := NewMemory(1, time.Minute)
	ctx := context.Background()
	m.Record(ctx, "k")
	if m.Allowed(ctx, "k") {
		t.Fatal("blocked before reset")
	}
	m.Reset(ctx, "k")
	if !m.Allowed(ctx, "k") {
		t.Error("allowed after reset")
	}
}

func TestNoopAlwaysAllows(t *testing.T) {
	n := Noop{}
	ctx := context.Background()
	for i := 0; i < 100; i++ {
		n.Record(ctx, "k")
	}
	if !n.Allowed(ctx, "k") {
		t.Error("Noop must always allow")
	}
}
