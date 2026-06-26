package ratelimit

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// Redis is a fixed-window limiter backed by Redis, shared across replicas. The
// counter key expires after the window so it self-cleans.
type Redis struct {
	client *redis.Client
	max    int
	window time.Duration
	prefix string
}

// NewRedisFromDSN connects to Redis using a redis:// DSN.
func NewRedisFromDSN(dsn string, max int, window time.Duration) (*Redis, error) {
	opt, err := redis.ParseURL(dsn)
	if err != nil {
		return nil, err
	}
	return &Redis{client: redis.NewClient(opt), max: max, window: window, prefix: "ratelimit:"}, nil
}

func (r *Redis) key(k string) string { return r.prefix + k }

func (r *Redis) Allowed(ctx context.Context, key string) bool {
	n, err := r.client.Get(ctx, r.key(key)).Int()
	if err == redis.Nil {
		return true
	}
	if err != nil {
		// Fail open: a Redis outage must not lock everyone out of login.
		return true
	}
	return n < r.max
}

func (r *Redis) Record(ctx context.Context, key string) {
	k := r.key(key)
	n, err := r.client.Incr(ctx, k).Result()
	if err != nil {
		return
	}
	if n == 1 {
		_ = r.client.Expire(ctx, k, r.window).Err()
	}
}

func (r *Redis) Reset(ctx context.Context, key string) {
	_ = r.client.Del(ctx, r.key(key)).Err()
}

var _ Limiter = (*Redis)(nil)
