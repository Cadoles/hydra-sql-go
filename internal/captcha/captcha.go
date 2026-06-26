// Package captcha abstracts captcha verification. Phase 1 ships only the no-op
// verifier; the real Altcha client is added in phase 2.
package captcha

import "context"

// Verifier validates a captcha solution payload from the login form.
type Verifier interface {
	Verify(ctx context.Context, payload string) bool
}

// Noop accepts every request. Used when ALTCHA_ENABLED is false.
type Noop struct{}

func (Noop) Verify(context.Context, string) bool { return true }
