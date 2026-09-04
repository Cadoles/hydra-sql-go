package verifier

import (
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// maxPasswordLen guards against denial-of-service via huge inputs (mirrors the
// PHP app's length check).
const maxPasswordLen = 4096

// Verifier recognizes one stored-hash format and checks a candidate against it.
//
// plain is the raw password the user typed; completed is the password after the
// SECURITY_PATTERN (salt/pepper) has been applied. SSHA uses plain (its salt is
// embedded in the hash); bcrypt and legacy hex digests use completed.
type Verifier interface {
	Name() string
	Matches(hashed string) bool
	Verify(hashed, plain, completed string) bool
}

// Registry holds the enabled verifiers (in priority order) plus the pattern.
type Registry struct {
	verifiers []Verifier
	pattern   Pattern
}

// NewRegistry builds a registry from the allowlist of algorithm names. Unknown
// names are rejected so a typo fails at boot rather than silently weakening auth.
func NewRegistry(allowed []string, securityPattern, pepper string) (*Registry, error) {
	r := &Registry{pattern: NewPattern(securityPattern, pepper)}
	for _, name := range allowed {
		v, err := lookup(name)
		if err != nil {
			return nil, err
		}
		r.verifiers = append(r.verifiers, v)
	}
	if len(r.verifiers) == 0 {
		return nil, fmt.Errorf("no hash verifiers configured")
	}
	return r, nil
}

// Verify reports whether plain matches the stored hash under any enabled
// verifier whose format recognizes the hash.
func (r *Registry) Verify(hashed, plain, salt string) bool {
	if plain == "" || len(plain) > maxPasswordLen {
		return false
	}
	completed := r.pattern.Build(plain, salt)
	for _, v := range r.verifiers {
		if v.Matches(hashed) && v.Verify(hashed, plain, completed) {
			return true
		}
	}
	return false
}

// dummyHash is a bcrypt digest of a throwaway password, used to spend
// comparable CPU time when the user does not exist so timing does not leak
// account existence.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-password-for-timing"), bcrypt.DefaultCost)

// VerifyDummy performs work equivalent to a real verify and always returns
// false. Call it on the user-not-found path.
func (r *Registry) VerifyDummy(plain string) bool {
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(plain))
	return false
}

// NeedsRehash reports whether a (already verified) stored hash should be
// upgraded — i.e. it is not already a modern hash. argon2 counts as modern:
// rehashing it to bcrypt would be a downgrade, not an upgrade.
func (r *Registry) NeedsRehash(hashed string) bool {
	return !Bcrypt{}.Matches(hashed) && !strings.HasPrefix(hashed, "$argon2")
}

// Rehash produces a fresh bcrypt hash of the pattern-completed password, for
// transparently upgrading a legacy hash after a successful login.
func (r *Registry) Rehash(plain, salt string) (string, error) {
	completed := r.pattern.Build(plain, salt)
	b, err := bcrypt.GenerateFromPassword([]byte(completed), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func lookup(name string) (Verifier, error) {
	switch name {
	case "ssha":
		return SSHA{}, nil
	case "bcrypt":
		return Bcrypt{}, nil
	default:
		if v, ok := argon2ByName(name); ok {
			return v, nil
		}
		if v, ok := legacyByName(name); ok {
			return v, nil
		}
		return nil, fmt.Errorf("unknown hash algorithm %q in ALLOWED_HASH_ALGOS", name)
	}
}
