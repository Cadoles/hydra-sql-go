// Package verifier checks a plaintext password against a stored hash using an
// explicit, pinned set of algorithms. Unlike the original PHP app (which tried
// every available hash algorithm), only the configured allowlist is consulted.
package verifier

import "strings"

// Pattern builds the string that gets hashed, by concatenating password / salt
// / pepper in the order given by SECURITY_PATTERN. An empty pattern means the
// plaintext password alone (no salt or pepper appended).
type Pattern struct {
	terms  []string
	pepper string
}

// NewPattern parses a SECURITY_PATTERN value (e.g. "password,salt,pepper").
func NewPattern(securityPattern, pepper string) Pattern {
	var terms []string
	if securityPattern != "" {
		for t := range strings.SplitSeq(securityPattern, ",") {
			terms = append(terms, strings.TrimSpace(t))
		}
	} else {
		terms = []string{"password"}
	}
	return Pattern{terms: terms, pepper: pepper}
}

// Build assembles the to-be-hashed string for the given plaintext and salt.
func (p Pattern) Build(plain, salt string) string {
	var b strings.Builder
	for _, t := range p.terms {
		switch t {
		case "password":
			b.WriteString(plain)
		case "salt":
			b.WriteString(salt)
		case "pepper":
			b.WriteString(p.pepper)
		}
	}
	return b.String()
}
