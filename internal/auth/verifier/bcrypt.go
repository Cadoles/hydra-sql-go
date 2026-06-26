package verifier

import (
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Bcrypt verifies modern bcrypt hashes ($2a$/$2b$/$2y$). It checks the
// pattern-completed password.
type Bcrypt struct{}

func (Bcrypt) Name() string { return "bcrypt" }

func (Bcrypt) Matches(hashed string) bool {
	return strings.HasPrefix(hashed, "$2a$") ||
		strings.HasPrefix(hashed, "$2b$") ||
		strings.HasPrefix(hashed, "$2y$")
}

func (Bcrypt) Verify(hashed, _, completed string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hashed), []byte(completed)) == nil
}
