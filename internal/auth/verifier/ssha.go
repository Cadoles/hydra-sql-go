package verifier

import (
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

// SSHA verifies LDAP-style salted SHA-1 hashes: {SSHA}base64(sha1(password+salt)+salt).
//
// Like the original app, SSHA hashes the RAW password (the salt is embedded in
// the hash); it does NOT apply the SECURITY_PATTERN salt/pepper. This keeps
// compatibility with existing directory-sourced hashes.
type SSHA struct{}

func (SSHA) Name() string { return "ssha" }

func (SSHA) Matches(hashed string) bool { return strings.HasPrefix(hashed, "{SSHA}") }

func (SSHA) Verify(hashed, plain, _ string) bool {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hashed, "{SSHA}"))
	if err != nil || len(decoded) < sha1.Size {
		return false
	}
	digest := decoded[:sha1.Size]
	salt := decoded[sha1.Size:]
	sum := sha1.Sum(append([]byte(plain), salt...))
	return subtle.ConstantTimeCompare(digest, sum[:]) == 1
}
