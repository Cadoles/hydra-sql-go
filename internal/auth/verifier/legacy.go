package verifier

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"hash"
	"strings"
)

// Legacy verifies an unsalted-by-format hex digest (the salt/pepper come from
// the SECURITY_PATTERN, applied into `completed`). Each instance is pinned to
// one algorithm and identified by its hex length, so formats never overlap.
type Legacy struct {
	name   string
	newFn  func() hash.Hash
	hexLen int
}

func (l Legacy) Name() string { return l.name }

// Matches recognizes a hex string of exactly this algorithm's digest length.
func (l Legacy) Matches(hashed string) bool {
	if len(hashed) != l.hexLen {
		return false
	}
	_, err := hex.DecodeString(hashed)
	return err == nil
}

func (l Legacy) Verify(hashed, _, completed string) bool {
	h := l.newFn()
	h.Write([]byte(completed))
	sum := hex.EncodeToString(h.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(hashed)), []byte(sum)) == 1
}

// legacyByName returns the pinned legacy verifier for a known algorithm name.
func legacyByName(name string) (Legacy, bool) {
	switch name {
	case "md5":
		return Legacy{name: "md5", newFn: md5.New, hexLen: 32}, true
	case "sha1":
		return Legacy{name: "sha1", newFn: sha1.New, hexLen: 40}, true
	case "sha224":
		return Legacy{name: "sha224", newFn: sha256.New224, hexLen: 56}, true
	case "sha256":
		return Legacy{name: "sha256", newFn: sha256.New, hexLen: 64}, true
	case "sha384":
		return Legacy{name: "sha384", newFn: sha512.New384, hexLen: 96}, true
	case "sha512":
		return Legacy{name: "sha512", newFn: sha512.New, hexLen: 128}, true
	default:
		return Legacy{}, false
	}
}
