package verifier

import (
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2 verifies PHC-encoded argon2 hashes, the format PHP's password_hash()
// emits for PASSWORD_ARGON2ID / PASSWORD_ARGON2I:
//
//	$argon2id$v=19$m=65536,t=4,p=1$<base64 salt>$<base64 hash>
//
// Each instance is pinned to one variant so argon2i and argon2id never verify
// each other's hashes. Like bcrypt, it checks the pattern-completed password.
type Argon2 struct {
	name   string
	prefix string
	keyFn  func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte
}

// Upper bounds on the cost parameters read out of a stored hash. A row with
// absurd values would otherwise let a single login attempt allocate gigabytes.
const (
	maxArgon2Memory  = 1 << 20 // KiB, i.e. 1 GiB
	maxArgon2Time    = 16
	maxArgon2KeyLen  = 1024
	maxArgon2SaltLen = 1024
)

func (a Argon2) Name() string { return a.name }

// Matches recognizes this variant's PHC prefix. The trailing "$" is what keeps
// "$argon2i$" from also matching an "$argon2id$" hash.
func (a Argon2) Matches(hashed string) bool { return strings.HasPrefix(hashed, a.prefix) }

func (a Argon2) Verify(hashed, _, completed string) bool {
	memory, time, threads, salt, digest, ok := parseArgon2PHC(hashed)
	if !ok {
		return false
	}
	sum := a.keyFn([]byte(completed), salt, time, memory, threads, uint32(len(digest)))
	return subtle.ConstantTimeCompare(digest, sum) == 1
}

// parseArgon2PHC splits "$argon2xx$v=19$m=…,t=…,p=…$salt$hash" into its cost
// parameters and decoded byte slices. Anything unexpected yields ok=false
// rather than a guess: a malformed hash must fail closed.
func parseArgon2PHC(hashed string) (memory, time uint32, threads uint8, salt, digest []byte, ok bool) {
	// Leading "$" makes the first field empty; variant is checked by Matches.
	parts := strings.Split(hashed, "$")
	if len(parts) != 6 {
		return 0, 0, 0, nil, nil, false
	}

	// x/crypto implements version 0x13 only.
	rawVersion, found := strings.CutPrefix(parts[2], "v=")
	if !found {
		return 0, 0, 0, nil, nil, false
	}
	if version, err := strconv.Atoi(rawVersion); err != nil || version != argon2.Version {
		return 0, 0, 0, nil, nil, false
	}

	var m, t, p uint64
	var seenM, seenT, seenP bool
	for _, param := range strings.Split(parts[3], ",") {
		key, value, found := strings.Cut(param, "=")
		if !found {
			return 0, 0, 0, nil, nil, false
		}
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return 0, 0, 0, nil, nil, false
		}
		switch key {
		case "m":
			m, seenM = n, true
		case "t":
			t, seenT = n, true
		case "p":
			p, seenP = n, true
		default:
			// Unknown parameter (e.g. keyid/data): refuse rather than ignore.
			return 0, 0, 0, nil, nil, false
		}
	}
	if !seenM || !seenT || !seenP {
		return 0, 0, 0, nil, nil, false
	}
	if m == 0 || m > maxArgon2Memory || t == 0 || t > maxArgon2Time || p == 0 || p > 255 {
		return 0, 0, 0, nil, nil, false
	}

	if salt, ok = decodeArgon2Base64(parts[4], maxArgon2SaltLen); !ok || len(salt) == 0 {
		return 0, 0, 0, nil, nil, false
	}
	if digest, ok = decodeArgon2Base64(parts[5], maxArgon2KeyLen); !ok || len(digest) < 4 {
		return 0, 0, 0, nil, nil, false
	}

	return uint32(m), uint32(t), uint8(p), salt, digest, true
}

// decodeArgon2Base64 decodes the unpadded standard base64 the PHC format uses,
// tolerating padding from other producers. The length cap runs before decoding
// so an oversized field is rejected without allocating it.
func decodeArgon2Base64(s string, maxLen int) ([]byte, bool) {
	if len(s) > base64.StdEncoding.EncodedLen(maxLen) {
		return nil, false
	}
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, false
	}
	return b, true
}

// argon2ByName returns the pinned argon2 verifier for a known variant. argon2d
// is deliberately absent: x/crypto does not implement it, and PHP never emits it.
func argon2ByName(name string) (Argon2, bool) {
	switch name {
	case "argon2id":
		return Argon2{name: "argon2id", prefix: "$argon2id$", keyFn: argon2.IDKey}, true
	case "argon2i":
		return Argon2{name: "argon2i", prefix: "$argon2i$", keyFn: argon2.Key}, true
	default:
		return Argon2{}, false
	}
}
