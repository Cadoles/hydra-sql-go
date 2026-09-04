package verifier

import "testing"

// Golden vectors produced by PHP 8.4's password_hash() in the deployment's base
// image, for testPassword ("123456") with m=65536,t=4,p=1 — the parameters the
// portal's stored hashes actually use.
const (
	phpArgon2idOf123456 = "$argon2id$v=19$m=65536,t=4,p=1$eFJ5LzBRakpFT2hsa1VxYg$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"
	phpArgon2iOf123456  = "$argon2i$v=19$m=65536,t=4,p=1$b2JzbjExR0ozanNBVmZZMQ$2ECui3lOvxD7upWlCmrepCTcmuxnOZ6MvWJXf1Huntw"
)

func TestArgon2GoldenVectors(t *testing.T) {
	r, err := NewRegistry([]string{"argon2id", "argon2i"}, "", "")
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	for _, tc := range []struct {
		name string
		hash string
	}{
		{"argon2id", phpArgon2idOf123456},
		{"argon2i", phpArgon2iOf123456},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !r.Verify(tc.hash, testPassword, "") {
				t.Error("correct password rejected")
			}
			if r.Verify(tc.hash, "wrong-password", "") {
				t.Error("wrong password accepted")
			}
		})
	}
}

// The variants must not verify each other's hashes: same parameters and salt
// length, different KDF.
func TestArgon2VariantsDoNotCollide(t *testing.T) {
	id, _ := argon2ByName("argon2id")
	i, _ := argon2ByName("argon2i")

	if id.Matches(phpArgon2iOf123456) {
		t.Error("argon2id matched an argon2i hash")
	}
	if i.Matches(phpArgon2idOf123456) {
		t.Error("argon2i matched an argon2id hash")
	}
	// A registry holding only argon2i must reject the argon2id hash outright.
	r, err := NewRegistry([]string{"argon2i"}, "", "")
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if r.Verify(phpArgon2idOf123456, testPassword, "") {
		t.Error("argon2i registry accepted an argon2id hash")
	}
}

// A hash the parser cannot fully understand must fail closed rather than be
// verified under guessed parameters.
func TestArgon2MalformedRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		hash string
	}{
		{"unsupported version", "$argon2id$v=16$m=65536,t=4,p=1$eFJ5LzBRakpFT2hsa1VxYg$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"},
		{"missing version", "$argon2id$m=65536,t=4,p=1$eFJ5LzBRakpFT2hsa1VxYg$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"},
		{"missing threads", "$argon2id$v=19$m=65536,t=4$eFJ5LzBRakpFT2hsa1VxYg$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"},
		{"unknown parameter", "$argon2id$v=19$m=65536,t=4,p=1,keyid=xx$eFJ5LzBRakpFT2hsa1VxYg$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"},
		{"zero memory", "$argon2id$v=19$m=0,t=4,p=1$eFJ5LzBRakpFT2hsa1VxYg$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"},
		{"memory over cap", "$argon2id$v=19$m=4294967295,t=4,p=1$eFJ5LzBRakpFT2hsa1VxYg$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"},
		{"non-numeric cost", "$argon2id$v=19$m=abc,t=4,p=1$eFJ5LzBRakpFT2hsa1VxYg$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"},
		{"bad base64 salt", "$argon2id$v=19$m=65536,t=4,p=1$!!!!$CeW1HJywvAc/F5zBaMoGB9rdm6yfVeLF4AyOaw/lK2s"},
		{"empty digest", "$argon2id$v=19$m=65536,t=4,p=1$eFJ5LzBRakpFT2hsa1VxYg$"},
		{"truncated", "$argon2id$v=19$m=65536,t=4,p=1$eFJ5LzBRakpFT2hsa1VxYg"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := argon2ByName("argon2id")
			if v.Matches(tc.hash) && v.Verify(tc.hash, testPassword, testPassword) {
				t.Error("malformed hash verified")
			}
		})
	}
}

// argon2 hashes the pattern-completed password (like bcrypt), not the raw one.
func TestArgon2AppliesPattern(t *testing.T) {
	// Vector for "123456" with an empty salt column and pepper "" — the portal's
	// configuration, where completed == plain.
	r, err := NewRegistry([]string{"argon2id"}, "password,salt,pepper", "")
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if !r.Verify(phpArgon2idOf123456, testPassword, "") {
		t.Error("empty salt and pepper should leave the password unchanged")
	}
	// A non-empty pepper changes the hashed string, so the same hash must fail.
	peppered, err := NewRegistry([]string{"argon2id"}, "password,salt,pepper", "some-pepper")
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if peppered.Verify(phpArgon2idOf123456, testPassword, "") {
		t.Error("pepper was not applied before hashing")
	}
}

// Rehashing an argon2 hash to bcrypt would weaken it.
func TestArgon2NotRehashed(t *testing.T) {
	r, err := NewRegistry([]string{"argon2id", "bcrypt"}, "", "")
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	for _, hashed := range []string{phpArgon2idOf123456, phpArgon2iOf123456} {
		if r.NeedsRehash(hashed) {
			t.Errorf("argon2 hash marked for rehash: %.20s…", hashed)
		}
	}
}
