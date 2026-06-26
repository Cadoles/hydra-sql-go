package verifier

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

const testPassword = "123456"

// sha256 of "123456" with no salt/pepper — matches the test2 user in the
// original app's readme.
const sha256Of123456 = "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"

func newRegistry(t *testing.T, pattern, pepper string) *Registry {
	t.Helper()
	r, err := NewRegistry([]string{"ssha", "bcrypt", "sha256", "sha512"}, pattern, pepper)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return r
}

func makeSSHA(password, salt string) string {
	sum := sha1.Sum(append([]byte(password), []byte(salt)...))
	return "{SSHA}" + base64.StdEncoding.EncodeToString(append(sum[:], []byte(salt)...))
}

// The three readme test users, all password "123456".
func TestGoldenVectors(t *testing.T) {
	r := newRegistry(t, "", "") // empty pattern → plain password only

	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	sshaHash := makeSSHA(testPassword, "saltyseadog")

	cases := []struct {
		name, hashed string
	}{
		{"bcrypt", string(bcryptHash)},
		{"sha256", sha256Of123456},
		{"ssha", sshaHash},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !r.Verify(tc.hashed, testPassword, "") {
				t.Errorf("expected %s hash to verify", tc.name)
			}
			if r.Verify(tc.hashed, "wrong-password", "") {
				t.Errorf("expected %s hash to reject wrong password", tc.name)
			}
		})
	}
}

func TestEmptyPasswordRejected(t *testing.T) {
	r := newRegistry(t, "", "")
	if r.Verify(sha256Of123456, "", "") {
		t.Error("empty password must not verify")
	}
}

func TestPatternAppliesSaltAndPepper(t *testing.T) {
	// pattern password,salt,pepper → completed = "123456" + "NaCl" + "pep"
	completed := testPassword + "NaCl" + "pep"
	sum := sha256.Sum256([]byte(completed))
	hashed := hex.EncodeToString(sum[:])

	r := newRegistry(t, "password,salt,pepper", "pep")
	if !r.Verify(hashed, testPassword, "NaCl") {
		t.Error("expected verify with salt+pepper pattern")
	}
	// Without the salt the completed string differs → must fail.
	if r.Verify(hashed, testPassword, "") {
		t.Error("expected failure when salt missing")
	}
}

func TestUnknownAlgoRejectedAtBuild(t *testing.T) {
	if _, err := NewRegistry([]string{"bcrypt", "rot13"}, "", ""); err == nil {
		t.Fatal("expected error for unknown algorithm")
	}
}

func TestVerifyDummyAlwaysFalse(t *testing.T) {
	r := newRegistry(t, "", "")
	if r.VerifyDummy("anything") {
		t.Error("VerifyDummy must return false")
	}
}

func TestLengthBasedFormatsDoNotCollide(t *testing.T) {
	// A sha256 digest must not be matched by the sha512 verifier and vice versa.
	if (Legacy{hexLen: 128}).Matches(sha256Of123456) {
		t.Error("sha512 verifier matched a sha256-length hash")
	}
}
