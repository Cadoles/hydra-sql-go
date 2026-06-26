package auth

import (
	"context"
	"strings"
	"testing"
)

// rehashVerifier verifies anything and treats non-bcrypt hashes as upgradeable.
type rehashVerifier struct{}

func (rehashVerifier) Verify(_, _, _ string) bool         { return true }
func (rehashVerifier) VerifyDummy(string) bool            { return false }
func (rehashVerifier) NeedsRehash(hashed string) bool     { return !strings.HasPrefix(hashed, "$2") }
func (rehashVerifier) Rehash(_, _ string) (string, error) { return "$2y$bcrypt-new", nil }

type updatableRepo struct {
	creds   *Credentials
	updated map[string]string
}

func (r *updatableRepo) FetchByLogin(context.Context, string) (*Credentials, error) {
	return r.creds, nil
}
func (r *updatableRepo) UpdatePassword(_ context.Context, login, hash string) error {
	if r.updated == nil {
		r.updated = map[string]string{}
	}
	r.updated[login] = hash
	return nil
}

func TestRehashUpgradesLegacyHash(t *testing.T) {
	repo := &updatableRepo{creds: &Credentials{HashedPassword: "deadbeef-sha256"}}
	a := NewAuthenticator(repo, rehashVerifier{}).WithRehash(true)

	if _, err := a.Authenticate(context.Background(), "user@x", "pw"); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if repo.updated["user@x"] != "$2y$bcrypt-new" {
		t.Errorf("expected legacy hash upgraded, got %v", repo.updated)
	}
}

func TestRehashSkippedForBcrypt(t *testing.T) {
	repo := &updatableRepo{creds: &Credentials{HashedPassword: "$2y$alreadybcrypt"}}
	a := NewAuthenticator(repo, rehashVerifier{}).WithRehash(true)
	if _, err := a.Authenticate(context.Background(), "user@x", "pw"); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if len(repo.updated) != 0 {
		t.Errorf("bcrypt hash must not be rehashed, got %v", repo.updated)
	}
}

func TestRehashDisabledByDefault(t *testing.T) {
	repo := &updatableRepo{creds: &Credentials{HashedPassword: "legacy"}}
	a := NewAuthenticator(repo, rehashVerifier{}) // no WithRehash
	if _, err := a.Authenticate(context.Background(), "user@x", "pw"); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if len(repo.updated) != 0 {
		t.Errorf("rehash must be off by default, got %v", repo.updated)
	}
}
