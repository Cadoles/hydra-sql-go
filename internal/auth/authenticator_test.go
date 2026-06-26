package auth

import (
	"context"
	"errors"
	"testing"
)

type fakeRepo struct {
	creds *Credentials
	err   error
}

func (f fakeRepo) FetchByLogin(context.Context, string) (*Credentials, error) {
	return f.creds, f.err
}

type fakeVerifier struct {
	ok          bool
	dummyCalled bool
}

func (f *fakeVerifier) Verify(_, _, _ string) bool { return f.ok }
func (f *fakeVerifier) VerifyDummy(string) bool    { f.dummyCalled = true; return false }

func TestAuthenticateSuccess(t *testing.T) {
	repo := fakeRepo{creds: &Credentials{HashedPassword: "h", Attributes: map[string]string{"email": "a@b.c"}}}
	a := NewAuthenticator(repo, &fakeVerifier{ok: true})

	u, err := a.Authenticate(context.Background(), "A@B.C", "pw")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if u.Login != "a@b.c" {
		t.Errorf("login not lower-cased: %q", u.Login)
	}
	if u.Attributes["email"] != "a@b.c" {
		t.Errorf("attributes = %v", u.Attributes)
	}
}

func TestAuthenticateBadPassword(t *testing.T) {
	repo := fakeRepo{creds: &Credentials{HashedPassword: "h"}}
	a := NewAuthenticator(repo, &fakeVerifier{ok: false})
	if _, err := a.Authenticate(context.Background(), "a", "pw"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
}

func TestAuthenticateUserNotFoundRunsDummy(t *testing.T) {
	v := &fakeVerifier{ok: true} // would succeed, but user is absent
	a := NewAuthenticator(fakeRepo{err: ErrUserNotFound}, v)
	_, err := a.Authenticate(context.Background(), "ghost", "pw")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
	if !v.dummyCalled {
		t.Error("expected dummy verify on user-not-found (timing defense)")
	}
}

func TestAttributesFor(t *testing.T) {
	repo := fakeRepo{creds: &Credentials{HashedPassword: "h", Attributes: map[string]string{"email": "a@b.c"}}}
	a := NewAuthenticator(repo, &fakeVerifier{})
	attrs, err := a.AttributesFor(context.Background(), "A@B.C")
	if err != nil {
		t.Fatalf("AttributesFor: %v", err)
	}
	if attrs["email"] != "a@b.c" {
		t.Errorf("attrs = %v", attrs)
	}
}

func TestAttributesForNotFound(t *testing.T) {
	a := NewAuthenticator(fakeRepo{err: ErrUserNotFound}, &fakeVerifier{})
	if _, err := a.AttributesFor(context.Background(), "ghost"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("err = %v, want ErrUserNotFound", err)
	}
}

func TestAuthenticateTechnicalError(t *testing.T) {
	a := NewAuthenticator(fakeRepo{err: errors.New("db down")}, &fakeVerifier{})
	if _, err := a.Authenticate(context.Background(), "a", "pw"); !errors.Is(err, ErrTechnical) {
		t.Fatalf("err = %v, want ErrTechnical", err)
	}
}
