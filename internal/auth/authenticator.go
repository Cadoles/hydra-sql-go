package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/user"
)

// ErrInvalidCredentials means the login or password was wrong (shown to the
// user as a generic error). ErrTechnical means an infrastructure failure.
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrTechnical          = errors.New("technical error")
)

// PasswordVerifier checks a plaintext password against a stored hash, and can
// burn equivalent time on a miss to avoid leaking account existence.
type PasswordVerifier interface {
	Verify(hashed, plain, salt string) bool
	VerifyDummy(plain string) bool
}

// Authenticator authenticates a login/password against the user repository.
type Authenticator struct {
	repo     UserRepository
	verifier PasswordVerifier
}

// NewAuthenticator wires a repository and password verifier.
func NewAuthenticator(repo UserRepository, verifier PasswordVerifier) *Authenticator {
	return &Authenticator{repo: repo, verifier: verifier}
}

// Authenticate returns the authenticated user, or ErrInvalidCredentials /
// ErrTechnical. The login is lower-cased before lookup, matching the original.
func (a *Authenticator) Authenticate(ctx context.Context, login, password string) (*user.User, error) {
	login = strings.ToLower(login)

	creds, err := a.repo.FetchByLogin(ctx, login)
	switch {
	case errors.Is(err, ErrUserNotFound):
		// Spend comparable time so timing does not reveal that the user is absent.
		a.verifier.VerifyDummy(password)
		return nil, ErrInvalidCredentials
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrTechnical, err)
	}

	if !a.verifier.Verify(creds.HashedPassword, password, creds.Salt) {
		return nil, ErrInvalidCredentials
	}

	return &user.User{Login: login, Attributes: creds.Attributes}, nil
}
