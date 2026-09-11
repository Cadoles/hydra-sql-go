package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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

// Rehasher is an optional capability for verifiers that can upgrade a legacy
// hash to a modern one after a successful login.
type Rehasher interface {
	NeedsRehash(hashed string) bool
	Rehash(plain, salt string) (string, error)
}

// Authenticator authenticates a login/password against the user repository.
type Authenticator struct {
	repo     UserRepository
	verifier PasswordVerifier
	rehash   bool
	logger   *slog.Logger
}

// NewAuthenticator wires a repository and password verifier.
func NewAuthenticator(repo UserRepository, verifier PasswordVerifier) *Authenticator {
	return &Authenticator{repo: repo, verifier: verifier, logger: slog.Default()}
}

// WithRehash enables opportunistic rehashing of legacy password hashes on
// successful login. It is a no-op unless the verifier implements Rehasher and
// the repository implements PasswordUpdater.
func (a *Authenticator) WithRehash(enabled bool) *Authenticator {
	a.rehash = enabled
	return a
}

// Authenticate returns the authenticated user, or ErrInvalidCredentials /
// ErrTechnical. The login is lower-cased before lookup, matching the original.
func (a *Authenticator) Authenticate(ctx context.Context, login, password string) (*user.User, error) {
	login = strings.ToLower(login)
	a.logger.Debug("authenticating", "login", login)

	creds, err := a.repo.FetchByLogin(ctx, login)
	switch {
	case errors.Is(err, ErrUserNotFound):
		// Spend comparable time so timing does not reveal that the user is absent.
		a.verifier.VerifyDummy(password)
		a.logger.Warn("user not found", "login", login)
		return nil, ErrInvalidCredentials
	case err != nil:
		a.logger.Error("fetch credentials failed", "login", login, "err", err)
		return nil, fmt.Errorf("%w: %v", ErrTechnical, err)
	}

	if !a.verifier.Verify(creds.HashedPassword, password, creds.Salt) {
		a.logger.Warn("password verification failed", "login", login)
		return nil, ErrInvalidCredentials
	}

	a.logger.Info("user authenticated", "login", login)

	if a.rehash {
		a.maybeRehash(ctx, login, password, creds)
	}

	return &user.User{Login: login, Attributes: creds.Attributes}, nil
}

// AttributesFor fetches a user's attributes by login WITHOUT verifying a
// password. Used to repopulate id_token claims when Hydra skips login (the user
// is already authenticated). Returns ErrUserNotFound if the login is unknown —
// e.g. when a subject_rewrite_expression makes the subject differ from the login.
func (a *Authenticator) AttributesFor(ctx context.Context, login string) (map[string]string, error) {
	creds, err := a.repo.FetchByLogin(ctx, strings.ToLower(login))
	if err != nil {
		return nil, err
	}
	return creds.Attributes, nil
}

// maybeRehash upgrades a legacy hash to bcrypt after a successful login.
// Best-effort: any failure is logged but never fails the login.
func (a *Authenticator) maybeRehash(ctx context.Context, login, password string, creds *Credentials) {
	rehasher, ok := a.verifier.(Rehasher)
	if !ok || !rehasher.NeedsRehash(creds.HashedPassword) {
		return
	}
	updater, ok := a.repo.(PasswordUpdater)
	if !ok {
		return
	}
	newHash, err := rehasher.Rehash(password, creds.Salt)
	if err != nil {
		a.logger.Warn("rehash failed", "err", err)
		return
	}
	if err := updater.UpdatePassword(ctx, login, newHash); err != nil {
		a.logger.Warn("rehash update failed", "err", err)
	}
}
