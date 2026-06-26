package auth

import (
	"context"
	"errors"
)

// ErrUserNotFound is returned when no row matches the supplied login.
var ErrUserNotFound = errors.New("user not found")

// Credentials is the raw row fetched for a login: the stored password hash, an
// optional salt, and the configured extra attributes (data_to_fetch).
type Credentials struct {
	HashedPassword string
	Salt           string
	HasSalt        bool
	Attributes     map[string]string
}

// UserRepository fetches stored credentials for a login. Implementations must
// return ErrUserNotFound (not a nil result) when the login is unknown.
type UserRepository interface {
	FetchByLogin(ctx context.Context, login string) (*Credentials, error)
}

// PasswordUpdater is an optional capability for repositories that can write back
// an upgraded password hash (used by opportunistic rehash).
type PasswordUpdater interface {
	UpdatePassword(ctx context.Context, login, hashedPassword string) error
}
