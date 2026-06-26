// Package user holds the authenticated user value passed between the auth,
// subject and hydra layers.
package user

// User is an authenticated end-user. Attributes are the configured
// data_to_fetch columns (password/salt excluded) and become the OIDC id_token
// claims; Login is the value the user typed.
type User struct {
	Login      string
	Attributes map[string]string
}
