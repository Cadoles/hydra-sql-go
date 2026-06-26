// Package oidc holds OIDC helpers shared by the consent flow — chiefly mapping
// user attributes to id_token claims gated by the granted scopes.
package oidc

// defaultScope is used for any attribute without an explicit CLAIM_SCOPES entry.
const defaultScope = "profile"

// FilterClaims returns the subset of attrs whose mapped scope is among the
// granted scopes. An attribute with no entry in claimScopes is treated as
// belonging to the "profile" scope. The special "openid" scope grants no claims
// on its own. The result is nil when nothing qualifies (so the id_token carries
// only the subject).
func FilterClaims(attrs map[string]string, grantedScopes []string, claimScopes map[string]string) map[string]string {
	granted := make(map[string]struct{}, len(grantedScopes))
	for _, s := range grantedScopes {
		granted[s] = struct{}{}
	}

	var out map[string]string
	for attr, val := range attrs {
		scope := claimScopes[attr]
		if scope == "" {
			scope = defaultScope
		}
		if _, ok := granted[scope]; ok {
			if out == nil {
				out = make(map[string]string)
			}
			out[attr] = val
		}
	}
	return out
}

// CoerceAttributes converts Hydra's context (which decodes from JSON as
// map[string]any) back to map[string]string. Non-string values are
// skipped; callers only ever store string attributes.
func CoerceAttributes(ctx any) map[string]string {
	m, ok := ctx.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}
