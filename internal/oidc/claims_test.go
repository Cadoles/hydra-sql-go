package oidc

import (
	"reflect"
	"testing"
)

func TestFilterClaims(t *testing.T) {
	attrs := map[string]string{"email": "a@b.c", "lastname": "Doe", "firstname": "Jane"}
	claimScopes := map[string]string{"email": "email", "lastname": "profile", "firstname": "profile"}

	cases := []struct {
		name    string
		granted []string
		want    map[string]string
	}{
		{"openid only → no claims", []string{"openid"}, nil},
		{"email scope → email only", []string{"openid", "email"}, map[string]string{"email": "a@b.c"}},
		{"profile scope → names only", []string{"openid", "profile"}, map[string]string{"lastname": "Doe", "firstname": "Jane"}},
		{"both → all", []string{"email", "profile"}, attrs},
		{"nothing granted → nil", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FilterClaims(attrs, tc.granted, claimScopes)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFilterClaimsUnmappedDefaultsToProfile(t *testing.T) {
	attrs := map[string]string{"nickname": "jd"}
	// No mapping for "nickname" → defaults to profile.
	if got := FilterClaims(attrs, []string{"profile"}, nil); got["nickname"] != "jd" {
		t.Errorf("unmapped attr not treated as profile: %v", got)
	}
	if got := FilterClaims(attrs, []string{"email"}, nil); got != nil {
		t.Errorf("unmapped attr leaked under email scope: %v", got)
	}
}

func TestCoerceAttributes(t *testing.T) {
	ctx := map[string]any{"email": "a@b.c", "n": 5, "ok": true}
	got := CoerceAttributes(ctx)
	if got["email"] != "a@b.c" {
		t.Errorf("email = %q", got["email"])
	}
	if _, ok := got["n"]; ok {
		t.Error("non-string value should be skipped")
	}
	if CoerceAttributes(nil) != nil {
		t.Error("nil context → nil")
	}
}
