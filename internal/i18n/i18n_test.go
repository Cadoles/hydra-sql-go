package i18n

import (
	"testing"
	"testing/fstest"
)

func testCatalog(t *testing.T) *Catalog {
	t.Helper()
	fsys := fstest.MapFS{
		"messages.fr.json": {Data: []byte(`{"title":"Connexion","only_fr":"FR"}`)},
		"messages.en.json": {Data: []byte(`{"title":"Login"}`)},
	}
	c, err := Load(fsys, []string{"fr", "en"}, "fr")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestTranslationAndFallback(t *testing.T) {
	c := testCatalog(t)
	if got := c.T("en", "title"); got != "Login" {
		t.Errorf("en title = %q", got)
	}
	// Missing key in en falls back to default locale (fr).
	if got := c.T("en", "only_fr"); got != "FR" {
		t.Errorf("fallback to default = %q", got)
	}
	// Unknown key returns the key itself.
	if got := c.T("fr", "nope"); got != "nope" {
		t.Errorf("unknown key = %q", got)
	}
}

func TestResolvePrecedence(t *testing.T) {
	c := testCatalog(t)
	cases := []struct {
		name   string
		param  string
		ui     []string
		cookie string
		want   string
	}{
		{"param wins", "en", []string{"fr"}, "fr", "en"},
		{"ui_locales when no param", "", []string{"xx", "en"}, "fr", "en"},
		{"cookie when no param/ui", "", nil, "en", "en"},
		{"default when nothing", "", nil, "", "fr"},
		{"unsupported param ignored", "de", nil, "", "fr"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.Resolve(tc.param, tc.ui, tc.cookie); got != tc.want {
				t.Errorf("Resolve = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoadMissingDefaultFails(t *testing.T) {
	fsys := fstest.MapFS{"messages.en.json": {Data: []byte(`{}`)}}
	if _, err := Load(fsys, []string{"en"}, "fr"); err == nil {
		t.Fatal("expected error when default locale missing")
	}
}
