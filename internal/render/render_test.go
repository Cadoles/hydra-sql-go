package render

import (
	"net/http/httptest"
	"strings"
	"testing"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/assets"
)

func TestRenderLoginTemplate(t *testing.T) {
	tmplFS, err := assets.Defaults("templates")
	if err != nil {
		t.Fatalf("Defaults: %v", err)
	}
	r, err := New(tmplFS)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	data := map[string]any{
		"Locale":     "fr",
		"T":          func(k string) string { return "T:" + k },
		"StaticPath": "/static",
		"Challenge":  "chal-1",
		"CSRFToken":  "csrf-1",
		"Login":      "alice",
		"Error":      "boom",
		"Locales":    []map[string]string{{"Code": "en", "URL": "/login?_locale=en"}},
		"Altcha":     map[string]any{"Enabled": false},
		"RememberMe": true,
		"BasePath":   "",
	}

	rec := httptest.NewRecorder()
	if err := r.Render(rec, 200, "login.html.tmpl", data); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{`value="chal-1"`, `value="csrf-1"`, `value="alice"`, "boom", "T:signin", "/login?_locale=en"} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered output missing %q", want)
		}
	}
}
