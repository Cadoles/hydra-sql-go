package httpx

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/config"
)

func req(remote, xff string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func TestResolveClientIP(t *testing.T) {
	trusted := parseTrustedProxies([]string{"10.0.0.0/8", "192.168.1.5"})

	cases := []struct {
		name    string
		remote  string
		xff     string
		trusted []string
		want    string
	}{
		{"no trusted proxies ignores XFF", "203.0.113.9:1234", "1.2.3.4", nil, "203.0.113.9"},
		{"untrusted peer ignores XFF", "203.0.113.9:1234", "1.2.3.4", []string{"10.0.0.0/8"}, "203.0.113.9"},
		{"trusted peer takes rightmost non-trusted", "10.1.2.3:5", "9.9.9.9, 8.8.8.8, 10.5.5.5", []string{"10.0.0.0/8"}, "8.8.8.8"},
		{"trusted peer, no XFF, uses peer", "10.1.2.3:5", "", []string{"10.0.0.0/8"}, "10.1.2.3"},
		{"all hops trusted falls back to leftmost", "10.1.2.3:5", "10.0.0.1, 10.0.0.2", []string{"10.0.0.0/8"}, "10.0.0.1"},
		{"bare-IP trusted proxy", "192.168.1.5:9", "7.7.7.7", []string{"192.168.1.5"}, "7.7.7.7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp := trusted
			if tc.trusted != nil {
				tp = parseTrustedProxies(tc.trusted)
			}
			if tc.trusted == nil && tc.name == "no trusted proxies ignores XFF" {
				tp = nil
			}
			got := resolveClientIP(req(tc.remote, tc.xff), tp)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSanitizeBasePath(t *testing.T) {
	cases := map[string]string{
		"/auth/sql":   "/auth/sql",
		"/auth/sql/":  "/auth/sql",
		"/":           "",
		"//evil.com":  "",
		"auth/sql":    "",
		"/a b":        "",
		`/a"x`:        "",
		"/v1.0/app_1": "/v1.0/app_1",
	}
	for in, want := range cases {
		if got := sanitizeBasePath(in); got != want {
			t.Errorf("sanitizeBasePath(%q) = %q, want %q", in, got, want)
		}
	}
}

// X-Forwarded-Prefix is honored regardless of peer trust (it only affects the
// sanitized, same-origin path of emitted URLs; the proxy sets it authoritatively).
func TestBasePathFromAnyPeer(t *testing.T) {
	s := New(Deps{
		Config: &config.Config{AppSecret: "x"},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	s.trustedProxies = parseTrustedProxies([]string{"10.0.0.0/8"})

	capture := func(remote, prefix string) string {
		var bp string
		h := s.realIP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { bp = BasePath(r) }))
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-Prefix", prefix)
		h.ServeHTTP(httptest.NewRecorder(), req)
		return bp
	}
	if got := capture("10.1.1.1:80", "/auth/sql"); got != "/auth/sql" {
		t.Errorf("trusted peer base path = %q, want /auth/sql", got)
	}
	if got := capture("203.0.113.9:80", "/auth/sql"); got != "/auth/sql" {
		t.Errorf("untrusted peer base path = %q, want /auth/sql (not gated)", got)
	}
	if got := capture("203.0.113.9:80", "//evil.com"); got != "" {
		t.Errorf("malicious prefix must be rejected by sanitizer, got %q", got)
	}
}

func TestClientIPMiddlewareStoresValue(t *testing.T) {
	s := New(Deps{
		Config: &config.Config{AppSecret: "x"},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	s.trustedProxies = parseTrustedProxies([]string{"10.0.0.0/8"})

	var seen string
	h := s.realIP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = ClientIP(r)
	}))
	h.ServeHTTP(httptest.NewRecorder(), req("10.1.1.1:80", "203.0.113.7"))
	if seen != "203.0.113.7" {
		t.Errorf("ClientIP = %q, want forwarded address", seen)
	}
}
