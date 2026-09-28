package hydra

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// newTestClient points an SDKClient at a stub Hydra admin server. It forces a
// JSON content-type on every response so the SDK decoder accepts the body.
func newTestClient(t *testing.T, h http.HandlerFunc) *SDKClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, "/admin", 5*time.Second, nil)
}

// newTestClientPrefix is like newTestClient but with a custom API path prefix.
func newTestClientPrefix(t *testing.T, prefix string, h http.HandlerFunc) *SDKClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, prefix, 5*time.Second, nil)
}

// TestPathPrefixStripsAdmin verifies the dispatcher mode hits /oauth2/... (no /admin).
func TestPathPrefixStripsAdmin(t *testing.T) {
	var gotPath string
	c := newTestClientPrefix(t, "", func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]any{
			"challenge":                       "c",
			"skip":                            false,
			"subject":                         "",
			"client":                          map[string]any{"client_id": "x"},
			"request_url":                     "http://x",
			"requested_scope":                 []string{},
			"requested_access_token_audience": []string{},
		})
	})
	if _, err := c.GetLoginRequest(context.Background(), "c"); err != nil {
		t.Fatalf("GetLoginRequest: %v", err)
	}
	if gotPath != "/oauth2/auth/requests/login" {
		t.Errorf("path = %q, want /oauth2/auth/requests/login (no /admin)", gotPath)
	}
}

func TestGetLoginRequest(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/oauth2/auth/requests/login" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("login_challenge"); got != "chal123" {
			t.Errorf("login_challenge = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"challenge":                       "chal123",
			"skip":                            false,
			"subject":                         "",
			"client":                          map[string]interface{}{"client_id": "c"},
			"request_url":                     "http://x",
			"requested_scope":                 []string{"openid"},
			"requested_access_token_audience": []string{},
			"oidc_context":                    map[string]interface{}{"ui_locales": []string{"en", "fr"}},
		})
	})

	got, err := c.GetLoginRequest(context.Background(), "chal123")
	if err != nil {
		t.Fatalf("GetLoginRequest: %v", err)
	}
	if got.Challenge != "chal123" || got.Skip {
		t.Errorf("unexpected login request %+v", got)
	}
	if len(got.UiLocales) != 2 || got.UiLocales[0] != "en" {
		t.Errorf("ui_locales = %v", got.UiLocales)
	}
}

func TestAcceptLoginSendsSubjectRememberContext(t *testing.T) {
	var body map[string]interface{}
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/oauth2/auth/requests/login/accept" || r.Method != http.MethodPut {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": "http://hydra/next"})
	})

	attrs := map[string]string{"email": "a@b.c", "firstname": "Al"}
	redirect, err := c.AcceptLogin(context.Background(), "chal123", LoginAccept{
		Subject: "subj-1", Context: attrs, Remember: true, RememberFor: 3600, AMR: []string{"pwd"},
	})
	if err != nil {
		t.Fatalf("AcceptLogin: %v", err)
	}
	if redirect != "http://hydra/next" {
		t.Errorf("redirect = %q", redirect)
	}
	if body["subject"] != "subj-1" {
		t.Errorf("subject = %v", body["subject"])
	}
	if body["remember"] != true {
		t.Errorf("remember = %v", body["remember"])
	}
	if body["remember_for"] != float64(3600) {
		t.Errorf("remember_for = %v", body["remember_for"])
	}
	if amr, ok := body["amr"].([]interface{}); !ok || len(amr) != 1 || amr[0] != "pwd" {
		t.Errorf("amr = %v, want [pwd]", body["amr"])
	}
	ctx, ok := body["context"].(map[string]interface{})
	if !ok || ctx["email"] != "a@b.c" {
		t.Errorf("context = %v", body["context"])
	}
}

func TestAcceptLoginRememberFalseOmitsRememberFor(t *testing.T) {
	var body map[string]interface{}
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": "x"})
	})
	if _, err := c.AcceptLogin(context.Background(), "c", LoginAccept{Subject: "s"}); err != nil {
		t.Fatalf("AcceptLogin: %v", err)
	}
	if body["remember"] != false {
		t.Errorf("remember = %v, want false", body["remember"])
	}
	if _, ok := body["remember_for"]; ok {
		t.Errorf("remember_for should be omitted when 0, got %v", body["remember_for"])
	}
	if _, ok := body["amr"]; ok {
		t.Errorf("amr should be omitted when empty, got %v", body["amr"])
	}
}

func TestConsentRoundTripsContext(t *testing.T) {
	var acceptBody map[string]interface{}
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/admin/oauth2/auth/requests/consent" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"challenge":                       "cons1",
				"requested_scope":                 []string{"openid", "profile"},
				"requested_access_token_audience": []string{"https://api.example.com"},
				"context":                         map[string]interface{}{"email": "a@b.c"},
				"client":                          map[string]interface{}{"client_id": "c"},
				"request_url":                     "http://x",
				"skip":                            false,
				"subject":                         "subj-1",
			})
		case r.URL.Path == "/admin/oauth2/auth/requests/consent/accept" && r.Method == http.MethodPut:
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &acceptBody)
			_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": "http://hydra/done"})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})

	cr, err := c.GetConsentRequest(context.Background(), "cons1")
	if err != nil {
		t.Fatalf("GetConsentRequest: %v", err)
	}
	if len(cr.RequestedScope) != 2 {
		t.Errorf("scope = %v", cr.RequestedScope)
	}
	if len(cr.RequestedAccessTokenAudience) != 1 || cr.RequestedAccessTokenAudience[0] != "https://api.example.com" {
		t.Errorf("audience = %v", cr.RequestedAccessTokenAudience)
	}

	redirect, err := c.AcceptConsent(context.Background(), cr.Challenge, ConsentAccept{
		GrantScope:    cr.RequestedScope,
		GrantAudience: cr.RequestedAccessTokenAudience,
		IDToken:       cr.Context,
		Remember:      true,
	})
	if err != nil {
		t.Fatalf("AcceptConsent: %v", err)
	}
	if redirect != "http://hydra/done" {
		t.Errorf("redirect = %q", redirect)
	}
	session, _ := acceptBody["session"].(map[string]interface{})
	idToken, _ := session["id_token"].(map[string]interface{})
	if idToken["email"] != "a@b.c" {
		t.Errorf("id_token did not carry context: %v", acceptBody["session"])
	}
	if aud, ok := acceptBody["grant_access_token_audience"].([]interface{}); !ok || len(aud) != 1 {
		t.Errorf("grant_access_token_audience = %v", acceptBody["grant_access_token_audience"])
	}
	if acceptBody["remember"] != true {
		t.Errorf("consent remember = %v, want true", acceptBody["remember"])
	}
}

func TestRejectConsent(t *testing.T) {
	var body map[string]interface{}
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/oauth2/auth/requests/consent/reject" || r.Method != http.MethodPut {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": "http://hydra/denied"})
	})
	redirect, err := c.RejectConsent(context.Background(), "cons1", "access_denied", "user denied")
	if err != nil {
		t.Fatalf("RejectConsent: %v", err)
	}
	if redirect != "http://hydra/denied" {
		t.Errorf("redirect = %q", redirect)
	}
	if body["error"] != "access_denied" || body["error_description"] != "user denied" {
		t.Errorf("reject body = %v", body)
	}
}

func TestLogoutFetchThenAccept(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/oauth2/auth/requests/logout":
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": "lo1"})
		case "/admin/oauth2/auth/requests/logout/accept":
			_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": "http://hydra/bye"})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})

	ch, err := c.GetLogoutRequest(context.Background(), "lo1")
	if err != nil || ch != "lo1" {
		t.Fatalf("GetLogoutRequest: ch=%q err=%v", ch, err)
	}
	redirect, err := c.AcceptLogout(context.Background(), ch)
	if err != nil || redirect != "http://hydra/bye" {
		t.Fatalf("AcceptLogout: redirect=%q err=%v", redirect, err)
	}
}

func TestAPIErrorOnNon2xx(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	})
	if _, err := c.GetLoginRequest(context.Background(), "missing"); err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestAPIErrClassification(t *testing.T) {
	boom := errors.New("dial tcp: connection refused")

	cases := []struct {
		name   string
		status int // 0 = no response at all
		err    error
		want   error // nil = no error expected
	}{
		{"unknown challenge", http.StatusNotFound, errors.New("404"), ErrChallengeNotFound},
		{"challenge gone", http.StatusGone, errors.New("410"), ErrChallengeNotFound},
		{"hydra broken", http.StatusInternalServerError, errors.New("500"), ErrUnavailable},
		{"hydra down", http.StatusServiceUnavailable, nil, ErrUnavailable},
		{"no response at all", 0, boom, ErrUnavailable},
		{"success", http.StatusOK, nil, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var resp *http.Response
			if tc.status != 0 {
				resp = &http.Response{StatusCode: tc.status}
			}

			got := apiErr("op", resp, tc.err)

			if tc.want == nil {
				if got != nil {
					t.Fatalf("apiErr = %v, want nil", got)
				}
				return
			}
			if !errors.Is(got, tc.want) {
				t.Fatalf("apiErr = %v, want errors.Is(..., %v)", got, tc.want)
			}
		})
	}
}

// A 4xx that is not 404/410 must not pass as success.
func TestAPIErrOtherClientErrorIsUnclassified(t *testing.T) {
	got := apiErr("op", &http.Response{StatusCode: http.StatusConflict}, nil)
	if got == nil {
		t.Fatal("apiErr = nil, want an error for 409")
	}
	if errors.Is(got, ErrChallengeNotFound) || errors.Is(got, ErrUnavailable) {
		t.Fatalf("apiErr = %v, want neither sentinel", got)
	}
}

// A 410 carries the way back to the client that started the flow; a 404 does not.
func TestGoneChallengeKeepsRedirectTo(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   map[string]any
		want   string
	}{
		{"gone with redirect", http.StatusGone, map[string]any{"redirect_to": "https://partner.example/cb?error=login_required"}, "https://partner.example/cb?error=login_required"},
		{"not found", http.StatusNotFound, map[string]any{"error": "Not Found", "status_code": 404}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(tc.body)
			})
			_, err := c.GetLoginRequest(context.Background(), "c")
			if !errors.Is(err, ErrChallengeNotFound) {
				t.Fatalf("err = %v, want ErrChallengeNotFound", err)
			}
			if got := RedirectTo(err); got != tc.want {
				t.Errorf("RedirectTo = %q, want %q", got, tc.want)
			}
		})
	}
}
