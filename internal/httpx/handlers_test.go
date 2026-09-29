package httpx

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/assets"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/auth"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/captcha"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/config"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/hydra"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/i18n"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/ratelimit"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/render"
)

// --- fakes ---

type fakeHydra struct {
	login            *hydra.LoginRequest
	loginErr         error
	consent          *hydra.ConsentRequest
	consentErr       error
	acceptLogin      hydra.LoginAccept
	acceptConsent    hydra.ConsentAccept
	rejectConsentErr string
}

func (f *fakeHydra) GetLoginRequest(context.Context, string) (*hydra.LoginRequest, error) {
	if f.loginErr != nil {
		return nil, f.loginErr
	}
	return f.login, nil
}
func (f *fakeHydra) AcceptLogin(_ context.Context, _ string, accept hydra.LoginAccept) (string, error) {
	f.acceptLogin = accept
	return "http://hydra/after-login", nil
}
func (f *fakeHydra) GetConsentRequest(context.Context, string) (*hydra.ConsentRequest, error) {
	if f.consentErr != nil {
		return nil, f.consentErr
	}
	return f.consent, nil
}
func (f *fakeHydra) AcceptConsent(_ context.Context, _ string, accept hydra.ConsentAccept) (string, error) {
	f.acceptConsent = accept
	return "http://hydra/after-consent", nil
}
func (f *fakeHydra) RejectConsent(_ context.Context, _, errID, _ string) (string, error) {
	f.rejectConsentErr = errID
	return "http://hydra/consent-denied", nil
}
func (f *fakeHydra) GetLogoutRequest(_ context.Context, c string) (string, error) { return c, nil }
func (f *fakeHydra) AcceptLogout(context.Context, string) (string, error) {
	return "http://hydra/after-logout", nil
}

type fakeRepo struct {
	creds *auth.Credentials
	err   error
}

func (f fakeRepo) FetchByLogin(context.Context, string) (*auth.Credentials, error) {
	return f.creds, f.err
}

type fakeVerifier struct{ ok bool }

func (f fakeVerifier) Verify(_, _, _ string) bool { return f.ok }
func (f fakeVerifier) VerifyDummy(string) bool    { return false }

// --- harness ---

func newServer(t *testing.T, h hydra.Client, repo auth.UserRepository, ok bool) *Server {
	t.Helper()
	trFS, _ := assets.Defaults("translations")
	cat, err := i18n.Load(trFS, []string{"fr", "en"}, "fr")
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	tmplFS, _ := assets.Defaults("templates")
	rnd, err := render.New(tmplFS)
	if err != nil {
		t.Fatalf("renderer: %v", err)
	}
	return New(Deps{
		Config: &config.Config{
			AppSecret:           "test-secret-test-secret-test-sec",
			BaseURL:             "http://localhost:8080",
			RememberMeEnabled:   true,
			AuthAMR:             []string{"pwd"},
			ConsentAutoAccept:   true,
			ConsentRemember:     true,
			FilterClaimsByScope: true,
			ClaimScopes:         map[string]string{"email": "email", "lastname": "profile", "firstname": "profile"},
		},
		Hydra:    h,
		Auth:     auth.NewAuthenticator(repo, fakeVerifier{ok: ok}),
		Catalog:  cat,
		Renderer: rnd,
		Captcha:  captcha.Noop{},
		Limiter:  ratelimit.Noop{},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func TestLoginGETMissingChallenge(t *testing.T) {
	s := newServer(t, &fakeHydra{}, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestLoginGETRendersForm(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1", Skip: false}}
	s := newServer(t, fh, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `value="c1"`) {
		t.Error("form missing challenge")
	}
	if !strings.Contains(rec.Body.String(), `name="csrf_token"`) {
		t.Error("form missing CSRF token field")
	}
}

func TestLoginGETSkipRepopulatesClaims(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1", Skip: true, Subject: "a@b.c"}}
	repo := fakeRepo{creds: &auth.Credentials{HashedPassword: "h", Attributes: map[string]string{"email": "a@b.c"}}}
	s := newServer(t, fh, repo, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if fh.acceptLogin.Subject != "a@b.c" {
		t.Errorf("accepted subject = %q", fh.acceptLogin.Subject)
	}
	attrs, ok := fh.acceptLogin.Context.(map[string]string)
	if !ok || attrs["email"] != "a@b.c" {
		t.Errorf("skip did not repopulate claims: %#v", fh.acceptLogin.Context)
	}
	if len(fh.acceptLogin.AMR) != 1 || fh.acceptLogin.AMR[0] != "pwd" {
		t.Errorf("amr = %v", fh.acceptLogin.AMR)
	}
}

func TestLoginGETSkipMissingUserStillAccepts(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1", Skip: true, Subject: "rewritten-subj"}}
	s := newServer(t, fh, fakeRepo{err: auth.ErrUserNotFound}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if fh.acceptLogin.Context != nil {
		t.Errorf("context should be nil on lookup miss, got %#v", fh.acceptLogin.Context)
	}
}

func TestLoginGETPrefixesURLs(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	s := newServer(t, fh, fakeRepo{}, true)
	s.trustedProxies = parseTrustedProxies([]string{"10.0.0.0/8"})

	req := httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil)
	req.RemoteAddr = "10.1.1.1:80"
	req.Header.Set("X-Forwarded-Prefix", "/auth/sql")
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, `action="/auth/sql/login"`) {
		t.Error("form action not prefixed")
	}
	if !strings.Contains(body, `href="/auth/sql/static/style.css"`) {
		t.Error("static path not prefixed")
	}
	if !strings.Contains(body, `/auth/sql/login?`) {
		t.Error("locale links not prefixed")
	}
}

func TestLoginGETPrefillsLoginHint(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1", LoginHint: "hint@example.com"}}
	s := newServer(t, fh, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil))
	if !strings.Contains(rec.Body.String(), `value="hint@example.com"`) {
		t.Error("login_hint not prefilled into the username field")
	}
}

func TestLoginPOSTSetsAMR(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	s := newServer(t, fh, fakeRepo{creds: &auth.Credentials{HashedPassword: "h"}}, true)
	postLogin(t, s, nil)
	if len(fh.acceptLogin.AMR) != 1 || fh.acceptLogin.AMR[0] != "pwd" {
		t.Errorf("amr = %v, want [pwd]", fh.acceptLogin.AMR)
	}
}

func TestLoginPOSTRejectsBadCSRF(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	s := newServer(t, fh, fakeRepo{}, true)
	form := url.Values{"login_challenge": {"c1"}, "csrf_token": {"garbage"}, "login": {"a"}, "password": {"p"}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestLoginPOSTSuccessAcceptsWithContext(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	repo := fakeRepo{creds: &auth.Credentials{HashedPassword: "h", Attributes: map[string]string{"email": "a@b.c"}}}
	s := newServer(t, fh, repo, true)

	form := url.Values{
		"login_challenge": {"c1"},
		"csrf_token":      {s.csrfToken("c1")},
		"login":           {"a@b.c"},
		"password":        {"123456"},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "http://hydra/after-login" {
		t.Errorf("redirect = %q", rec.Header().Get("Location"))
	}
	attrs, ok := fh.acceptLogin.Context.(map[string]string)
	if !ok || attrs["email"] != "a@b.c" {
		t.Errorf("context attrs not forwarded: %#v", fh.acceptLogin.Context)
	}
	if fh.acceptLogin.Subject != "a@b.c" {
		t.Errorf("subject = %q, want the login (subject is always the login)", fh.acceptLogin.Subject)
	}
}

func TestLoginPOSTBadCredentialsRerenders(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	s := newServer(t, fh, fakeRepo{creds: &auth.Credentials{HashedPassword: "h"}}, false)

	form := url.Values{
		"login_challenge": {"c1"},
		"csrf_token":      {s.csrfToken("c1")},
		"login":           {"a@b.c"},
		"password":        {"wrong"},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 re-render", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Identifiant ou mot de passe incorrect") {
		t.Error("missing login error message")
	}
	if !strings.Contains(rec.Body.String(), `value="a@b.c"`) {
		t.Error("login not preserved on re-render")
	}
}

func TestConsentForwardsScopedClaimsAndAudience(t *testing.T) {
	fh := &fakeHydra{consent: &hydra.ConsentRequest{
		Challenge:                    "cons1",
		RequestedScope:               []string{"openid", "email"},
		RequestedAccessTokenAudience: []string{"https://api"},
		Context:                      map[string]interface{}{"email": "a@b.c", "firstname": "Jane"},
	}}
	s := newServer(t, fh, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/consent?consent_challenge=cons1", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", rec.Code)
	}
	tok, ok := fh.acceptConsent.IDToken.(map[string]string)
	if !ok || tok["email"] != "a@b.c" {
		t.Errorf("email claim missing: %#v", fh.acceptConsent.IDToken)
	}
	// firstname maps to profile, which was NOT granted → must be filtered out.
	if _, leaked := tok["firstname"]; leaked {
		t.Error("firstname leaked without profile scope")
	}
	if len(fh.acceptConsent.GrantAudience) != 1 || fh.acceptConsent.GrantAudience[0] != "https://api" {
		t.Errorf("audience not granted: %v", fh.acceptConsent.GrantAudience)
	}
	if !fh.acceptConsent.Remember {
		t.Error("consent should be remembered")
	}
}

func TestConsentEmptyContextRefetchesBySubject(t *testing.T) {
	// Upstream (dispatcher) delivers an empty context; subject == login.
	fh := &fakeHydra{consent: &hydra.ConsentRequest{
		Challenge:      "cons1",
		Subject:        "a@b.c",
		RequestedScope: []string{"openid"},
		Context:        nil,
	}}
	repo := fakeRepo{creds: &auth.Credentials{HashedPassword: "h", Attributes: map[string]string{"mail": "a@b.c", "idpve": "42"}}}
	s := newServer(t, fh, repo, true)
	s.Config.FilterClaimsByScope = false

	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/consent?consent_challenge=cons1", nil))
	tok, ok := fh.acceptConsent.IDToken.(map[string]string)
	if !ok || tok["mail"] != "a@b.c" || tok["idpve"] != "42" {
		t.Errorf("re-fetch by subject did not populate id_token: %#v", fh.acceptConsent.IDToken)
	}
}

func TestConsentUnfilteredEmitsAllClaims(t *testing.T) {
	fh := &fakeHydra{consent: &hydra.ConsentRequest{
		Challenge:      "cons1",
		RequestedScope: []string{"openid"}, // no profile/email granted
		Context:        map[string]interface{}{"mail": "a@b.c", "nom": "Doe", "idpve": "42"},
	}}
	s := newServer(t, fh, fakeRepo{}, true)
	s.Config.FilterClaimsByScope = false // first-party: emit everything

	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/consent?consent_challenge=cons1", nil))
	tok, ok := fh.acceptConsent.IDToken.(map[string]string)
	if !ok || tok["mail"] != "a@b.c" || tok["nom"] != "Doe" || tok["idpve"] != "42" {
		t.Errorf("unfiltered id_token missing attributes: %#v", fh.acceptConsent.IDToken)
	}
}

func TestConsentOpenidOnlyEmitsNoClaims(t *testing.T) {
	fh := &fakeHydra{consent: &hydra.ConsentRequest{
		Challenge:      "cons1",
		RequestedScope: []string{"openid"},
		Context:        map[string]interface{}{"email": "a@b.c"},
	}}
	s := newServer(t, fh, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/consent?consent_challenge=cons1", nil))
	if tok, _ := fh.acceptConsent.IDToken.(map[string]string); len(tok) != 0 {
		t.Errorf("openid-only must emit no claims, got %v", tok)
	}
}

func TestConsentRendersPageWhenInteractive(t *testing.T) {
	fh := &fakeHydra{consent: &hydra.ConsentRequest{
		Challenge: "cons1", ClientName: "My App", RequestedScope: []string{"openid", "email"},
	}}
	s := newServer(t, fh, fakeRepo{}, true)
	s.Config.ConsentAutoAccept = false

	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/consent?consent_challenge=cons1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 consent page", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "My App") {
		t.Error("client name not shown")
	}
	if !strings.Contains(body, `value="email"`) || !strings.Contains(body, "Votre adresse e-mail") {
		t.Error("requested scope not listed")
	}
	if fh.acceptConsent.GrantScope != nil {
		t.Error("must not auto-accept when interactive")
	}
}

func TestConsentSkipAcceptsEvenWhenInteractive(t *testing.T) {
	fh := &fakeHydra{consent: &hydra.ConsentRequest{
		Challenge: "cons1", Skip: true, RequestedScope: []string{"openid"},
	}}
	s := newServer(t, fh, fakeRepo{}, true)
	s.Config.ConsentAutoAccept = false
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/consent?consent_challenge=cons1", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("skip must accept, got %d", rec.Code)
	}
}

func postConsent(t *testing.T, s *Server, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.Routes().ServeHTTP(rec, req)
	return rec
}

func TestConsentApproveGrantsCheckedScopes(t *testing.T) {
	fh := &fakeHydra{consent: &hydra.ConsentRequest{
		Challenge: "cons1", RequestedScope: []string{"openid", "email", "profile"},
		Context: map[string]interface{}{"email": "a@b.c", "firstname": "Jane"},
	}}
	s := newServer(t, fh, fakeRepo{}, true)
	s.Config.ConsentAutoAccept = false

	// User unchecks "profile".
	rec := postConsent(t, s, url.Values{
		"consent_challenge": {"cons1"},
		"csrf_token":        {s.csrfToken("cons1")},
		"action":            {"accept"},
		"scope":             {"openid", "email"},
		"remember":          {"1"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := fh.acceptConsent.GrantScope; len(got) != 2 || got[0] != "openid" || got[1] != "email" {
		t.Errorf("granted scopes = %v, want [openid email]", got)
	}
	tok, _ := fh.acceptConsent.IDToken.(map[string]string)
	if tok["email"] != "a@b.c" {
		t.Errorf("email claim missing: %v", tok)
	}
	if _, leaked := tok["firstname"]; leaked {
		t.Error("firstname leaked though profile unchecked")
	}
	if !fh.acceptConsent.Remember {
		t.Error("remember should be set from checkbox")
	}
}

func TestConsentDenyRejects(t *testing.T) {
	fh := &fakeHydra{consent: &hydra.ConsentRequest{Challenge: "cons1", RequestedScope: []string{"openid"}}}
	s := newServer(t, fh, fakeRepo{}, true)
	s.Config.ConsentAutoAccept = false

	rec := postConsent(t, s, url.Values{
		"consent_challenge": {"cons1"},
		"csrf_token":        {s.csrfToken("cons1")},
		"action":            {"deny"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", rec.Code)
	}
	if fh.rejectConsentErr != "access_denied" {
		t.Errorf("reject error = %q, want access_denied", fh.rejectConsentErr)
	}
	if rec.Header().Get("Location") != "http://hydra/consent-denied" {
		t.Errorf("redirect = %q", rec.Header().Get("Location"))
	}
}

func TestConsentPOSTRejectsBadCSRF(t *testing.T) {
	fh := &fakeHydra{consent: &hydra.ConsentRequest{Challenge: "cons1", RequestedScope: []string{"openid"}}}
	s := newServer(t, fh, fakeRepo{}, true)
	s.Config.ConsentAutoAccept = false
	rec := postConsent(t, s, url.Values{
		"consent_challenge": {"cons1"},
		"csrf_token":        {"garbage"},
		"action":            {"accept"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestLogoutFlow(t *testing.T) {
	s := newServer(t, &fakeHydra{}, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logout?logout_challenge=lo1", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("Location") != "http://hydra/after-logout" {
		t.Errorf("redirect = %q", rec.Header().Get("Location"))
	}
}

// fakeAltcha implements both Verifier and Challenger.
type fakeAltcha struct{ ok bool }

func (f fakeAltcha) Verify(context.Context, string) bool       { return f.ok }
func (f fakeAltcha) Challenge(context.Context) (string, error) { return `{"challenge":"x"}`, nil }

func newServerAltcha(t *testing.T, captchaOK bool) *Server {
	t.Helper()
	s := newServer(t, &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}},
		fakeRepo{creds: &auth.Credentials{HashedPassword: "h", Attributes: map[string]string{"email": "a@b.c"}}}, true)
	s.Config.AltchaEnabled = true
	s.Captcha = fakeAltcha{ok: captchaOK}
	return s
}

func TestLoginGETRendersAltchaWidget(t *testing.T) {
	s := newServerAltcha(t, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil))
	if !strings.Contains(rec.Body.String(), "<altcha-widget") {
		t.Error("altcha widget not rendered when enabled")
	}
	if !strings.Contains(rec.Body.String(), `{&#34;challenge&#34;:&#34;x&#34;}`) {
		t.Errorf("challenge json not embedded; body: %s", rec.Body.String())
	}
}

func TestLoginPOSTFailsOnBadCaptcha(t *testing.T) {
	s := newServerAltcha(t, false) // captcha rejects
	form := url.Values{
		"login_challenge": {"c1"},
		"csrf_token":      {s.csrfToken("c1")},
		"login":           {"a@b.c"},
		"password":        {"123456"},
		"altcha":          {"sol"},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 rerender", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "captcha") {
		t.Error("expected altcha error message")
	}
}

func TestLoginPOSTBlockedByRateLimit(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	// Failing verifier so each attempt is a recorded miss.
	s := newServer(t, fh, fakeRepo{creds: &auth.Credentials{HashedPassword: "h"}}, false)
	s.Limiter = ratelimit.NewMemory(2, time.Minute)

	post := func() *httptest.ResponseRecorder {
		form := url.Values{
			"login_challenge": {"c1"},
			"csrf_token":      {s.csrfToken("c1")},
			"login":           {"a@b.c"},
			"password":        {"wrong"},
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.10:1111"
		s.Routes().ServeHTTP(rec, req)
		return rec
	}

	if post().Code != http.StatusOK {
		t.Fatal("attempt 1 should re-render (200)")
	}
	if post().Code != http.StatusOK {
		t.Fatal("attempt 2 should re-render (200)")
	}
	rec := post()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 3 should be 429, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Trop de tentatives") {
		t.Error("expected rate-limit message")
	}
}

func postLogin(t *testing.T, s *Server, extra url.Values) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{
		"login_challenge": {"c1"},
		"csrf_token":      {s.csrfToken("c1")},
		"login":           {"a@b.c"},
		"password":        {"123456"},
	}
	for k, v := range extra {
		form[k] = v
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.Routes().ServeHTTP(rec, req)
	return rec
}

func TestRememberCheckboxChecked(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	s := newServer(t, fh, fakeRepo{creds: &auth.Credentials{HashedPassword: "h"}}, true) // RememberMeEnabled=true
	postLogin(t, s, url.Values{"remember": {"1"}})
	if !fh.acceptLogin.Remember {
		t.Error("remember should be true when checkbox checked")
	}
}

func TestRememberCheckboxUnchecked(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	s := newServer(t, fh, fakeRepo{creds: &auth.Credentials{HashedPassword: "h"}}, true)
	postLogin(t, s, nil) // no "remember" field = unchecked
	if fh.acceptLogin.Remember {
		t.Error("remember should be false when checkbox unchecked")
	}
}

func TestRememberDisabledForcesValue(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	s := newServer(t, fh, fakeRepo{creds: &auth.Credentials{HashedPassword: "h"}}, true)
	s.Config.RememberMeEnabled = false
	s.Config.RememberMeForce = true
	// Even though the form has no remember field, force makes it true.
	postLogin(t, s, nil)
	if !fh.acceptLogin.Remember {
		t.Error("remember should be forced true when checkbox disabled + force")
	}

	// Form is also rendered without the checkbox.
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil))
	if strings.Contains(rec.Body.String(), `name="remember"`) {
		t.Error("checkbox must not render when disabled")
	}
}

func TestMetricsEndpoint(t *testing.T) {
	s := newServer(t, &fakeHydra{}, fakeRepo{}, true)
	router := s.Routes()

	// Generate one request so a series exists, then scrape.
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/health", nil))

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `http_requests_total{method="GET",route="/health",status="200"}`) {
		t.Errorf("/metrics missing health request series:\n%s", rec.Body.String())
	}
}

func TestHealth(t *testing.T) {
	s := newServer(t, &fakeHydra{}, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "healthy" {
		t.Fatalf("health = %d %q", rec.Code, rec.Body.String())
	}
}

// --- expired / unreachable challenge ---

func TestLoginGETExpiredChallengeRendersPage(t *testing.T) {
	fh := &fakeHydra{loginErr: fmt.Errorf("get login request: %w (status 404)", hydra.ErrChallengeNotFound)}
	s := newServer(t, fh, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=gone", nil))

	if rec.Code != http.StatusGone {
		t.Fatalf("status = %d, want 410", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(rec.Body.String(), "expir") {
		t.Errorf("body does not look like the expired page: %q", rec.Body.String())
	}
}

func TestLoginPOSTExpiredChallengeRendersPage(t *testing.T) {
	fh := &fakeHydra{loginErr: fmt.Errorf("get login request: %w (status 410)", hydra.ErrChallengeNotFound)}
	s := newServer(t, fh, fakeRepo{}, true)

	form := url.Values{
		"login_challenge": {"gone"},
		"csrf_token":      {s.csrfToken("gone")},
		"login":           {"u"},
		"password":        {"p"},
	}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusGone {
		t.Fatalf("status = %d, want 410", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "expir") {
		t.Errorf("body does not look like the expired page: %q", rec.Body.String())
	}
}

func TestGoneChallengeFollowsHydraRedirect(t *testing.T) {
	back := "https://hydra.example/oauth2/auth?client_id=partner&login_verifier=v"
	fh := &fakeHydra{loginErr: &hydra.ChallengeGoneError{Op: "get login request", Status: http.StatusGone, RedirectTo: back}}
	s := newServer(t, fh, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=gone", nil))

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != back {
		t.Errorf("Location = %q, want Hydra's redirect_to", loc)
	}
}

// A partner's user must never be sent to our own site: without Hydra's
// redirect_to there is no way back, so the page is shown even with a URLLink.
func TestUnknownChallengeNeverRedirectsToURLLink(t *testing.T) {
	fh := &fakeHydra{loginErr: &hydra.ChallengeGoneError{Op: "get login request", Status: http.StatusNotFound}}
	s := newServer(t, fh, fakeRepo{}, true)
	s.Config.URLLink = "https://site.example"
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=gone", nil))

	if rec.Code != http.StatusGone {
		t.Fatalf("status = %d, want 410", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "site.example") {
		t.Errorf("expired page links to the URLLink: %q", rec.Body.String())
	}
}

// An unreachable Hydra must not be dressed up as an expired challenge.
func TestLoginGETHydraUnavailableStaysGateway(t *testing.T) {
	fh := &fakeHydra{loginErr: fmt.Errorf("get login request: %w (status 503)", hydra.ErrUnavailable)}
	s := newServer(t, fh, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil))

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestConsentGETExpiredChallengeRendersPage(t *testing.T) {
	fh := &fakeHydra{consentErr: fmt.Errorf("get consent request: %w (status 404)", hydra.ErrChallengeNotFound)}
	s := newServer(t, fh, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/consent?consent_challenge=gone", nil))

	if rec.Code != http.StatusGone {
		t.Fatalf("status = %d, want 410", rec.Code)
	}
}

// --- error presentation ---

func TestFailRendersPageNotPlainText(t *testing.T) {
	s := newServer(t, &fakeHydra{}, fakeRepo{}, true)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if body := rec.Body.String(); !strings.Contains(body, "<title") {
		t.Errorf("body is not a page: %q", body)
	}
	if body := rec.Body.String(); strings.Contains(body, "missing login_challenge") {
		t.Error("internal wording leaked to the user")
	}
}

func TestFailOnInvalidCSRFIsAPage(t *testing.T) {
	fh := &fakeHydra{login: &hydra.LoginRequest{Challenge: "c1"}}
	s := newServer(t, fh, fakeRepo{}, true)

	form := url.Values{
		"login_challenge": {"c1"},
		"csrf_token":      {"forged"},
		"login":           {"u"},
		"password":        {"p"},
	}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if strings.Contains(rec.Body.String(), "invalid CSRF token") {
		t.Error("internal wording leaked to the user")
	}
}

// Some paths are reached because rendering failed, so it cannot be the only answer.
func TestFailFallsBackToPlainTextWithoutRenderer(t *testing.T) {
	s := &Server{Deps: Deps{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}
	rec := httptest.NewRecorder()
	s.fail(rec, httptest.NewRequest(http.MethodGet, "/login", nil), http.StatusInternalServerError, "render login", nil)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want the text/plain fallback", ct)
	}
	if strings.Contains(rec.Body.String(), "render login") {
		t.Error("internal wording leaked even in the fallback")
	}
}
