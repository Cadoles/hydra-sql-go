package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/auth"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/captcha"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/metrics"
)

// loginGET shows the form, or accepts immediately when Hydra says it can skip.
func (s *Server) loginGET(w http.ResponseWriter, r *http.Request) {
	challenge := r.URL.Query().Get("login_challenge")
	if challenge == "" {
		s.fail(w, http.StatusBadRequest, "missing login_challenge", nil)
		return
	}

	lr, err := s.Hydra.GetLoginRequest(r.Context(), challenge)
	if err != nil {
		s.fail(w, http.StatusBadGateway, "could not fetch login request", err)
		return
	}

	// Hydra already authenticated the user — accept without showing the form.
	// No form here, so honor the forced flag (false when remember is opt-in).
	if lr.Skip {
		redirect, err := s.Hydra.AcceptLogin(r.Context(), challenge, lr.Subject, nil, s.Config.RememberMeForce, s.Config.RememberFor)
		if err != nil {
			s.fail(w, http.StatusBadGateway, "could not accept login", err)
			return
		}
		http.Redirect(w, r, redirect, http.StatusSeeOther)
		return
	}

	s.renderLogin(w, r, challenge, "", "", lr.UiLocales, http.StatusOK)
}

// loginPOST authenticates and, on success, accepts the login in the same
// request (no intermediate redirect, no session).
func (s *Server) loginPOST(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.fail(w, http.StatusBadRequest, "invalid form", err)
		return
	}
	challenge := r.PostFormValue("login_challenge")
	if challenge == "" {
		s.fail(w, http.StatusBadRequest, "missing login_challenge", nil)
		return
	}
	if !s.validCSRF(r.PostFormValue("csrf_token"), challenge) {
		s.fail(w, http.StatusForbidden, "invalid CSRF token", nil)
		return
	}

	// Re-validate the challenge against Hydra (single-use, short-lived) and get
	// ui_locales for a correctly-localized error re-render.
	lr, err := s.Hydra.GetLoginRequest(r.Context(), challenge)
	if err != nil {
		s.fail(w, http.StatusBadGateway, "could not fetch login request", err)
		return
	}

	login := r.PostFormValue("login")
	password := r.PostFormValue("password")

	// Throttle by client IP + login before doing any expensive work.
	rlKey := ClientIP(r) + "|" + strings.ToLower(login)
	if !s.Limiter.Allowed(r.Context(), rlKey) {
		s.Metrics.LoginOutcome(metrics.LoginRateLimited)
		s.renderLogin(w, r, challenge, login, "error_ratelimit", lr.UiLocales, http.StatusTooManyRequests)
		return
	}

	if !s.Captcha.Verify(r.Context(), r.PostFormValue("altcha")) {
		s.Metrics.LoginOutcome(metrics.LoginAltchaFailed)
		s.renderLogin(w, r, challenge, login, "error_altcha", lr.UiLocales, http.StatusOK)
		return
	}

	u, err := s.Auth.Authenticate(r.Context(), login, password)
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		s.Limiter.Record(r.Context(), rlKey)
		s.Metrics.LoginOutcome(metrics.LoginInvalid)
		s.renderLogin(w, r, challenge, login, "error_login", lr.UiLocales, http.StatusOK)
		return
	case errors.Is(err, auth.ErrTechnical):
		s.Logger.Error("authentication technical error", "err", err)
		s.Reporter.Capture(err)
		s.Metrics.LoginOutcome(metrics.LoginTechnical)
		s.renderLogin(w, r, challenge, login, "error_technical", lr.UiLocales, http.StatusOK)
		return
	}

	subj, err := s.Subject.Build(u.Login, u.Attributes)
	if err != nil {
		s.Logger.Error("subject build", "err", err)
		s.Reporter.Capture(err)
		s.Metrics.LoginOutcome(metrics.LoginTechnical)
		s.renderLogin(w, r, challenge, login, "error_technical", lr.UiLocales, http.StatusOK)
		return
	}

	// Carry the attributes to consent through Hydra's context field.
	remember := s.rememberValue(r)
	redirect, err := s.Hydra.AcceptLogin(r.Context(), challenge, subj, u.Attributes, remember, s.Config.RememberFor)
	if err != nil {
		s.Logger.Error("accept login", "err", err)
		s.Reporter.Capture(err)
		s.Metrics.LoginOutcome(metrics.LoginTechnical)
		s.renderLogin(w, r, challenge, login, "error_technical", lr.UiLocales, http.StatusOK)
		return
	}
	s.Limiter.Reset(r.Context(), rlKey)
	s.Metrics.LoginOutcome(metrics.LoginSuccess)
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

// consent auto-grants the requested scope, forwarding the attributes stashed at
// login (Hydra context) into the id_token.
func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	challenge := r.URL.Query().Get("consent_challenge")
	if challenge == "" {
		s.fail(w, http.StatusBadRequest, "missing consent_challenge", nil)
		return
	}
	cr, err := s.Hydra.GetConsentRequest(r.Context(), challenge)
	if err != nil {
		s.fail(w, http.StatusBadGateway, "could not fetch consent request", err)
		return
	}
	redirect, err := s.Hydra.AcceptConsent(r.Context(), cr.Challenge, cr.RequestedScope, cr.Context)
	if err != nil {
		s.fail(w, http.StatusBadGateway, "could not accept consent", err)
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

// logout fetches then accepts the logout request.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	challenge := r.URL.Query().Get("logout_challenge")
	if challenge == "" {
		s.fail(w, http.StatusBadRequest, "missing logout_challenge", nil)
		return
	}
	resolved, err := s.Hydra.GetLogoutRequest(r.Context(), challenge)
	if err != nil {
		s.fail(w, http.StatusBadGateway, "could not fetch logout request", err)
		return
	}
	redirect, err := s.Hydra.AcceptLogout(r.Context(), resolved)
	if err != nil {
		s.fail(w, http.StatusBadGateway, "could not accept logout", err)
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

// rememberValue decides the Hydra "remember" flag: when the checkbox is shown,
// the user's choice wins; when hidden, it is forced to RememberMeForce.
func (s *Server) rememberValue(r *http.Request) bool {
	if s.Config.RememberMeEnabled {
		return r.PostFormValue("remember") != ""
	}
	return s.Config.RememberMeForce
}

// localeLink is one entry in the language switcher.
type localeLink struct {
	Code string
	URL  string
}

// renderLogin renders the login form, resolving the locale and (when chosen via
// ?_locale) persisting it to a cookie.
func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, challenge, login, errKey string, uiLocales []string, status int) {
	param := r.URL.Query().Get("_locale")
	locale := s.Catalog.Resolve(param, uiLocales, s.readLocaleCookie(r))
	if param != "" && s.Catalog.Supported(param) {
		s.setLocaleCookie(w, locale)
	}

	var errMsg string
	if errKey != "" {
		errMsg = s.Catalog.T(locale, errKey)
	}

	links := make([]localeLink, 0, len(s.Catalog.Locales()))
	for _, code := range s.Catalog.Locales() {
		q := url.Values{"login_challenge": {challenge}, "_locale": {code}}
		links = append(links, localeLink{Code: code, URL: "/login?" + q.Encode()})
	}

	data := map[string]any{
		"Locale":     locale,
		"T":          func(key string) string { return s.Catalog.T(locale, key) },
		"StaticPath": staticPath,
		"Challenge":  challenge,
		"CSRFToken":  s.csrfToken(challenge),
		"Login":      login,
		"Error":      errMsg,
		"Locales":    links,
		"Altcha":     s.altchaView(r.Context(), locale),
		"RememberMe": s.Config.RememberMeEnabled,
	}
	if err := s.Renderer.Render(w, status, "login.html.tmpl", data); err != nil {
		s.fail(w, http.StatusInternalServerError, "render login", err)
	}
}

// altchaView builds the template data for the captcha widget. Disabled unless
// ALTCHA_ENABLED and the verifier can supply a challenge.
func (s *Server) altchaView(ctx context.Context, locale string) map[string]any {
	view := map[string]any{"Enabled": false}
	if !s.Config.AltchaEnabled {
		return view
	}
	ch, ok := s.Captcha.(captcha.Challenger)
	if !ok {
		return view
	}
	challenge, err := ch.Challenge(ctx)
	if err != nil {
		s.Logger.Error("altcha challenge", "err", err)
		return view
	}

	strings, _ := json.Marshal(map[string]string{
		"label":     s.Catalog.T(locale, "altcha_label"),
		"verifying": s.Catalog.T(locale, "altcha_verifying"),
		"verified":  s.Catalog.T(locale, "altcha_verified"),
		"waitAlert": s.Catalog.T(locale, "altcha_waitalert"),
		"error":     s.Catalog.T(locale, "altcha_error"),
		"expired":   s.Catalog.T(locale, "altcha_expired"),
	})

	return map[string]any{
		"Enabled":       true,
		"ChallengeJSON": challenge,
		"Script":        s.Config.AltchaWidgetScript,
		"Workers":       s.Config.AltchaWorkers,
		"Delay":         s.Config.AltchaDelay,
		"Strings":       string(strings),
	}
}
