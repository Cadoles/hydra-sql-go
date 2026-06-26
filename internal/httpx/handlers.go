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
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/hydra"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/metrics"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/oidc"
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
	// Repopulate the attributes (by subject) so the id_token keeps its claims on
	// skip; on miss (e.g. rewritten subject) proceed without context.
	if lr.Skip {
		attrs, err := s.Auth.AttributesFor(r.Context(), lr.Subject)
		if err != nil {
			s.Logger.Warn("skip-login: could not repopulate attributes", "subject", lr.Subject, "err", err)
		}
		var ctxData interface{}
		if len(attrs) > 0 {
			ctxData = attrs
		}
		redirect, err := s.Hydra.AcceptLogin(r.Context(), challenge, hydra.LoginAccept{
			Subject:     lr.Subject,
			Context:     ctxData,
			Remember:    s.Config.RememberMeForce, // no form here
			RememberFor: s.Config.RememberFor,
			AMR:         s.Config.AuthAMR,
			ACR:         s.Config.AuthACR,
		})
		if err != nil {
			s.fail(w, http.StatusBadGateway, "could not accept login", err)
			return
		}
		http.Redirect(w, r, redirect, http.StatusSeeOther)
		return
	}

	// Prefill the username from the OIDC login_hint when present.
	s.renderLogin(w, r, challenge, lr.LoginHint, "", lr.UiLocales, http.StatusOK)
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
	redirect, err := s.Hydra.AcceptLogin(r.Context(), challenge, hydra.LoginAccept{
		Subject:     subj,
		Context:     u.Attributes,
		Remember:    s.rememberValue(r),
		RememberFor: s.Config.RememberFor,
		AMR:         s.Config.AuthAMR,
		ACR:         s.Config.AuthACR,
	})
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

// consent (GET) accepts immediately when Hydra can skip or auto-accept is on
// (the default); otherwise it renders the consent page.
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

	if cr.Skip || s.Config.ConsentAutoAccept {
		s.acceptConsent(w, r, cr, cr.RequestedScope, s.Config.ConsentRemember)
		return
	}
	s.renderConsent(w, r, cr, "")
}

// consentPOST handles the consent page submission: deny → reject, otherwise
// grant the scopes the user approved.
func (s *Server) consentPOST(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.fail(w, http.StatusBadRequest, "invalid form", err)
		return
	}
	challenge := r.PostFormValue("consent_challenge")
	if challenge == "" {
		s.fail(w, http.StatusBadRequest, "missing consent_challenge", nil)
		return
	}
	if !s.validCSRF(r.PostFormValue("csrf_token"), challenge) {
		s.fail(w, http.StatusForbidden, "invalid CSRF token", nil)
		return
	}
	cr, err := s.Hydra.GetConsentRequest(r.Context(), challenge)
	if err != nil {
		s.fail(w, http.StatusBadGateway, "could not fetch consent request", err)
		return
	}

	if r.PostFormValue("action") == "deny" {
		redirect, err := s.Hydra.RejectConsent(r.Context(), cr.Challenge, "access_denied", "The user denied the request")
		if err != nil {
			s.fail(w, http.StatusBadGateway, "could not reject consent", err)
			return
		}
		http.Redirect(w, r, redirect, http.StatusSeeOther)
		return
	}

	// Grant only the requested scopes the user kept checked.
	checked := map[string]bool{}
	for _, sc := range r.PostForm["scope"] {
		checked[sc] = true
	}
	var granted []string
	for _, sc := range cr.RequestedScope {
		if checked[sc] {
			granted = append(granted, sc)
		}
	}
	s.acceptConsent(w, r, cr, granted, r.PostFormValue("remember") != "")
}

// acceptConsent grants the given scopes plus the requested audience, forwarding
// the user attributes into the id_token. Claims are gated by granted scope
// unless FILTER_CLAIMS_BY_SCOPE is disabled (first-party chains that need every
// attribute regardless of the RP's scopes, e.g. the Cadoles dispatcher).
func (s *Server) acceptConsent(w http.ResponseWriter, r *http.Request, cr *hydra.ConsentRequest, grantedScopes []string, remember bool) {
	attrs := oidc.CoerceAttributes(cr.Context)
	// Some upstreams (e.g. the dispatcher) deliver an empty context at consent.
	// Re-fetch the attributes statelessly from the DB by subject. This requires
	// subject == login, i.e. NO subject_rewrite_expression (rewrite the subject
	// in a downstream Hydra token webhook instead).
	if len(attrs) == 0 && cr.Subject != "" {
		if refetched, err := s.Auth.AttributesFor(r.Context(), cr.Subject); err != nil {
			s.Logger.Warn("consent: could not re-fetch attributes by subject", "subject", cr.Subject, "err", err)
		} else {
			attrs = refetched
		}
	}
	idToken := attrs
	if s.Config.FilterClaimsByScope {
		idToken = oidc.FilterClaims(attrs, grantedScopes, s.Config.ClaimScopes)
	}
	redirect, err := s.Hydra.AcceptConsent(r.Context(), cr.Challenge, hydra.ConsentAccept{
		GrantScope:    grantedScopes,
		GrantAudience: cr.RequestedAccessTokenAudience,
		IDToken:       idToken,
		Remember:      remember,
		RememberFor:   s.Config.ConsentRememberFor,
	})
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

// scopeItem is one row in the consent page's scope list.
type scopeItem struct {
	Name  string
	Label string
}

// renderConsent renders the interactive consent page.
func (s *Server) renderConsent(w http.ResponseWriter, r *http.Request, cr *hydra.ConsentRequest, errKey string) {
	locale := s.Catalog.Resolve(r.URL.Query().Get("_locale"), nil, s.readLocaleCookie(r))

	scopes := make([]scopeItem, 0, len(cr.RequestedScope))
	for _, sc := range cr.RequestedScope {
		label := s.Catalog.T(locale, "scope_"+sc)
		if label == "scope_"+sc { // no translation → show the raw scope
			label = sc
		}
		scopes = append(scopes, scopeItem{Name: sc, Label: label})
	}

	var errMsg string
	if errKey != "" {
		errMsg = s.Catalog.T(locale, errKey)
	}

	bp := BasePath(r)
	data := map[string]any{
		"Locale":     locale,
		"T":          func(key string) string { return s.Catalog.T(locale, key) },
		"BasePath":   bp,
		"StaticPath": bp + staticPath,
		"Challenge":  cr.Challenge,
		"CSRFToken":  s.csrfToken(cr.Challenge),
		"ClientName": cr.ClientName,
		"Scopes":     scopes,
		"Remember":   s.Config.ConsentRemember,
		"Error":      errMsg,
		"URLLink":    s.Config.URLLink,
	}
	if err := s.Renderer.Render(w, http.StatusOK, "consent.html.tmpl", data); err != nil {
		s.fail(w, http.StatusInternalServerError, "render consent", err)
	}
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

	bp := BasePath(r)
	links := make([]localeLink, 0, len(s.Catalog.Locales()))
	for _, code := range s.Catalog.Locales() {
		q := url.Values{"login_challenge": {challenge}, "_locale": {code}}
		links = append(links, localeLink{Code: code, URL: bp + "/login?" + q.Encode()})
	}

	data := map[string]any{
		"Locale":     locale,
		"T":          func(key string) string { return s.Catalog.T(locale, key) },
		"BasePath":   bp,
		"StaticPath": bp + staticPath,
		"Challenge":  challenge,
		"CSRFToken":  s.csrfToken(challenge),
		"Login":      login,
		"Error":      errMsg,
		"Locales":    links,
		"Altcha":     s.altchaView(r.Context(), locale),
		"RememberMe": s.Config.RememberMeEnabled,
		"URLLink":    s.Config.URLLink,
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
