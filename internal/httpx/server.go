// Package httpx contains the HTTP layer: the chi router, the stateless
// login/consent/logout handlers, and cookie helpers. No server-side session is
// used — state travels in the URL (challenges) and Hydra's context field.
package httpx

import (
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/gorilla/securecookie"
	"github.com/prometheus/client_golang/prometheus"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/auth"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/captcha"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/config"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/hydra"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/i18n"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/metrics"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/obs"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/ratelimit"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/render"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/subject"
)

const (
	csrfName     = "csrf"
	localeCookie = "hydra_sql_locale"
	staticPath   = "/static"
)

// Deps are the collaborators a Server needs.
type Deps struct {
	Config   *config.Config
	Hydra    hydra.Client
	Auth     *auth.Authenticator
	Subject  *subject.Builder
	Catalog  *i18n.Catalog
	Renderer *render.Renderer
	Captcha  captcha.Verifier
	Limiter  ratelimit.Limiter
	Reporter obs.Reporter
	Metrics  *metrics.Metrics
	Static   http.Handler
	Logger   *slog.Logger
}

// Server holds the HTTP handlers and their dependencies.
type Server struct {
	Deps
	sc             *securecookie.SecureCookie
	secure         bool // mark cookies Secure when the base URL is https
	trustedProxies []*net.IPNet
}

// New builds a Server. The cookie signing key is derived from the app secret.
func New(d Deps) *Server {
	if d.Reporter == nil {
		d.Reporter = obs.Noop{}
	}
	if d.Metrics == nil {
		d.Metrics = metrics.New(prometheus.NewRegistry())
	}
	key := sha256.Sum256([]byte(d.Config.AppSecret))
	return &Server{
		Deps:           d,
		sc:             securecookie.New(key[:], nil),
		secure:         len(d.Config.BaseURL) >= 5 && d.Config.BaseURL[:5] == "https",
		trustedProxies: parseTrustedProxies(d.Config.TrustedProxies),
	}
}

// Routes returns the configured router.
func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(s.realIP)
	r.Use(s.Metrics.Middleware)

	r.Get("/health", s.health)
	r.Handle("/metrics", s.Metrics.Handler())
	r.Get("/login", s.loginGET)
	r.Post("/login", s.loginPOST)
	r.Get("/consent", s.consent)
	r.Post("/consent", s.consentPOST)
	r.Get("/logout", s.logout)
	if s.Static != nil {
		r.Handle(staticPath+"/*", http.StripPrefix(staticPath+"/", s.Static))
	}
	return r
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("healthy"))
}

// fail logs the underlying error and writes a plain status to the client.
func (s *Server) fail(w http.ResponseWriter, status int, msg string, err error) {
	if err != nil {
		s.Logger.Error(msg, "err", err, "status", status)
		if status >= 500 {
			s.Reporter.Capture(err)
		}
	}
	http.Error(w, msg, status)
}

// --- CSRF: a signed token bound to the login challenge (stateless). ---

func (s *Server) csrfToken(challenge string) string {
	tok, err := s.sc.Encode(csrfName, challenge)
	if err != nil {
		return ""
	}
	return tok
}

func (s *Server) validCSRF(token, challenge string) bool {
	var got string
	if err := s.sc.Decode(csrfName, token, &got); err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// --- Locale cookie (signed, single value; not a session). ---

func (s *Server) readLocaleCookie(r *http.Request) string {
	c, err := r.Cookie(localeCookie)
	if err != nil {
		return ""
	}
	var loc string
	if err := s.sc.Decode(localeCookie, c.Value, &loc); err != nil {
		return ""
	}
	return loc
}

func (s *Server) setLocaleCookie(w http.ResponseWriter, locale string) {
	enc, err := s.sc.Encode(localeCookie, locale)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     localeCookie,
		Value:    enc,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   60 * 60 * 24 * 365,
	})
}
