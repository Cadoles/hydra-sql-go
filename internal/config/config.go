// Package config loads and validates application configuration from the
// environment. Validation happens once at boot so misconfiguration fails fast
// instead of per-request.
package config

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
)

// Config is the fully-resolved application configuration.
type Config struct {
	// HTTP server
	ListenAddr string `env:"LISTEN_ADDR" envDefault:":8080"`
	BaseURL    string `env:"BASE_URL" envDefault:"http://localhost:8080"`
	IssuerURL  string `env:"ISSUER_URL"`
	// URLLink is a public base URL exposed to templates (themes use it to build
	// links to the surrounding site, e.g. password reset, registration).
	URLLink string `env:"URL_LINK"`

	// Logging. LOG_LEVEL sets the slog level: debug, info, warn, error.
	LogLevel string `env:"LOG_LEVEL" envDefault:"info"`

	// Ory Hydra admin API. HydraAPIPathPrefix replaces the SDK's "/admin" path
	// segment: keep "/admin" for a real Hydra v2 admin API, or set it to ""
	// when pointing at the Cadoles hydra-dispatcher (v1-style /oauth2 paths).
	// Resolved in Load via os.LookupEnv because caarlos0/env discards empty
	// values (an explicit HYDRA_API_PATH_PREFIX="" must win over the default).
	HydraAdminBaseURL  string `env:"HYDRA_ADMIN_BASE_URL,required"`
	HydraAPIPathPrefix string `env:"-"`

	// Remote user database. DSN is a URL (postgres://… or mysql://…); credentials
	// may be embedded in the URL or supplied separately via DBUser/DBPassword.
	DSN        string `env:"DSN_REMOTE_DATABASE,required"`
	DBUser     string `env:"DB_USER"`
	DBPassword string `env:"DB_PASSWORD"`

	// Password security
	SecurityPattern  string   `env:"SECURITY_PATTERN"`
	Pepper           string   `env:"PEPPER"`
	AllowedHashAlgos []string `env:"ALLOWED_HASH_ALGOS" envSeparator:"," envDefault:"argon2id,ssha,bcrypt,sha256,sha512"`
	RehashOnLogin    bool     `env:"REHASH_ON_LOGIN" envDefault:"false"`

	// Remember-me. When the checkbox is enabled the user decides; when disabled,
	// the remembered flag is forced to RememberMeForce. RememberFor is how long
	// Hydra remembers the session, in seconds (0 = Hydra default).
	RememberMeEnabled bool  `env:"REMEMBER_ME_ENABLED" envDefault:"true"`
	RememberMeForce   bool  `env:"REMEMBER_ME_FORCE" envDefault:"false"`
	RememberFor       int64 `env:"REMEMBER_FOR" envDefault:"0"`

	// OIDC. AuthAMR/AuthACR are advertised on login accept. ConsentRemember lets
	// Hydra cache the consent (and id_token session) so subsequent authorize
	// flows can skip consent. ClaimScopes maps each data_to_fetch attribute to
	// the scope that must be granted for it to appear in the id_token; parsed
	// from CLAIM_SCOPES in Load (empty → default: email→email, others→profile).
	AuthAMR            []string          `env:"AUTH_AMR" envSeparator:"," envDefault:"pwd"`
	AuthACR            string            `env:"AUTH_ACR"`
	ConsentAutoAccept  bool              `env:"CONSENT_AUTO_ACCEPT" envDefault:"true"`
	ConsentRemember    bool              `env:"CONSENT_REMEMBER" envDefault:"true"`
	ConsentRememberFor int64             `env:"CONSENT_REMEMBER_FOR" envDefault:"0"`
	ClaimScopes        map[string]string `env:"-"`
	// FilterClaimsByScope gates id_token claims by granted scope. Disable for
	// first-party chains (e.g. the dispatcher) that need every attribute.
	FilterClaimsByScope bool `env:"FILTER_CLAIMS_BY_SCOPE" envDefault:"true"`

	// Localization
	AppLocales    []string `env:"APP_LOCALES" envSeparator:"," envDefault:"fr,en"`
	DefaultLocale string   `env:"DEFAULT_LOCALE" envDefault:"fr"`

	// Overridable asset directories (overlay on top of embedded defaults)
	TemplatesDir    string `env:"TEMPLATES_DIR" envDefault:"/app/web/templates"`
	StaticDir       string `env:"STATIC_DIR" envDefault:"/app/web/static"`
	TranslationsDir string `env:"TRANSLATIONS_DIR" envDefault:"/app/translations"`

	// Optional Redis — used ONLY as a rate-limit counter when set.
	RedisDSN string `env:"REDIS_DSN"`

	// Login rate limiting (per client IP + login). Max <= 0 disables it.
	RateLimitMax    int           `env:"RATE_LIMIT_MAX" envDefault:"3"`
	RateLimitWindow time.Duration `env:"RATE_LIMIT_WINDOW" envDefault:"15m"`

	// Altcha captcha
	AltchaEnabled      bool   `env:"ALTCHA_ENABLED" envDefault:"true"`
	AltchaHost         string `env:"ALTCHA_HOST"`
	AltchaBaseURL      string `env:"ALTCHA_BASE_URL"`
	AltchaWorkers      int    `env:"ALTCHA_WORKERS" envDefault:"8"`
	AltchaDelay        int    `env:"ALTCHA_DELAY" envDefault:"100"`
	AltchaWidgetScript string `env:"ALTCHA_WIDGET_SCRIPT" envDefault:"https://cdn.jsdelivr.net/npm/altcha/dist/altcha.min.js"`

	// Secret used to sign cookies (CSRF token, locale).
	AppSecret string `env:"APP_SECRET,required"`

	// Optional Sentry error reporting.
	SentryDSN         string `env:"SENTRY_DSN"`
	SentryEnvironment string `env:"SENTRY_ENVIRONMENT"`

	TrustedProxies []string `env:"TRUSTED_PROXIES" envSeparator:","`
	Version        string   `env:"VERSION"`

	// Remote-database schema (nested; populated from the environment).
	SQLLogin SQLLoginConfig
}

// SQLLoginConfig describes the remote user table so queries adapt to the
// deployment's schema. Defaults match the original app's example dataset.
type SQLLoginConfig struct {
	LoginColumnName    string   `env:"LOGIN_COLUMN_NAME" envDefault:"email"`
	PasswordColumnName string   `env:"PASSWORD_COLUMN_NAME" envDefault:"password"`
	SaltColumnName     string   `env:"SALT_COLUMN_NAME" envDefault:"salt"`
	TableName          string   `env:"TABLE_NAME" envDefault:"usager"`
	DataToFetch        []string `env:"DATA_TO_FETCH" envSeparator:"," envDefault:"email,lastname,firstname"`
}

// Load reads and validates configuration from the environment.
func Load() (*Config, error) {
	cfg, err := env.ParseAs[Config]()
	if err != nil {
		return nil, fmt.Errorf("parse environment: %w", err)
	}

	// Resolve manually so an explicit empty value (dispatcher mode) is honored;
	// caarlos0/env would otherwise treat "" as unset and apply the default.
	cfg.HydraAPIPathPrefix = "/admin"
	if v, ok := os.LookupEnv("HYDRA_API_PATH_PREFIX"); ok {
		cfg.HydraAPIPathPrefix = v
	}

	// The following resolve via os.LookupEnv so an explicit empty value wins over
	// the default — caarlos0/env drops empty values and re-applies the default.

	// SALT_COLUMN_NAME="" means "no salt column".
	if v, ok := os.LookupEnv("SALT_COLUMN_NAME"); ok {
		cfg.SQLLogin.SaltColumnName = v
	}
	// AUTH_AMR="" means "advertise no amr" (default is "pwd").
	if v, ok := os.LookupEnv("AUTH_AMR"); ok {
		if v == "" {
			cfg.AuthAMR = nil
		} else {
			cfg.AuthAMR = strings.Split(v, ",")
		}
	}
	// ALTCHA_WIDGET_SCRIPT="" omits the external widget script tag.
	if v, ok := os.LookupEnv("ALTCHA_WIDGET_SCRIPT"); ok {
		cfg.AltchaWidgetScript = v
	}

	// CLAIM_SCOPES: "attr:scope,attr:scope". Default maps email→email; every
	// other attribute defaults to the profile scope at filter time.
	cfg.ClaimScopes = map[string]string{"email": "email"}
	if v, ok := os.LookupEnv("CLAIM_SCOPES"); ok {
		cfg.ClaimScopes = parseClaimScopes(v)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// SlogLevel parses cfg.LogLevel into an slog.Level. It is called after Load has
// validated the value, so an unknown level never reaches here.
func (c *Config) SlogLevel() slog.Level {
	lvl, _ := parseSlogLevel(c.LogLevel)
	return lvl
}

// parseSlogLevel maps a human-friendly name to an slog.Level. The empty string
// falls back to info (the default).
func parseSlogLevel(s string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, true
	case "debug":
		return slog.LevelDebug, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return slog.LevelInfo, false
	}
}

// parseClaimScopes parses "attr:scope,attr2:scope2" into a map. Malformed
// entries (no colon) are skipped.
func parseClaimScopes(s string) map[string]string {
	out := make(map[string]string)
	for _, pair := range splitComma(s) {
		k, v, found := strings.Cut(strings.TrimSpace(pair), ":")
		if !found {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

// Validate checks invariants that would otherwise blow up at request time.
func (c *Config) Validate() error {
	if c.SQLLogin.LoginColumnName == "" {
		return fmt.Errorf("LOGIN_COLUMN_NAME is required")
	}
	if c.SQLLogin.PasswordColumnName == "" {
		return fmt.Errorf("PASSWORD_COLUMN_NAME is required")
	}
	if c.SQLLogin.TableName == "" {
		return fmt.Errorf("TABLE_NAME is required")
	}
	if len(c.SQLLogin.DataToFetch) == 0 {
		return fmt.Errorf("DATA_TO_FETCH must list at least one column")
	}
	if err := validateSecurityPattern(c.SecurityPattern); err != nil {
		return err
	}
	if len(c.AllowedHashAlgos) == 0 {
		return fmt.Errorf("ALLOWED_HASH_ALGOS must list at least one algorithm")
	}
	if c.AltchaEnabled && c.AltchaHost == "" {
		return fmt.Errorf("ALTCHA_HOST is required when ALTCHA_ENABLED is true")
	}
	if _, ok := parseSlogLevel(c.LogLevel); !ok {
		return fmt.Errorf("LOG_LEVEL %q is invalid (allowed: debug, info, warn, error)", c.LogLevel)
	}
	return nil
}

// validateSecurityPattern allows an empty pattern (meaning "plain password
// only") or a comma list drawn from password|salt|pepper.
func validateSecurityPattern(pattern string) error {
	if pattern == "" {
		return nil
	}
	for _, term := range splitComma(pattern) {
		switch term {
		case "password", "salt", "pepper":
		default:
			return fmt.Errorf("invalid SECURITY_PATTERN term %q (allowed: password, salt, pepper)", term)
		}
	}
	return nil
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ',' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	out = append(out, cur)
	return out
}
