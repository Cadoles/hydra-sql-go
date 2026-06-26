// Command hydra-sql is an Ory Hydra login app that authenticates users against
// a SQL database and drives Hydra's login/consent/logout flow. It is stateless:
// no server-side session is kept for the auth flow.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"
	"github.com/prometheus/client_golang/prometheus"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/assets"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/auth"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/auth/verifier"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/captcha"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/config"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/httpx"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/hydra"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/i18n"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/metrics"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/obs"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/ratelimit"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/render"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/subject"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	if err := run(logger); err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	// .env is best-effort for local dev; real env vars always win.
	_ = godotenv.Load()

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	reporter, flush, err := obs.Init(cfg.SentryDSN, cfg.SentryEnvironment, cfg.Version)
	if err != nil {
		return fmt.Errorf("init sentry: %w", err)
	}
	defer flush()

	// Overlay filesystems: on-disk overrides layered over embedded defaults.
	tmplFS, err := overlay(cfg.TemplatesDir, "templates")
	if err != nil {
		return err
	}
	staticFS, err := overlay(cfg.StaticDir, "static")
	if err != nil {
		return err
	}
	trFS, err := overlay(cfg.TranslationsDir, "translations")
	if err != nil {
		return err
	}

	catalog, err := i18n.Load(trFS, cfg.AppLocales, cfg.DefaultLocale)
	if err != nil {
		return err
	}
	renderer, err := render.New(tmplFS)
	if err != nil {
		return err
	}
	subjectBuilder, err := subject.New(cfg.SQLLogin.SubjectRewriteExpression)
	if err != nil {
		return err
	}
	registry, err := verifier.NewRegistry(cfg.AllowedHashAlgos, cfg.SecurityPattern, cfg.Pepper)
	if err != nil {
		return err
	}
	repo, err := auth.NewSQLRepository(cfg.DSN, cfg.DBUser, cfg.DBPassword, cfg.SQLLogin)
	if err != nil {
		return err
	}
	defer func() { _ = repo.Close() }()

	var captchaVerifier captcha.Verifier = captcha.Noop{}
	if cfg.AltchaEnabled {
		captchaVerifier = captcha.NewAltcha(cfg.AltchaHost, cfg.AltchaBaseURL, 10*time.Second)
	}

	limiter, err := buildLimiter(cfg, logger)
	if err != nil {
		return err
	}

	srvHandler := httpx.New(httpx.Deps{
		Config:   cfg,
		Hydra:    hydra.New(cfg.HydraAdminBaseURL, cfg.HydraAPIPathPrefix, 10*time.Second),
		Auth:     auth.NewAuthenticator(repo, registry).WithRehash(cfg.RehashOnLogin),
		Subject:  subjectBuilder,
		Catalog:  catalog,
		Renderer: renderer,
		Captcha:  captchaVerifier,
		Limiter:  limiter,
		Reporter: reporter,
		Metrics:  metrics.New(prometheus.NewRegistry()),
		Static:   http.FileServer(http.FS(staticFS)),
		Logger:   logger,
	}).Routes()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srvHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errCh:
		return err
	case <-stop:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("shutdown", "err", err)
	}
	logger.Info("stopped")
	return nil
}

// buildLimiter selects the rate limiter: disabled when max <= 0, Redis-backed
// when REDIS_DSN is set, otherwise an in-process limiter.
func buildLimiter(cfg *config.Config, logger *slog.Logger) (ratelimit.Limiter, error) {
	if cfg.RateLimitMax <= 0 {
		logger.Info("rate limiting disabled")
		return ratelimit.Noop{}, nil
	}
	if cfg.RedisDSN != "" {
		rl, err := ratelimit.NewRedisFromDSN(cfg.RedisDSN, cfg.RateLimitMax, cfg.RateLimitWindow)
		if err != nil {
			return nil, fmt.Errorf("redis rate limiter: %w", err)
		}
		logger.Info("rate limiting via redis", "max", cfg.RateLimitMax, "window", cfg.RateLimitWindow)
		return rl, nil
	}
	logger.Info("rate limiting in-memory", "max", cfg.RateLimitMax, "window", cfg.RateLimitWindow)
	return ratelimit.NewMemory(cfg.RateLimitMax, cfg.RateLimitWindow), nil
}

// overlay builds an overlay FS for the given asset subdirectory.
func overlay(diskDir, sub string) (fs.FS, error) {
	embedded, err := assets.Defaults(sub)
	if err != nil {
		return nil, err
	}
	return assets.NewOverlay(diskDir, embedded), nil
}
