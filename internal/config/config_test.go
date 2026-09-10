package config

import (
	"log/slog"
	"testing"
)

// Minimum env for Load to succeed.
func baseEnv(t *testing.T) {
	t.Setenv("HYDRA_ADMIN_BASE_URL", "http://hydra")
	t.Setenv("DSN_REMOTE_DATABASE", "postgres://u:p@h:5432/d")
	t.Setenv("APP_SECRET", "secret")
	t.Setenv("ALTCHA_ENABLED", "false")
}

func TestHydraAPIPathPrefixResolution(t *testing.T) {
	t.Run("unset defaults to /admin", func(t *testing.T) {
		baseEnv(t)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.HydraAPIPathPrefix != "/admin" {
			t.Errorf("got %q, want /admin", cfg.HydraAPIPathPrefix)
		}
	})

	t.Run("explicit empty wins (dispatcher mode)", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("HYDRA_API_PATH_PREFIX", "")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.HydraAPIPathPrefix != "" {
			t.Errorf("got %q, want empty string", cfg.HydraAPIPathPrefix)
		}
	})

	t.Run("custom value honored", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("HYDRA_API_PATH_PREFIX", "/custom")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.HydraAPIPathPrefix != "/custom" {
			t.Errorf("got %q, want /custom", cfg.HydraAPIPathPrefix)
		}
	})
}

func TestClaimScopesDefault(t *testing.T) {
	baseEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClaimScopes["email"] != "email" {
		t.Errorf("default email mapping = %q, want email", cfg.ClaimScopes["email"])
	}
}

func TestClaimScopesParse(t *testing.T) {
	baseEnv(t)
	t.Setenv("CLAIM_SCOPES", "email:email, lastname:profile ,firstname:profile,bad")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"email": "email", "lastname": "profile", "firstname": "profile"}
	for k, v := range want {
		if cfg.ClaimScopes[k] != v {
			t.Errorf("ClaimScopes[%q] = %q, want %q", k, cfg.ClaimScopes[k], v)
		}
	}
	if _, ok := cfg.ClaimScopes["bad"]; ok {
		t.Error("malformed entry without colon should be skipped")
	}
}

func TestSaltColumnExplicitEmptyWins(t *testing.T) {
	baseEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SQLLogin.SaltColumnName != "salt" {
		t.Errorf("default salt column = %q, want salt", cfg.SQLLogin.SaltColumnName)
	}

	t.Setenv("SALT_COLUMN_NAME", "")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SQLLogin.SaltColumnName != "" {
		t.Errorf("explicit empty salt column = %q, want empty (no salt)", cfg.SQLLogin.SaltColumnName)
	}
}

func TestAuthAMRDefault(t *testing.T) {
	baseEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AuthAMR) != 1 || cfg.AuthAMR[0] != "pwd" {
		t.Errorf("AuthAMR = %v, want [pwd]", cfg.AuthAMR)
	}
	if !cfg.ConsentRemember {
		t.Error("ConsentRemember should default true")
	}
}

func TestAuthAMRExplicitEmptyWins(t *testing.T) {
	baseEnv(t)
	t.Setenv("AUTH_AMR", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AuthAMR) != 0 {
		t.Errorf("AUTH_AMR=\"\" should disable amr, got %v", cfg.AuthAMR)
	}
}

func TestAltchaWidgetScriptExplicitEmptyWins(t *testing.T) {
	baseEnv(t)
	t.Setenv("ALTCHA_WIDGET_SCRIPT", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AltchaWidgetScript != "" {
		t.Errorf("explicit empty widget script = %q, want empty", cfg.AltchaWidgetScript)
	}
}

func TestLogLevelDefault(t *testing.T) {
	baseEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("default LogLevel = %q, want info", cfg.LogLevel)
	}
	if cfg.SlogLevel() != slog.LevelInfo {
		t.Errorf("default SlogLevel = %v, want %v", cfg.SlogLevel(), slog.LevelInfo)
	}
}

func TestLogLevelValues(t *testing.T) {
	cases := []struct {
		env  string
		want slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"warning", slog.LevelWarn},
		{"error", slog.LevelError},
		{"DEBUG", slog.LevelDebug}, // case-insensitive
	}
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			baseEnv(t)
			t.Setenv("LOG_LEVEL", tc.env)
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.SlogLevel(); got != tc.want {
				t.Errorf("LOG_LEVEL=%q -> %v, want %v", tc.env, got, tc.want)
			}
		})
	}
}

func TestLogLevelInvalidRejected(t *testing.T) {
	baseEnv(t)
	t.Setenv("LOG_LEVEL", "trace")
	if _, err := Load(); err == nil {
		t.Fatal("invalid LOG_LEVEL should be rejected by Validate")
	}
}
