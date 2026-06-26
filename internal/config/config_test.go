package config

import "testing"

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
