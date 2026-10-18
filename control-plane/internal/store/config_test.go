package store

import (
	"os"
	"strings"
	"testing"
)

func TestLoadConfigFromEnv_Defaults(t *testing.T) {
	// Clean environment
	os.Unsetenv("RICO_DB_HOST")
	os.Unsetenv("RICO_DB_PORT")
	os.Unsetenv("RICO_DB_NAME")
	os.Unsetenv("RICO_DB_USER")
	os.Unsetenv("RICO_DB_PASSWORD")
	os.Unsetenv("RICO_DB_SSLMODE")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("expected successful config load with defaults, got err: %v", err)
	}

	if cfg.Port != 5099 {
		t.Errorf("expected default port 5099, got %d", cfg.Port)
	}
	if cfg.Host != DefaultDBHost {
		t.Errorf("expected host %s, got %s", DefaultDBHost, cfg.Host)
	}
	if cfg.Database != DefaultDBName {
		t.Errorf("expected database %s, got %s", DefaultDBName, cfg.Database)
	}
	if cfg.User != DefaultDBUser {
		t.Errorf("expected user %s, got %s", DefaultDBUser, cfg.User)
	}
	if cfg.Password != DefaultDBPassword {
		t.Errorf("expected password %s, got %s", DefaultDBPassword, cfg.Password)
	}
	expectedSSL := ResolveDefaultSSLMode(cfg.Host)
	if cfg.SSLMode != expectedSSL {
		t.Errorf("expected sslmode %s, got %s", expectedSSL, cfg.SSLMode)
	}
}

func TestLoadConfigFromEnv_ProductionSSLMode(t *testing.T) {
	t.Setenv("RICO_ENV", "production")
	os.Unsetenv("RICO_DB_SSLMODE")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("expected successful config load in production, got err: %v", err)
	}
	if cfg.SSLMode != "verify-full" {
		t.Errorf("expected verify-full in production, got %s", cfg.SSLMode)
	}
}

func TestLoadConfigFromEnv_CustomValid(t *testing.T) {
	t.Setenv("RICO_DB_HOST", "10.100.0.15")
	t.Setenv("RICO_DB_PORT", "5099") // Strictly 5099
	t.Setenv("RICO_DB_NAME", "custom_rico_db")
	t.Setenv("RICO_DB_USER", "custom_operator")
	t.Setenv("RICO_DB_PASSWORD", "custom_pass_123")
	t.Setenv("RICO_DB_SSLMODE", "require")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("expected successful custom config load, got err: %v", err)
	}

	if cfg.Host != "10.100.0.15" {
		t.Errorf("expected host 10.100.0.15, got %s", cfg.Host)
	}
	if cfg.Port != 5099 {
		t.Errorf("expected port 5099, got %d", cfg.Port)
	}
	if cfg.Database != "custom_rico_db" {
		t.Errorf("expected db custom_rico_db, got %s", cfg.Database)
	}
	if cfg.User != "custom_operator" {
		t.Errorf("expected user custom_operator, got %s", cfg.User)
	}
	if cfg.Password != "custom_pass_123" {
		t.Errorf("expected password custom_pass_123, got %s", cfg.Password)
	}
	if cfg.SSLMode != "require" {
		t.Errorf("expected sslmode require, got %s", cfg.SSLMode)
	}
}

func TestLoadConfigFromEnv_RejectStandardPort5432(t *testing.T) {
	t.Setenv("RICO_DB_PORT", "5432")

	_, err := LoadConfigFromEnv()
	if err == nil {
		t.Fatalf("expected error for forbidden port 5432 per GEMINI.md, got nil")
	}

	if !strings.Contains(err.Error(), "5099") {
		t.Errorf("error message should mention mandatory port 5099, got: %v", err)
	}
}

func TestLoadConfigFromEnv_InvalidPortFormat(t *testing.T) {
	t.Setenv("RICO_DB_PORT", "invalid-port-string")

	_, err := LoadConfigFromEnv()
	if err == nil {
		t.Fatalf("expected error for non-integer port, got nil")
	}
}

func TestValidateConfig_RequiredFields(t *testing.T) {
	// Empty host
	cfgNoHost := Config{Port: 5099, Database: "db", User: "usr"}
	if err := ValidateConfig(cfgNoHost); err == nil {
		t.Errorf("expected error for empty host")
	}

	// Empty database
	cfgNoDB := Config{Host: "localhost", Port: 5099, User: "usr"}
	if err := ValidateConfig(cfgNoDB); err == nil {
		t.Errorf("expected error for empty database")
	}

	// Empty user
	cfgNoUser := Config{Host: "localhost", Port: 5099, Database: "db"}
	if err := ValidateConfig(cfgNoUser); err == nil {
		t.Errorf("expected error for empty user")
	}
}
