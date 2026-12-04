package store

import (
	"os"
	"strings"
	"testing"
)

func TestLoadConfigFromEnv_Defaults(t *testing.T) {
	// Clean environment while preserving outer RICO_DB_* values for subsequent tests
	for _, k := range []string{
		"RICO_DB_HOST",
		"RICO_DB_PORT",
		"RICO_DB_NAME",
		"RICO_DB_USER",
		"RICO_DB_PASSWORD",
		"RICO_DB_SSLMODE",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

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

func TestLoadWORMConfigFromEnv_Defaults(t *testing.T) {
	os.Unsetenv("RICO_S3_ENDPOINT")
	os.Unsetenv("RICO_S3_BUCKET")
	os.Unsetenv("RICO_S3_ACCESS_KEY")
	os.Unsetenv("RICO_S3_SECRET_KEY")
	os.Unsetenv("RICO_S3_USE_SSL")
	os.Unsetenv("RICO_S3_RETENTION_DAYS")

	cfg, err := LoadWORMConfigFromEnv()
	if err != nil {
		t.Fatalf("expected successful WORM config load with defaults, got: %v", err)
	}

	if cfg.Endpoint != DefaultS3Endpoint {
		t.Errorf("expected endpoint %s, got %s", DefaultS3Endpoint, cfg.Endpoint)
	}
	if cfg.Bucket != DefaultS3Bucket {
		t.Errorf("expected bucket %s, got %s", DefaultS3Bucket, cfg.Bucket)
	}
	if cfg.AccessKey != DefaultS3AccessKey {
		t.Errorf("expected access key %s, got %s", DefaultS3AccessKey, cfg.AccessKey)
	}
	if cfg.SecretKey != DefaultS3SecretKey {
		t.Errorf("expected secret key %s, got %s", DefaultS3SecretKey, cfg.SecretKey)
	}
	if cfg.UseSSL != DefaultS3UseSSL {
		t.Errorf("expected use_ssl %v, got %v", DefaultS3UseSSL, cfg.UseSSL)
	}
	if cfg.RetentionDays != DefaultS3RetentionDays {
		t.Errorf("expected retention days %d, got %d", DefaultS3RetentionDays, cfg.RetentionDays)
	}

	clientCfg := cfg.ToWORMClientConfig()
	if clientCfg.BucketName != DefaultS3Bucket {
		t.Errorf("expected client bucket %s, got %s", DefaultS3Bucket, clientCfg.BucketName)
	}
	if string(clientCfg.RetentionMode) != "COMPLIANCE" {
		t.Errorf("expected retention mode COMPLIANCE, got %s", clientCfg.RetentionMode)
	}
}

func TestLoadWORMConfigFromEnv_Custom(t *testing.T) {
	t.Setenv("RICO_S3_ENDPOINT", "s3.corp.internal:9000")
	t.Setenv("RICO_S3_BUCKET", "vault-evidence-secure")
	t.Setenv("RICO_S3_ACCESS_KEY", "operator_key")
	t.Setenv("RICO_S3_SECRET_KEY", "operator_secret")
	t.Setenv("RICO_S3_USE_SSL", "true")
	t.Setenv("RICO_S3_RETENTION_DAYS", "180")

	cfg, err := LoadWORMConfigFromEnv()
	if err != nil {
		t.Fatalf("expected successful custom WORM config load, got: %v", err)
	}

	if cfg.Endpoint != "s3.corp.internal:9000" {
		t.Errorf("expected endpoint s3.corp.internal:9000, got %s", cfg.Endpoint)
	}
	if cfg.Bucket != "vault-evidence-secure" {
		t.Errorf("expected bucket vault-evidence-secure, got %s", cfg.Bucket)
	}
	if cfg.UseSSL != true {
		t.Errorf("expected use_ssl true, got %v", cfg.UseSSL)
	}
	if cfg.RetentionDays != 180 {
		t.Errorf("expected retention 180, got %d", cfg.RetentionDays)
	}
}

func TestValidateWORMConfig_Errors(t *testing.T) {
	// Empty endpoint
	if err := ValidateWORMConfig(S3WORMConfig{Endpoint: "", Bucket: "vault", RetentionDays: 30}); err == nil {
		t.Error("expected error on empty endpoint, got nil")
	}

	// Empty bucket
	if err := ValidateWORMConfig(S3WORMConfig{Endpoint: "127.0.0.1:9000", Bucket: "", RetentionDays: 30}); err == nil {
		t.Error("expected error on empty bucket, got nil")
	}

	// Non-positive retention days
	if err := ValidateWORMConfig(S3WORMConfig{Endpoint: "127.0.0.1:9000", Bucket: "vault", RetentionDays: 0}); err == nil {
		t.Error("expected error on zero retention days, got nil")
	}

	// Invalid env parse
	t.Setenv("RICO_S3_USE_SSL", "not-a-bool")
	if _, err := LoadWORMConfigFromEnv(); err == nil {
		t.Error("expected error on invalid RICO_S3_USE_SSL, got nil")
	}

	t.Setenv("RICO_S3_USE_SSL", "false")
	t.Setenv("RICO_S3_RETENTION_DAYS", "not-an-int")
	if _, err := LoadWORMConfigFromEnv(); err == nil {
		t.Error("expected error on invalid RICO_S3_RETENTION_DAYS, got nil")
	}
}

func TestLoadConfigFromEnv_PoolTuning(t *testing.T) {
	t.Setenv("RICO_DB_POOL_MAX_CONNS", "64")
	t.Setenv("RICO_DB_POOL_MIN_CONNS", "8")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("expected pool tuning env load to succeed, got: %v", err)
	}
	if cfg.PoolMaxConns != 64 || cfg.PoolMinConns != 8 {
		t.Fatalf("unexpected pool tuning values: max=%d min=%d", cfg.PoolMaxConns, cfg.PoolMinConns)
	}

	// Reject min > max
	t.Setenv("RICO_DB_POOL_MAX_CONNS", "10")
	t.Setenv("RICO_DB_POOL_MIN_CONNS", "20")
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatalf("expected validation error when min conns > max conns")
	}

	// Reject non-positive max conns
	t.Setenv("RICO_DB_POOL_MAX_CONNS", "0")
	t.Setenv("RICO_DB_POOL_MIN_CONNS", "0")
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatalf("expected error for RICO_DB_POOL_MAX_CONNS=0")
	}
}
