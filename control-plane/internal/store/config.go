package store

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/rric00/control-plane/internal/store/worm"
)

// Default database configuration constants complying with GEMINI.md policy.
const (
	DefaultDBHost         = "127.0.0.1"
	DefaultDBPort         = 5099 // Strictly mandatory port 5099
	ProhibitedDBPort      = 5432 // Legacy PostgreSQL port strictly forbidden
	DefaultDBName         = "rric00_evidence_db"
	DefaultDBUser         = "rric00_admin"
	DefaultDBPassword     = "rric00_secure_pass"
	DefaultDBSSLMode      = "verify-full"
	DefaultDBPoolMaxConns = 25
)

// DefaultConfig returns the default configuration for PostgreSQL on mandatory port 5099.
func DefaultConfig() Config {
	return Config{
		Host:         DefaultDBHost,
		Port:         DefaultDBPort,
		Database:     DefaultDBName,
		User:         DefaultDBUser,
		Password:     DefaultDBPassword,
		SSLMode:      ResolveDefaultSSLMode(DefaultDBHost),
		PoolMaxConns: DefaultDBPoolMaxConns,
	}
}

// Default WORM S3 object storage configuration constants.
const (
	DefaultS3Endpoint      = "127.0.0.1:9000"
	DefaultS3Bucket        = "rric00-evidence-vault"
	DefaultS3AccessKey     = "minioadmin"
	DefaultS3SecretKey     = "minioadmin"
	DefaultS3UseSSL        = false
	DefaultS3RetentionDays = 365
)

// ResolveDefaultSSLMode implements smart SSLMode fallback for containerized/local PostgreSQL.
// In production (RICO_ENV=production), strictly requires "verify-full".
// In local development (127.0.0.1 or localhost), safely falls back to "disable" to support local containers.
func ResolveDefaultSSLMode(host string) string {
	if os.Getenv("RICO_ENV") == "production" {
		return "verify-full"
	}
	if host == "127.0.0.1" || host == "localhost" || host == "" {
		return "disable"
	}
	return "prefer"
}

// ValidateConfig verifies that the configuration strictly complies with engineering rules.
func ValidateConfig(cfg Config) error {
	if cfg.Port != DefaultDBPort {
		return fmt.Errorf("engineering policy violation: PostgreSQL port must strictly be %d, got %d", DefaultDBPort, cfg.Port)
	}
	if cfg.Host == "" {
		return fmt.Errorf("host cannot be empty")
	}
	if cfg.Database == "" {
		return fmt.Errorf("database name cannot be empty")
	}
	if cfg.User == "" {
		return fmt.Errorf("user cannot be empty")
	}
	if cfg.PoolMaxConns < 0 {
		return fmt.Errorf("pool_max_conns cannot be negative, got %d", cfg.PoolMaxConns)
	}
	if cfg.PoolMinConns < 0 {
		return fmt.Errorf("pool_min_conns cannot be negative, got %d", cfg.PoolMinConns)
	}
	effectiveMax := cfg.PoolMaxConns
	if effectiveMax == 0 {
		effectiveMax = DefaultDBPoolMaxConns
	}
	if cfg.PoolMinConns > effectiveMax {
		return fmt.Errorf("pool_min_conns (%d) cannot exceed pool_max_conns (%d)", cfg.PoolMinConns, effectiveMax)
	}
	return nil
}

// LoadConfigFromEnv reads database configuration from environment variables with safe defaults.
// Hard validates strict Port 5099 compliance in accordance with GEMINI.md.
func LoadConfigFromEnv() (Config, error) {
	host := os.Getenv("RICO_DB_HOST")
	if host == "" {
		host = DefaultDBHost
	}

	port := DefaultDBPort
	if portStr := os.Getenv("RICO_DB_PORT"); portStr != "" {
		parsedPort, err := strconv.Atoi(portStr)
		if err != nil {
			return Config{}, fmt.Errorf("invalid RICO_DB_PORT value '%s': %w", portStr, err)
		}
		port = parsedPort
	}

	dbName := os.Getenv("RICO_DB_NAME")
	if dbName == "" {
		dbName = DefaultDBName
	}

	user := os.Getenv("RICO_DB_USER")
	if user == "" {
		user = DefaultDBUser
	}

	password := os.Getenv("RICO_DB_PASSWORD")
	if password == "" {
		password = DefaultDBPassword
	}

	sslMode := os.Getenv("RICO_DB_SSLMODE")
	if sslMode == "" {
		sslMode = ResolveDefaultSSLMode(host)
	}

	poolMaxConns := int32(DefaultDBPoolMaxConns)
	if maxStr := os.Getenv("RICO_DB_POOL_MAX_CONNS"); maxStr != "" {
		parsedMax, err := strconv.ParseInt(maxStr, 10, 32)
		if err != nil || parsedMax <= 0 {
			return Config{}, fmt.Errorf("invalid RICO_DB_POOL_MAX_CONNS value '%s': must be positive integer", maxStr)
		}
		poolMaxConns = int32(parsedMax) // #nosec G115 - ParseInt bitSize=32 guarantees int32 bounds
	}

	var poolMinConns int32
	if minStr := os.Getenv("RICO_DB_POOL_MIN_CONNS"); minStr != "" {
		parsedMin, err := strconv.ParseInt(minStr, 10, 32)
		if err != nil || parsedMin < 0 {
			return Config{}, fmt.Errorf("invalid RICO_DB_POOL_MIN_CONNS value '%s': must be non-negative integer", minStr)
		}
		poolMinConns = int32(parsedMin) // #nosec G115 - ParseInt bitSize=32 guarantees int32 bounds
	}

	var maxLifetime time.Duration
	if lifeStr := os.Getenv("RICO_DB_POOL_MAX_CONN_LIFETIME"); lifeStr != "" {
		d, err := time.ParseDuration(lifeStr)
		if err != nil || d < 0 {
			return Config{}, fmt.Errorf("invalid RICO_DB_POOL_MAX_CONN_LIFETIME value '%s'", lifeStr)
		}
		maxLifetime = d
	}

	cfg := Config{
		Host:                host,
		Port:                port,
		User:                user,
		Password:            password,
		Database:            dbName,
		SSLMode:             sslMode,
		PoolMaxConns:        poolMaxConns,
		PoolMinConns:        poolMinConns,
		PoolMaxConnLifetime: maxLifetime,
	}

	if err := ValidateConfig(cfg); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// S3WORMConfig encapsulates configuration for MinIO/S3 enterprise WORM object storage.
type S3WORMConfig struct {
	Endpoint      string
	Bucket        string
	AccessKey     string
	SecretKey     string
	UseSSL        bool
	RetentionDays int
}

// ToWORMClientConfig converts S3WORMConfig to worm.WORMClientConfig for client instantiation.
func (c S3WORMConfig) ToWORMClientConfig() worm.WORMClientConfig {
	return worm.WORMClientConfig{
		Endpoint:        c.Endpoint,
		BucketName:      c.Bucket,
		AccessKeyID:     c.AccessKey,
		SecretAccessKey: c.SecretKey,
		UseSSL:          c.UseSSL,
		RetentionDays:   c.RetentionDays,
		RetentionMode:   minio.Compliance,
	}
}

// ValidateWORMConfig verifies that S3 WORM configuration meets compliance and network requirements.
func ValidateWORMConfig(cfg S3WORMConfig) error {
	if cfg.Endpoint == "" {
		return fmt.Errorf("WORM S3 endpoint cannot be empty")
	}
	if cfg.Bucket == "" {
		return fmt.Errorf("WORM S3 bucket cannot be empty")
	}
	if cfg.RetentionDays <= 0 {
		return fmt.Errorf("WORM retention days must be greater than zero, got %d", cfg.RetentionDays)
	}
	return nil
}

// LoadWORMConfigFromEnv loads S3 WORM object vault configuration from environment variables.
func LoadWORMConfigFromEnv() (S3WORMConfig, error) {
	endpoint := os.Getenv("RICO_S3_ENDPOINT")
	if endpoint == "" {
		endpoint = DefaultS3Endpoint
	}

	bucket := os.Getenv("RICO_S3_BUCKET")
	if bucket == "" {
		bucket = DefaultS3Bucket
	}

	accessKey := os.Getenv("RICO_S3_ACCESS_KEY")
	if accessKey == "" {
		accessKey = DefaultS3AccessKey
	}

	secretKey := os.Getenv("RICO_S3_SECRET_KEY")
	if secretKey == "" {
		secretKey = DefaultS3SecretKey
	}

	useSSL := DefaultS3UseSSL
	if sslStr := os.Getenv("RICO_S3_USE_SSL"); sslStr != "" {
		parsedSSL, err := strconv.ParseBool(sslStr)
		if err != nil {
			return S3WORMConfig{}, fmt.Errorf("invalid RICO_S3_USE_SSL value '%s': %w", sslStr, err)
		}
		useSSL = parsedSSL
	}

	retentionDays := DefaultS3RetentionDays
	if retStr := os.Getenv("RICO_S3_RETENTION_DAYS"); retStr != "" {
		parsedRet, err := strconv.Atoi(retStr)
		if err != nil {
			return S3WORMConfig{}, fmt.Errorf("invalid RICO_S3_RETENTION_DAYS value '%s': %w", retStr, err)
		}
		retentionDays = parsedRet
	}

	cfg := S3WORMConfig{
		Endpoint:      endpoint,
		Bucket:        bucket,
		AccessKey:     accessKey,
		SecretKey:     secretKey,
		UseSSL:        useSSL,
		RetentionDays: retentionDays,
	}

	if err := ValidateWORMConfig(cfg); err != nil {
		return S3WORMConfig{}, err
	}

	return cfg, nil
}
