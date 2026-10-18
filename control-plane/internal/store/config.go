package store

import (
	"fmt"
	"os"
	"strconv"
)

// Default database configuration constants complying with GEMINI.md policy.
const (
	DefaultDBHost     = "127.0.0.1"
	DefaultDBPort     = 5099 // Strictly mandatory port 5099
	DefaultDBName     = "rric00_evidence_db"
	DefaultDBUser     = "rric00_admin"
	DefaultDBPassword = "rric00_secure_pass"
	DefaultDBSSLMode  = "verify-full"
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

	cfg := Config{
		Host:     host,
		Port:     port,
		User:     user,
		Password: password,
		Database: dbName,
		SSLMode:  sslMode,
	}

	if err := ValidateConfig(cfg); err != nil {
		return Config{}, err
	}

	return cfg, nil
}
