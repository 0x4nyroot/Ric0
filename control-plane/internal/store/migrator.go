package store

import (
	"errors"
	"fmt"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	pgxmigrate "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

// Migrator manages programmatic schema migrations using golang-migrate on top of pgx/v5.
type Migrator struct {
	pool           *pgxpool.Pool
	migrationsPath string
}

// NewMigrator initializes a new schema Migrator instance with the given connection pool.
func NewMigrator(pool *pgxpool.Pool, migrationsPath string) *Migrator {
	return &Migrator{
		pool:           pool,
		migrationsPath: migrationsPath,
	}
}

// newMigrateInstance builds a golang-migrate driver and source binding.
func (m *Migrator) newMigrateInstance() (*migrate.Migrate, error) {
	if m.pool == nil {
		return nil, fmt.Errorf("migrator error: connection pool cannot be nil")
	}

	sourceURL := m.migrationsPath
	if !strings.HasPrefix(sourceURL, "file://") {
		sourceURL = "file://" + sourceURL
	}

	sqlDB := stdlib.OpenDBFromPool(m.pool)
	driver, err := pgxmigrate.WithInstance(sqlDB, &pgxmigrate.Config{
		MigrationsTable: "schema_migrations",
	})
	if err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("failed to create migrate database driver: %w", err)
	}

	instance, err := migrate.NewWithDatabaseInstance(sourceURL, "pgx5", driver)
	if err != nil {
		_ = driver.Close()
		_ = sqlDB.Close()
		return nil, fmt.Errorf("failed to initialize migrate engine: %w", err)
	}

	return instance, nil
}

// Up applies all available database migrations. If no migrations are pending,
// it returns the current schema version without error.
func (m *Migrator) Up() (uint, error) {
	mig, err := m.newMigrateInstance()
	if err != nil {
		return 0, err
	}
	defer func() { _, _ = mig.Close() }()

	if err := mig.Up(); err != nil {
		if errors.Is(err, migrate.ErrNoChange) {
			v, _, verErr := mig.Version()
			if verErr != nil {
				return 0, nil
			}
			return v, nil
		}
		return 0, fmt.Errorf("migration up failed: %w", err)
	}

	v, _, err := mig.Version()
	if err != nil {
		return 0, fmt.Errorf("failed to retrieve version after migration: %w", err)
	}
	return v, nil
}

// Down rolls back the specified number of migration steps.
// If steps <= 0, rolls back all applied migrations.
func (m *Migrator) Down(steps int) error {
	mig, err := m.newMigrateInstance()
	if err != nil {
		return err
	}
	defer func() { _, _ = mig.Close() }()

	if steps <= 0 {
		err = mig.Down()
	} else {
		err = mig.Steps(-steps)
	}

	if err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migration down failed: %w", err)
	}
	return nil
}

// Version returns the current database migration version and whether the schema is dirty.
func (m *Migrator) Version() (uint, bool, error) {
	mig, err := m.newMigrateInstance()
	if err != nil {
		return 0, false, err
	}
	defer func() { _, _ = mig.Close() }()

	v, dirty, err := mig.Version()
	if err != nil {
		if errors.Is(err, migrate.ErrNilVersion) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("failed to check migration version: %w", err)
	}

	if dirty {
		return v, true, fmt.Errorf("MIGRATION_DIRTY_STATE: database schema is dirty at version %d", v)
	}

	return v, false, nil
}

// Force forcefully sets the migration version in the database to recover from dirty states.
func (m *Migrator) Force(version int) error {
	mig, err := m.newMigrateInstance()
	if err != nil {
		return err
	}
	defer func() { _, _ = mig.Close() }()

	if err := mig.Force(version); err != nil {
		return fmt.Errorf("failed to force migration version %d: %w", version, err)
	}
	return nil
}

// Package-level convenience functions matching Phase 2 plan specifications

// MigrateUp applies all pending migrations using the provided pool.
func MigrateUp(pool *pgxpool.Pool, migrationsPath string) (uint, error) {
	m := NewMigrator(pool, migrationsPath)
	return m.Up()
}

// MigrateDown rolls back steps migrations using the provided pool.
func MigrateDown(pool *pgxpool.Pool, migrationsPath string, steps int) error {
	m := NewMigrator(pool, migrationsPath)
	return m.Down(steps)
}

// MigrateVersion retrieves the active schema version using the provided pool.
func MigrateVersion(pool *pgxpool.Pool, migrationsPath string) (uint, bool, error) {
	m := NewMigrator(pool, migrationsPath)
	return m.Version()
}
