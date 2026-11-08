package store_test

import (
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/store"
)

// TestStartupSelfTest_MigratorValidation verifies fail-closed validation on nil pools.
func TestStartupSelfTest_MigratorValidation(t *testing.T) {
	m := store.NewMigrator(nil, "deployments/migrations")

	t.Run("nil pool Up() error", func(t *testing.T) {
		_, err := m.Up()
		if err == nil {
			t.Fatal("expected error when running migrations on nil pool, got nil")
		}
		if !strings.Contains(err.Error(), "connection pool cannot be nil") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("nil pool Down() error", func(t *testing.T) {
		err := m.Down(1)
		if err == nil {
			t.Fatal("expected error when rolling back migrations on nil pool, got nil")
		}
	})

	t.Run("nil pool Version() error", func(t *testing.T) {
		_, _, err := m.Version()
		if err == nil {
			t.Fatal("expected error when checking migration version on nil pool, got nil")
		}
	})
}
