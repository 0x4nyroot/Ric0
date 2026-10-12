package store

import (
	"testing"
)

func TestMigrator_NilPoolHandling(t *testing.T) {
	migrator := NewMigrator(nil, "deployments/migrations")

	_, err := migrator.Up()
	if err == nil {
		t.Errorf("expected error when running Up on nil connection pool")
	}

	err = migrator.Down(1)
	if err == nil {
		t.Errorf("expected error when running Down on nil connection pool")
	}

	_, _, err = migrator.Version()
	if err == nil {
		t.Errorf("expected error when checking Version on nil connection pool")
	}

	err = migrator.Force(1)
	if err == nil {
		t.Errorf("expected error when running Force on nil connection pool")
	}
}
