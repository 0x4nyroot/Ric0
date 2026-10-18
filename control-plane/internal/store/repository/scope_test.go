package repository_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func TestPgScopeRepo_Create(t *testing.T) {
	ctx := context.Background()
	wsUUID := "b0000000-0000-0000-0000-000000000001"
	scopeUUID := "b0000000-0000-0000-0000-000000000002"
	now := time.Now().UTC()
	start := now
	end := now.Add(2 * time.Hour)

	validScope := &store.Scope{
		WorkspaceID:    wsUUID,
		Name:           "Corp Prod DMZ",
		AllowedCIDRs:   []string{"10.200.10.0/24", "10.200.20.0/24"},
		BlacklistedIPs: []string{"10.200.10.1", "10.200.10.5"},
		WindowStart:    start,
		WindowEnd:      end,
		SigningPubkey:  "ed25519-valid-public-key",
	}

	t.Run("success with JSONB round-trip", func(t *testing.T) {
		cidrsBytes, _ := json.Marshal(validScope.AllowedCIDRs)
		blBytes, _ := json.Marshal(validScope.BlacklistedIPs)

		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = scopeUUID
						*dest[1].(*string) = wsUUID
						*dest[2].(*string) = "Corp Prod DMZ"
						*dest[3].(*[]byte) = cidrsBytes
						*dest[4].(*[]byte) = blBytes
						*dest[5].(*time.Time) = start
						*dest[6].(*time.Time) = end
						*dest[7].(*string) = "ed25519-valid-public-key"
						*dest[8].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewScopeRepository(db)
		created, err := repo.Create(ctx, validScope)
		if err != nil {
			t.Fatalf("unexpected error creating scope: %v", err)
		}
		if created.ID != scopeUUID {
			t.Errorf("expected ID %s, got %s", scopeUUID, created.ID)
		}
		if len(created.AllowedCIDRs) != 2 || created.AllowedCIDRs[0] != "10.200.10.0/24" {
			t.Errorf("unexpected allowed_cidrs: %v", created.AllowedCIDRs)
		}
		if len(created.BlacklistedIPs) != 2 || created.BlacklistedIPs[1] != "10.200.10.5" {
			t.Errorf("unexpected blacklisted_ips: %v", created.BlacklistedIPs)
		}
	})

	t.Run("validation error on invalid workspace UUID", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewScopeRepository(db)
		invalid := *validScope
		invalid.WorkspaceID = "not-a-uuid"
		_, err := repo.Create(ctx, &invalid)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
		}
	})

	t.Run("validation error on empty allowed CIDRs", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewScopeRepository(db)
		invalid := *validScope
		invalid.AllowedCIDRs = []string{}
		_, err := repo.Create(ctx, &invalid)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
		}
	})

	t.Run("foreign key violation on non-existent workspace", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return &pgconn.PgError{Code: "23503", Message: "violates foreign key workspace_id"}
					},
				}
			},
		}

		repo := repository.NewScopeRepository(db)
		_, err := repo.Create(ctx, validScope)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}

func TestPgScopeRepo_GetByID(t *testing.T) {
	ctx := context.Background()
	scopeUUID := "b0000000-0000-0000-0000-000000000002"
	wsUUID := "b0000000-0000-0000-0000-000000000001"
	now := time.Now().UTC()

	t.Run("success", func(t *testing.T) {
		cidrsBytes, _ := json.Marshal([]string{"192.168.1.0/24"})
		blBytes, _ := json.Marshal([]string{})

		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = scopeUUID
						*dest[1].(*string) = wsUUID
						*dest[2].(*string) = "Branch Office"
						*dest[3].(*[]byte) = cidrsBytes
						*dest[4].(*[]byte) = blBytes
						*dest[5].(*time.Time) = now
						*dest[6].(*time.Time) = now.Add(time.Hour)
						*dest[7].(*string) = "pubkey"
						*dest[8].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewScopeRepository(db)
		sc, err := repo.GetByID(ctx, scopeUUID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if sc.Name != "Branch Office" || len(sc.AllowedCIDRs) != 1 {
			t.Errorf("unexpected scope: %+v", sc)
		}
	})

	t.Run("not found", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return pgx.ErrNoRows
					},
				}
			},
		}

		repo := repository.NewScopeRepository(db)
		_, err := repo.GetByID(ctx, scopeUUID)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})
}

func TestPgScopeRepo_Delete(t *testing.T) {
	ctx := context.Background()
	scopeUUID := "b0000000-0000-0000-0000-000000000002"

	t.Run("success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("DELETE 1"), nil
			},
		}

		repo := repository.NewScopeRepository(db)
		if err := repo.Delete(ctx, scopeUUID); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("cannot delete scope with active targets (RESTRICT)", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.CommandTag{}, &pgconn.PgError{Code: "23503", Message: "violates foreign key targets_scope_id_fkey"}
			},
		}

		repo := repository.NewScopeRepository(db)
		err := repo.Delete(ctx, scopeUUID)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}
