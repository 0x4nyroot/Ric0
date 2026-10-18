package repository_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func TestPgWorkspaceRepo_Create(t *testing.T) {
	ctx := context.Background()
	testUUID := "a0000000-0000-0000-0000-000000000001"
	testTime := time.Now().UTC().Truncate(time.Microsecond)

	t.Run("success", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = testUUID
						*dest[1].(*string) = "Main Ops"
						*dest[2].(*string) = "Enterprise Corp"
						*dest[3].(*time.Time) = testTime
						return nil
					},
				}
			},
		}

		repo := repository.NewWorkspaceRepository(db)
		ws, err := repo.Create(ctx, "Main Ops", "Enterprise Corp")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ws.ID != testUUID || ws.Name != "Main Ops" || ws.ClientOrganization != "Enterprise Corp" {
			t.Errorf("unexpected workspace data: %+v", ws)
		}
	})

	t.Run("validation error on empty name", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewWorkspaceRepository(db)
		_, err := repo.Create(ctx, "", "Org")
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
		}
	})

	t.Run("duplicate key violation", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return &pgconn.PgError{Code: "23505", Message: "duplicate key"}
					},
				}
			},
		}

		repo := repository.NewWorkspaceRepository(db)
		_, err := repo.Create(ctx, "Existing Workspace", "Org")
		if !errors.Is(err, store.ErrDuplicateKey) {
			t.Errorf("expected ErrDuplicateKey, got %v", err)
		}
	})
}

func TestPgWorkspaceRepo_GetByID(t *testing.T) {
	ctx := context.Background()
	testUUID := "a0000000-0000-0000-0000-000000000001"

	t.Run("success", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = testUUID
						*dest[1].(*string) = "Production Test"
						*dest[2].(*string) = "Test Org"
						*dest[3].(*time.Time) = time.Now()
						return nil
					},
				}
			},
		}

		repo := repository.NewWorkspaceRepository(db)
		ws, err := repo.GetByID(ctx, testUUID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ws.ID != testUUID || ws.Name != "Production Test" {
			t.Errorf("unexpected workspace: %+v", ws)
		}
	})

	t.Run("invalid UUID format", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewWorkspaceRepository(db)
		_, err := repo.GetByID(ctx, "invalid-uuid")
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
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

		repo := repository.NewWorkspaceRepository(db)
		_, err := repo.GetByID(ctx, testUUID)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})
}

func TestPgWorkspaceRepo_GetByName(t *testing.T) {
	ctx := context.Background()

	t.Run("success", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = "a0000000-0000-0000-0000-000000000001"
						*dest[1].(*string) = "UniqueWorkspace"
						*dest[2].(*string) = "Org"
						*dest[3].(*time.Time) = time.Now()
						return nil
					},
				}
			},
		}

		repo := repository.NewWorkspaceRepository(db)
		ws, err := repo.GetByName(ctx, "UniqueWorkspace")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ws.Name != "UniqueWorkspace" {
			t.Errorf("unexpected name: %s", ws.Name)
		}
	})

	t.Run("empty name validation", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewWorkspaceRepository(db)
		_, err := repo.GetByName(ctx, "")
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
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

		repo := repository.NewWorkspaceRepository(db)
		_, err := repo.GetByName(ctx, "NonExistent")
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})
}

func TestPgWorkspaceRepo_List(t *testing.T) {
	ctx := context.Background()

	t.Run("empty list", func(t *testing.T) {
		db := &mockDB{
			queryFn: func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
				return newMockRows(nil), nil
			},
		}

		repo := repository.NewWorkspaceRepository(db)
		list, err := repo.List(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(list) != 0 {
			t.Errorf("expected empty list, got %d", len(list))
		}
	})
}

func TestPgWorkspaceRepo_Delete(t *testing.T) {
	ctx := context.Background()
	testUUID := "a0000000-0000-0000-0000-000000000001"

	t.Run("success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("DELETE 1"), nil
			},
		}

		repo := repository.NewWorkspaceRepository(db)
		if err := repo.Delete(ctx, testUUID); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("not found when 0 rows affected", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("DELETE 0"), nil
			},
		}

		repo := repository.NewWorkspaceRepository(db)
		err := repo.Delete(ctx, testUUID)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})

	t.Run("foreign key violation", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.CommandTag{}, &pgconn.PgError{Code: "23503", Message: "violates foreign key"}
			},
		}

		repo := repository.NewWorkspaceRepository(db)
		err := repo.Delete(ctx, testUUID)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}
