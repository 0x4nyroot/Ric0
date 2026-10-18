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

func TestPgCampaignRepo_Create(t *testing.T) {
	ctx := context.Background()
	wsUUID := "d0000000-0000-0000-0000-000000000001"
	campUUID := "d0000000-0000-0000-0000-000000000002"
	now := time.Now().UTC()

	t.Run("success with default CREATED status", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = campUUID
						*dest[1].(*string) = wsUUID
						*dest[2].(*string) = "Q4 Enterprise Audit"
						mitre := "MITRE-ATT&CK-Enterprise-v15"
						*dest[3].(**string) = &mitre
						*dest[4].(*string) = "CREATED"
						*dest[5].(**time.Time) = nil
						*dest[6].(**time.Time) = nil
						*dest[7].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewCampaignRepository(db)
		campaign := &store.Campaign{
			WorkspaceID:  wsUUID,
			Name:         "Q4 Enterprise Audit",
			MitreProfile: "MITRE-ATT&CK-Enterprise-v15",
		}

		created, err := repo.Create(ctx, campaign)
		if err != nil {
			t.Fatalf("unexpected error creating campaign: %v", err)
		}
		if created.ID != campUUID || created.Status != store.CampaignStatusCreated {
			t.Errorf("unexpected campaign: %+v", created)
		}
	})

	t.Run("invalid status enum rejection", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewCampaignRepository(db)
		campaign := &store.Campaign{
			WorkspaceID: wsUUID,
			Name:        "Bad Status Campaign",
			Status:      store.CampaignStatus("UNKNOWN_STATUS"),
		}

		_, err := repo.Create(ctx, campaign)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for bad status, got %v", err)
		}
	})

	t.Run("empty name rejection", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewCampaignRepository(db)
		campaign := &store.Campaign{
			WorkspaceID: wsUUID,
			Name:        "",
		}

		_, err := repo.Create(ctx, campaign)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for empty name, got %v", err)
		}
	})

	t.Run("foreign key violation for non-existent workspace", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return &pgconn.PgError{Code: "23503", Message: "violates foreign key workspace_id"}
					},
				}
			},
		}

		repo := repository.NewCampaignRepository(db)
		campaign := &store.Campaign{
			WorkspaceID: wsUUID,
			Name:        "Test Campaign",
		}

		_, err := repo.Create(ctx, campaign)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}

func TestPgCampaignRepo_UpdateStatus(t *testing.T) {
	ctx := context.Background()
	campUUID := "d0000000-0000-0000-0000-000000000002"

	t.Run("success to ACTIVE", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 1"), nil
			},
		}

		repo := repository.NewCampaignRepository(db)
		if err := repo.UpdateStatus(ctx, campUUID, store.CampaignStatusActive); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("invalid status enum rejection", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewCampaignRepository(db)
		err := repo.UpdateStatus(ctx, campUUID, store.CampaignStatus("INVALID"))
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 0"), nil
			},
		}

		repo := repository.NewCampaignRepository(db)
		err := repo.UpdateStatus(ctx, campUUID, store.CampaignStatusCompleted)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})
}

func TestPgCampaignRepo_SetStartedAndFinished(t *testing.T) {
	ctx := context.Background()
	campUUID := "d0000000-0000-0000-0000-000000000002"
	now := time.Now().UTC()

	t.Run("SetStarted success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 1"), nil
			},
		}

		repo := repository.NewCampaignRepository(db)
		if err := repo.SetStarted(ctx, campUUID, now); err != nil {
			t.Fatalf("unexpected error setting started: %v", err)
		}
	})

	t.Run("SetFinished success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 1"), nil
			},
		}

		repo := repository.NewCampaignRepository(db)
		if err := repo.SetFinished(ctx, campUUID, now); err != nil {
			t.Fatalf("unexpected error setting finished: %v", err)
		}
	})

	t.Run("SetStarted zero timestamp rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewCampaignRepository(db)
		err := repo.SetStarted(ctx, campUUID, time.Time{})
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for zero started_at, got %v", err)
		}
	})

	t.Run("SetFinished zero timestamp rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewCampaignRepository(db)
		err := repo.SetFinished(ctx, campUUID, time.Time{})
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for zero finished_at, got %v", err)
		}
	})
}

func TestPgCampaignRepo_Delete(t *testing.T) {
	ctx := context.Background()
	campUUID := "d0000000-0000-0000-0000-000000000002"

	t.Run("success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("DELETE 1"), nil
			},
		}

		repo := repository.NewCampaignRepository(db)
		if err := repo.Delete(ctx, campUUID); err != nil {
			t.Fatalf("unexpected error deleting campaign: %v", err)
		}
	})

	t.Run("foreign key violation when active runs exist", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.CommandTag{}, &pgconn.PgError{Code: "23503", Message: "violates foreign key validation_runs"}
			},
		}

		repo := repository.NewCampaignRepository(db)
		err := repo.Delete(ctx, campUUID)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}
