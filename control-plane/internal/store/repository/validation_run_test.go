package repository_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func TestPgValidationRunRepo_Create(t *testing.T) {
	ctx := context.Background()
	campUUID := "e0000000-0000-0000-0000-000000000001"
	targetUUID := "e0000000-0000-0000-0000-000000000002"
	runUUID := "e0000000-0000-0000-0000-000000000003"
	now := time.Now().UTC()

	t.Run("success with default STATE_PENDING", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = runUUID
						*dest[1].(*string) = campUUID
						*dest[2].(*string) = targetUUID
						*dest[3].(*string) = "plugin-t1082"
						*dest[4].(*string) = "STATE_PENDING"
						*dest[5].(*int) = 0
						*dest[6].(*bool) = false
						*dest[7].(**string) = nil
						*dest[8].(*time.Time) = now
						*dest[9].(**time.Time) = nil
						return nil
					},
				}
			},
		}

		repo := repository.NewValidationRunRepository(db)
		run := &store.ValidationRun{
			CampaignID: campUUID,
			TargetID:   targetUUID,
			PluginID:   "plugin-t1082",
		}

		created, err := repo.Create(ctx, run)
		if err != nil {
			t.Fatalf("unexpected error creating run: %v", err)
		}
		if created.ID != runUUID || created.CurrentState != statemachine.StatePending {
			t.Errorf("unexpected run created: %+v", created)
		}
	})

	t.Run("validation error on empty plugin_id", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewValidationRunRepository(db)
		run := &store.ValidationRun{
			CampaignID: campUUID,
			TargetID:   targetUUID,
			PluginID:   "",
		}

		_, err := repo.Create(ctx, run)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
		}
	})

	t.Run("foreign key violation", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return &pgconn.PgError{Code: "23503", Message: "foreign key campaign_id violated"}
					},
				}
			},
		}

		repo := repository.NewValidationRunRepository(db)
		run := &store.ValidationRun{
			CampaignID: campUUID,
			TargetID:   targetUUID,
			PluginID:   "plugin-t1082",
		}

		_, err := repo.Create(ctx, run)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}

func TestPgValidationRunRepo_UpdateState_PessimisticLock(t *testing.T) {
	ctx := context.Background()
	runUUID := "e0000000-0000-0000-0000-000000000003"

	t.Run("fast rejection of invalid transition before DB interaction", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				t.Fatal("DB must not be called for invalid in-memory FSM transition")
				return nil
			},
		}

		repo := repository.NewValidationRunRepository(db)
		// Illegal: STATE_PENDING cannot jump straight to STATE_COMPLETED
		err := repo.UpdateState(ctx, runUUID, statemachine.StatePending, statemachine.StateCompleted)
		if !errors.Is(err, store.ErrInvalidState) {
			t.Errorf("expected ErrInvalidState, got %v", err)
		}
	})

	t.Run("successful pessimistic state update", func(t *testing.T) {
		lockQueried := false
		updateExecuted := false
		var capturedTx *mockTx

		db := &mockDB{
			beginFn: func(ctx context.Context) (pgx.Tx, error) {
				capturedTx = &mockTx{
					queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
						lockQueried = true
						return &mockRow{
							scanFn: func(dest ...any) error {
								*dest[0].(*string) = string(statemachine.StatePending)
								return nil
							},
						}
					},
					execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
						updateExecuted = true
						return pgconn.NewCommandTag("UPDATE 1"), nil
					},
				}
				return capturedTx, nil
			},
		}

		repo := repository.NewValidationRunRepository(db)
		err := repo.UpdateState(ctx, runUUID, statemachine.StatePending, statemachine.StateScopeValidating)
		if err != nil {
			t.Fatalf("unexpected error updating state: %v", err)
		}
		if !lockQueried {
			t.Error("expected SELECT FOR UPDATE to execute within transaction")
		}
		if !updateExecuted {
			t.Error("expected UPDATE to execute within transaction")
		}
		if capturedTx == nil || !capturedTx.committed {
			t.Error("expected transaction commit to be called")
		}
	})

	t.Run("transaction begin failure", func(t *testing.T) {
		db := &mockDB{
			beginFn: func(ctx context.Context) (pgx.Tx, error) {
				return nil, errors.New("pool connection failure")
			},
		}

		repo := repository.NewValidationRunRepository(db)
		err := repo.UpdateState(ctx, runUUID, statemachine.StatePending, statemachine.StateScopeValidating)
		if err == nil {
			t.Fatal("expected error on begin failure, got nil")
		}
	})

	t.Run("transaction commit failure", func(t *testing.T) {
		db := &mockDB{
			beginFn: func(ctx context.Context) (pgx.Tx, error) {
				return &mockTx{
					queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
						return &mockRow{
							scanFn: func(dest ...any) error {
								*dest[0].(*string) = string(statemachine.StatePending)
								return nil
							},
						}
					},
					execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
						return pgconn.NewCommandTag("UPDATE 1"), nil
					},
					commitFn: func(ctx context.Context) error {
						return errors.New("commit disk flush error")
					},
				}, nil
			},
		}

		repo := repository.NewValidationRunRepository(db)
		err := repo.UpdateState(ctx, runUUID, statemachine.StatePending, statemachine.StateScopeValidating)
		if err == nil {
			t.Fatal("expected error on commit failure, got nil")
		}
	})

	t.Run("state drift detected clashing with expectedState", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						// DB is already in STATE_RUNNING, but caller expected STATE_PENDING
						*dest[0].(*string) = string(statemachine.StateRunning)
						return nil
					},
				}
			},
		}

		repo := repository.NewValidationRunRepository(db)
		err := repo.UpdateState(ctx, runUUID, statemachine.StatePending, statemachine.StateScopeValidating)
		if !errors.Is(err, store.ErrStateConflict) {
			t.Errorf("expected ErrStateConflict, got %v", err)
		}
	})

	t.Run("run not found on lock acquisition", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return pgx.ErrNoRows
					},
				}
			},
		}

		repo := repository.NewValidationRunRepository(db)
		err := repo.UpdateState(ctx, runUUID, statemachine.StatePending, statemachine.StateScopeValidating)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})
}

func TestPgValidationRunRepo_Setters(t *testing.T) {
	ctx := context.Background()
	runUUID := "e0000000-0000-0000-0000-000000000003"
	now := time.Now().UTC()

	t.Run("SetCleanupVerified success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 1"), nil
			},
		}

		repo := repository.NewValidationRunRepository(db)
		if err := repo.SetCleanupVerified(ctx, runUUID, true); err != nil {
			t.Fatalf("unexpected error setting cleanup: %v", err)
		}
	})

	t.Run("SetError success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 1"), nil
			},
		}

		repo := repository.NewValidationRunRepository(db)
		if err := repo.SetError(ctx, runUUID, "runner watchdog timeout"); err != nil {
			t.Fatalf("unexpected error setting error: %v", err)
		}
	})

	t.Run("SetFinished success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 1"), nil
			},
		}

		repo := repository.NewValidationRunRepository(db)
		if err := repo.SetFinished(ctx, runUUID, now, 142); err != nil {
			t.Fatalf("unexpected error setting finished: %v", err)
		}
	})

	t.Run("SetFinished negative duration rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewValidationRunRepository(db)
		err := repo.SetFinished(ctx, runUUID, now, -10)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for negative duration, got %v", err)
		}
	})

	t.Run("SetFinished zero timestamp rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewValidationRunRepository(db)
		err := repo.SetFinished(ctx, runUUID, time.Time{}, 100)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for zero timestamp, got %v", err)
		}
	})
}

func TestPgValidationRunRepo_Delete(t *testing.T) {
	ctx := context.Background()
	runUUID := "e0000000-0000-0000-0000-000000000003"

	t.Run("foreign key violation on delete when evidence exists", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.CommandTag{}, &pgconn.PgError{Code: "23503", Message: "violates audit_ledger"}
			},
		}

		repo := repository.NewValidationRunRepository(db)
		err := repo.Delete(ctx, runUUID)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}

func TestPgValidationRunRepo_GetState(t *testing.T) {
	ctx := context.Background()
	runUUID := "e0000000-0000-0000-0000-000000000004"

	t.Run("invalid UUID rejection", func(t *testing.T) {
		repo := repository.NewValidationRunRepository(&mockDB{})
		_, err := repo.GetState(ctx, "invalid-uuid")
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
		}
	})

	t.Run("success returns state", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = string(statemachine.StateRunning)
						return nil
					},
				}
			},
		}
		repo := repository.NewValidationRunRepository(db)
		st, err := repo.GetState(ctx, runUUID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if st != statemachine.StateRunning {
			t.Errorf("expected state %s, got %s", statemachine.StateRunning, st)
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
		repo := repository.NewValidationRunRepository(db)
		_, err := repo.GetState(ctx, runUUID)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})
}

