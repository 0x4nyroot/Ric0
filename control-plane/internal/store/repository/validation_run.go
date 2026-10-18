package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

type pgValidationRunRepo struct {
	db store.DBTX
}

// NewValidationRunRepository instantiates a PostgreSQL-backed ValidationRunRepository.
func NewValidationRunRepository(db store.DBTX) store.ValidationRunRepository {
	return &pgValidationRunRepo{db: db}
}

// Transactor allows starting explicit transactions when db is a pool or connection.
type Transactor interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// IsValidTransition checks whether moving from current to next satisfies FSM invariants.
func IsValidTransition(current, next statemachine.State) bool {
	return statemachine.IsValidTransition(current, next)
}

func scanValidationRunRow(s rowScanner) (*store.ValidationRun, error) {
	var (
		vr       store.ValidationRun
		stateStr string
		errMsg   *string
	)

	err := s.Scan(
		&vr.ID,
		&vr.CampaignID,
		&vr.TargetID,
		&vr.PluginID,
		&stateStr,
		&vr.DurationMs,
		&vr.CleanupVerified,
		&errMsg,
		&vr.CreatedAt,
		&vr.FinishedAt,
	)
	if err != nil {
		return nil, err
	}

	vr.CurrentState = statemachine.State(stateStr)
	vr.ErrorMessage = errMsg
	return &vr, nil
}

// Create inserts a validation run record with initial STATE_PENDING state.
func (r *pgValidationRunRepo) Create(ctx context.Context, run *store.ValidationRun) (*store.ValidationRun, error) {
	if run == nil {
		return nil, fmt.Errorf("%w: validation run cannot be nil", store.ErrValidation)
	}
	if !store.IsValidUUID(run.CampaignID) {
		return nil, fmt.Errorf("%w: invalid campaign UUID '%s'", store.ErrValidation, run.CampaignID)
	}
	if !store.IsValidUUID(run.TargetID) {
		return nil, fmt.Errorf("%w: invalid target UUID '%s'", store.ErrValidation, run.TargetID)
	}
	if run.CurrentState == "" {
		run.CurrentState = statemachine.StatePending
	}
	if err := run.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	query := `
		INSERT INTO validation_runs (
			campaign_id, target_id, plugin_id, current_state,
			duration_ms, cleanup_verified, error_message, finished_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, campaign_id, target_id, plugin_id, current_state,
		          duration_ms, cleanup_verified, error_message, created_at, finished_at;
	`

	row := r.db.QueryRow(ctx, query,
		run.CampaignID,
		run.TargetID,
		run.PluginID,
		string(run.CurrentState),
		run.DurationMs,
		run.CleanupVerified,
		run.ErrorMessage,
		run.FinishedAt,
	)

	created, err := scanValidationRunRow(row)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if pgErr.Code == "23503" {
				return nil, fmt.Errorf("%w: campaign or target referenced does not exist", store.ErrForeignKeyViolation)
			}
			if pgErr.Code == "23514" {
				return nil, fmt.Errorf("%w: invalid state constraint: %s", store.ErrValidation, pgErr.Message)
			}
		}
		return nil, fmt.Errorf("failed to insert validation run: %w", err)
	}

	return created, nil
}

// GetByID queries a validation run by UUID.
func (r *pgValidationRunRepo) GetByID(ctx context.Context, id string) (*store.ValidationRun, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		SELECT id, campaign_id, target_id, plugin_id, current_state,
		       duration_ms, cleanup_verified, error_message, created_at, finished_at
		FROM validation_runs
		WHERE id = $1;
	`

	row := r.db.QueryRow(ctx, query, id)
	vr, err := scanValidationRunRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query validation run by id: %w", err)
	}

	return vr, nil
}

// GetState queries the current FSM state of a validation run by UUID.
func (r *pgValidationRunRepo) GetState(ctx context.Context, id string) (statemachine.State, error) {
	if !store.IsValidUUID(id) {
		return "", fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		SELECT current_state
		FROM validation_runs
		WHERE id = $1;
	`

	var stateStr string
	err := r.db.QueryRow(ctx, query, id).Scan(&stateStr)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", store.ErrNotFound
		}
		return "", fmt.Errorf("failed to query validation run state: %w", err)
	}

	return statemachine.State(stateStr), nil
}

// GetByCampaignID retrieves all validation runs scheduled for a campaign.
func (r *pgValidationRunRepo) GetByCampaignID(ctx context.Context, campaignID string) ([]store.ValidationRun, error) {
	if !store.IsValidUUID(campaignID) {
		return nil, fmt.Errorf("%w: invalid campaign UUID '%s'", store.ErrValidation, campaignID)
	}

	query := `
		SELECT id, campaign_id, target_id, plugin_id, current_state,
		       duration_ms, cleanup_verified, error_message, created_at, finished_at
		FROM validation_runs
		WHERE campaign_id = $1
		ORDER BY created_at ASC;
	`

	rows, err := r.db.Query(ctx, query, campaignID)
	if err != nil {
		return nil, fmt.Errorf("failed to list validation runs for campaign: %w", err)
	}
	defer rows.Close()

	runs := make([]store.ValidationRun, 0)
	for rows.Next() {
		vr, err := scanValidationRunRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan validation run row: %w", err)
		}
		runs = append(runs, *vr)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading validation run rows: %w", err)
	}

	return runs, nil
}

// UpdateState executes a SELECT FOR UPDATE pessimistic lock to prevent state drift and concurrency races.
func (r *pgValidationRunRepo) UpdateState(ctx context.Context, id string, expectedState, newState statemachine.State) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	// 1. In-memory FSM transition check (fast rejection)
	if !IsValidTransition(expectedState, newState) {
		return fmt.Errorf("%w: cannot transition from %s to %s for run %s",
			store.ErrInvalidState, expectedState, newState, id)
	}

	// 2. Determine execution target: begin transaction if supported
	var execDB store.DBTX = r.db
	var tx pgx.Tx
	if txer, ok := r.db.(Transactor); ok {
		var err error
		tx, err = txer.Begin(ctx)
		if err != nil {
			return fmt.Errorf("failed to begin transaction for state update: %w", err)
		}
		defer func() {
			_ = tx.Rollback(ctx)
		}()
		execDB = tx
	}

	// 3. SELECT FOR UPDATE (Pessimistic Row Lock)
	lockQuery := `
		SELECT current_state
		FROM validation_runs
		WHERE id = $1
		FOR UPDATE;
	`

	var dbStateStr string
	err := execDB.QueryRow(ctx, lockQuery, id).Scan(&dbStateStr)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return fmt.Errorf("failed to acquire pessimistic lock on validation run: %w", err)
	}

	// 4. State Drift Verification
	dbState := statemachine.State(dbStateStr)
	if dbState != expectedState {
		return fmt.Errorf("%w: database state is %s, expected %s for run %s",
			store.ErrStateConflict, dbState, expectedState, id)
	}

	// 5. UPDATE state and manage finished_at for terminal states
	updateQuery := `
		UPDATE validation_runs
		SET current_state = $2::varchar,
		    finished_at = CASE 
		        WHEN $2::varchar IN ('STATE_COMPLETED', 'STATE_FAILED', 'STATE_ABORTED') AND finished_at IS NULL THEN NOW() 
		        ELSE finished_at 
		    END
		WHERE id = $1;
	`

	tag, err := execDB.Exec(ctx, updateQuery, id, string(newState))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23514" {
			return fmt.Errorf("%w: constraint violation on state %s", store.ErrValidation, newState)
		}
		return fmt.Errorf("failed to update validation run state: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	// 6. Commit transaction if active
	if tx != nil {
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("failed to commit state transition transaction: %w", err)
		}
	}

	return nil
}

// SetCleanupVerified records confirmation that ephemeral probe completed in-situ cleanup.
func (r *pgValidationRunRepo) SetCleanupVerified(ctx context.Context, id string, verified bool) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		UPDATE validation_runs
		SET cleanup_verified = $2
		WHERE id = $1;
	`

	tag, err := r.db.Exec(ctx, query, id, verified)
	if err != nil {
		return fmt.Errorf("failed to set cleanup_verified for run: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}

// SetError records an execution or timeout error message.
func (r *pgValidationRunRepo) SetError(ctx context.Context, id string, errMsg string) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		UPDATE validation_runs
		SET error_message = $2
		WHERE id = $1;
	`

	var errVal *string
	if errMsg != "" {
		errVal = &errMsg
	}

	tag, err := r.db.Exec(ctx, query, id, errVal)
	if err != nil {
		return fmt.Errorf("failed to set error_message for run: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}

// SetFinished records duration and finished_at timestamp.
func (r *pgValidationRunRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time, durationMs int) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}
	if durationMs < 0 {
		return fmt.Errorf("%w: duration_ms cannot be negative, got %d", store.ErrValidation, durationMs)
	}
	if finishedAt.IsZero() {
		return fmt.Errorf("%w: finished_at cannot be zero timestamp", store.ErrValidation)
	}

	query := `
		UPDATE validation_runs
		SET finished_at = $2, duration_ms = $3
		WHERE id = $1;
	`

	tag, err := r.db.Exec(ctx, query, id, finishedAt, durationMs)
	if err != nil {
		return fmt.Errorf("failed to set finished details for run: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}

// Delete removes a validation run by UUID.
func (r *pgValidationRunRepo) Delete(ctx context.Context, id string) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `DELETE FROM validation_runs WHERE id = $1;`
	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return fmt.Errorf("%w: cannot delete validation run referenced by evidence or ledger", store.ErrForeignKeyViolation)
		}
		return fmt.Errorf("failed to delete validation run: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}
