package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
)

type pgScopeRevocationRepo struct {
	db store.DBTX
}

// NewScopeRevocationRepository instantiates a PostgreSQL-backed ScopeRevocationRepository.
func NewScopeRevocationRepository(db store.DBTX) store.ScopeRevocationRepository {
	return &pgScopeRevocationRepo{db: db}
}

func (r *pgScopeRevocationRepo) CreateRevocation(ctx context.Context, rev *store.ScopeRevocation) error {
	if rev == nil {
		return fmt.Errorf("%w: revocation entity cannot be nil", store.ErrValidation)
	}
	if err := rev.Validate(); err != nil {
		return fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	if rev.RevokedBy == "" {
		rev.RevokedBy = "operator"
	}
	if rev.RevokedAt.IsZero() {
		rev.RevokedAt = time.Now()
	}
	if rev.CreatedAt.IsZero() {
		rev.CreatedAt = time.Now()
	}

	query := `
		INSERT INTO scope_revocations (
			task_id, scope_id, reason, revoked_by, revoked_at, signature, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at
	`

	err := r.db.QueryRow(ctx, query,
		rev.TaskID,
		rev.ScopeID,
		rev.Reason,
		rev.RevokedBy,
		rev.RevokedAt,
		rev.Signature,
		rev.CreatedAt,
	).Scan(&rev.ID, &rev.CreatedAt)

	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if pgErr.Code == "23505" {
				return fmt.Errorf("%w: task_id %s is already revoked", store.ErrDuplicateKey, rev.TaskID)
			}
		}
		return fmt.Errorf("failed to persist scope revocation: %w", err)
	}

	return nil
}

func (r *pgScopeRevocationRepo) IsTaskRevoked(ctx context.Context, taskID string) (bool, error) {
	if taskID == "" {
		return false, nil
	}

	query := `SELECT EXISTS(SELECT 1 FROM scope_revocations WHERE task_id = $1)`
	var exists bool
	err := r.db.QueryRow(ctx, query, taskID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("failed to check scope revocation for task %s: %w", taskID, err)
	}
	return exists, nil
}

func (r *pgScopeRevocationRepo) GetRevocationByTaskID(ctx context.Context, taskID string) (*store.ScopeRevocation, error) {
	if taskID == "" {
		return nil, store.ErrNotFound
	}

	query := `
		SELECT id, task_id, scope_id, reason, revoked_by, revoked_at, signature, created_at
		FROM scope_revocations
		WHERE task_id = $1
	`

	var rev store.ScopeRevocation
	err := r.db.QueryRow(ctx, query, taskID).Scan(
		&rev.ID,
		&rev.TaskID,
		&rev.ScopeID,
		&rev.Reason,
		&rev.RevokedBy,
		&rev.RevokedAt,
		&rev.Signature,
		&rev.CreatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query scope revocation for task %s: %w", taskID, err)
	}

	return &rev, nil
}

func (r *pgScopeRevocationRepo) ListRecentRevocations(ctx context.Context, limit int) ([]store.ScopeRevocation, error) {
	if limit <= 0 {
		limit = 50
	}

	query := `
		SELECT id, task_id, scope_id, reason, revoked_by, revoked_at, signature, created_at
		FROM scope_revocations
		ORDER BY revoked_at DESC
		LIMIT $1
	`

	rows, err := r.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list scope revocations: %w", err)
	}
	defer rows.Close()

	var revocations []store.ScopeRevocation
	for rows.Next() {
		var rev store.ScopeRevocation
		if err := rows.Scan(
			&rev.ID,
			&rev.TaskID,
			&rev.ScopeID,
			&rev.Reason,
			&rev.RevokedBy,
			&rev.RevokedAt,
			&rev.Signature,
			&rev.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan scope revocation row: %w", err)
		}
		revocations = append(revocations, rev)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iteration error while listing scope revocations: %w", err)
	}

	return revocations, nil
}
