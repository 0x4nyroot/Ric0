package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
)

type pgScopeRepo struct {
	db store.DBTX
}

// NewScopeRepository instantiates a PostgreSQL-backed ScopeRepository.
func NewScopeRepository(db store.DBTX) store.ScopeRepository {
	return &pgScopeRepo{db: db}
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanScopeRow(s rowScanner) (*store.Scope, error) {
	var (
		sc           store.Scope
		cidrsBytes   []byte
		blBytes      []byte
	)

	err := s.Scan(
		&sc.ID,
		&sc.WorkspaceID,
		&sc.Name,
		&cidrsBytes,
		&blBytes,
		&sc.WindowStart,
		&sc.WindowEnd,
		&sc.SigningPubkey,
		&sc.CreatedAt,
	)
	if err != nil {
		return nil, err
	}

	if len(cidrsBytes) > 0 {
		if err := json.Unmarshal(cidrsBytes, &sc.AllowedCIDRs); err != nil {
			return nil, fmt.Errorf("failed to unmarshal allowed_cidrs JSONB: %w", err)
		}
	}
	if sc.AllowedCIDRs == nil {
		sc.AllowedCIDRs = []string{}
	}

	if len(blBytes) > 0 {
		if err := json.Unmarshal(blBytes, &sc.BlacklistedIPs); err != nil {
			return nil, fmt.Errorf("failed to unmarshal blacklisted_ips JSONB: %w", err)
		}
	}
	if sc.BlacklistedIPs == nil {
		sc.BlacklistedIPs = []string{}
	}

	return &sc, nil
}

// Create inserts a new scope record, serializing CIDR and blacklist slices to JSONB.
func (r *pgScopeRepo) Create(ctx context.Context, scope *store.Scope) (*store.Scope, error) {
	if scope == nil {
		return nil, fmt.Errorf("%w: scope cannot be nil", store.ErrValidation)
	}
	if !store.IsValidUUID(scope.WorkspaceID) {
		return nil, fmt.Errorf("%w: invalid workspace UUID '%s'", store.ErrValidation, scope.WorkspaceID)
	}
	if err := scope.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	cidrsJSON, err := json.Marshal(scope.AllowedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal allowed_cidrs to JSON: %w", err)
	}

	blacklistJSON, err := json.Marshal(scope.BlacklistedIPs)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal blacklisted_ips to JSON: %w", err)
	}

	query := `
		INSERT INTO scopes (
			workspace_id, name, allowed_cidrs, blacklisted_ips,
			window_start, window_end, signing_pubkey
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, workspace_id, name, allowed_cidrs, blacklisted_ips,
		          window_start, window_end, signing_pubkey, created_at;
	`

	row := r.db.QueryRow(ctx, query,
		scope.WorkspaceID,
		scope.Name,
		cidrsJSON,
		blacklistJSON,
		scope.WindowStart,
		scope.WindowEnd,
		scope.SigningPubkey,
	)

	created, err := scanScopeRow(row)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if pgErr.Code == "23503" {
				return nil, fmt.Errorf("%w: workspace '%s' does not exist", store.ErrForeignKeyViolation, scope.WorkspaceID)
			}
			if pgErr.Code == "23514" {
				return nil, fmt.Errorf("%w: scope constraint violation: %s", store.ErrValidation, pgErr.Message)
			}
		}
		return nil, fmt.Errorf("failed to insert scope: %w", err)
	}

	return created, nil
}

// GetByID queries an authorized scope by UUID.
func (r *pgScopeRepo) GetByID(ctx context.Context, id string) (*store.Scope, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		SELECT id, workspace_id, name, allowed_cidrs, blacklisted_ips,
		       window_start, window_end, signing_pubkey, created_at
		FROM scopes
		WHERE id = $1;
	`

	row := r.db.QueryRow(ctx, query, id)
	sc, err := scanScopeRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query scope by id: %w", err)
	}

	return sc, nil
}

// GetByWorkspaceID retrieves all scopes belonging to a workspace.
func (r *pgScopeRepo) GetByWorkspaceID(ctx context.Context, workspaceID string) ([]store.Scope, error) {
	if !store.IsValidUUID(workspaceID) {
		return nil, fmt.Errorf("%w: invalid workspace UUID '%s'", store.ErrValidation, workspaceID)
	}

	query := `
		SELECT id, workspace_id, name, allowed_cidrs, blacklisted_ips,
		       window_start, window_end, signing_pubkey, created_at
		FROM scopes
		WHERE workspace_id = $1
		ORDER BY created_at ASC;
	`

	rows, err := r.db.Query(ctx, query, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("failed to list scopes for workspace: %w", err)
	}
	defer rows.Close()

	scopes := make([]store.Scope, 0)
	for rows.Next() {
		sc, err := scanScopeRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan scope row: %w", err)
		}
		scopes = append(scopes, *sc)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading scope rows: %w", err)
	}

	return scopes, nil
}

// List retrieves all authorized scopes across all workspaces ordered by creation time.
func (r *pgScopeRepo) List(ctx context.Context) ([]store.Scope, error) {
	query := `
		SELECT id, workspace_id, name, allowed_cidrs, blacklisted_ips,
		       window_start, window_end, signing_pubkey, created_at
		FROM scopes
		ORDER BY created_at ASC;
	`

	rows, err := r.db.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to list scopes: %w", err)
	}
	defer rows.Close()

	scopes := make([]store.Scope, 0)
	for rows.Next() {
		sc, err := scanScopeRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan scope row: %w", err)
		}
		scopes = append(scopes, *sc)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading scope rows: %w", err)
	}

	return scopes, nil
}

// UpdateSigningPubkey updates the Ed25519 master verification public key stored on a scope.
func (r *pgScopeRepo) UpdateSigningPubkey(ctx context.Context, id string, signingPubkey string) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}
	if signingPubkey == "" {
		return fmt.Errorf("%w: signing_pubkey cannot be empty", store.ErrValidation)
	}

	query := `UPDATE scopes SET signing_pubkey = $2 WHERE id = $1;`
	tag, err := r.db.Exec(ctx, query, id, signingPubkey)
	if err != nil {
		return fmt.Errorf("failed to update scope signing_pubkey: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// Delete removes a scope by its UUID.
func (r *pgScopeRepo) Delete(ctx context.Context, id string) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `DELETE FROM scopes WHERE id = $1;`
	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return fmt.Errorf("%w: cannot delete scope with dependent targets", store.ErrForeignKeyViolation)
		}
		return fmt.Errorf("failed to delete scope: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}
