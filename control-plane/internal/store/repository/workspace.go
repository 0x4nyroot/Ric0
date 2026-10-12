package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
)

type pgWorkspaceRepo struct {
	db store.DBTX
}

// NewWorkspaceRepository instantiates a PostgreSQL-backed WorkspaceRepository.
func NewWorkspaceRepository(db store.DBTX) store.WorkspaceRepository {
	return &pgWorkspaceRepo{db: db}
}

// Create inserts a new workspace record, validating inputs prior to query execution.
func (r *pgWorkspaceRepo) Create(ctx context.Context, name, clientOrg string) (*store.Workspace, error) {
	ws := &store.Workspace{
		Name:               name,
		ClientOrganization: clientOrg,
	}
	if err := ws.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	query := `
		INSERT INTO workspaces (name, client_organization)
		VALUES ($1, $2)
		RETURNING id, name, client_organization, created_at;
	`

	var created store.Workspace
	err := r.db.QueryRow(ctx, query, name, clientOrg).Scan(
		&created.ID,
		&created.Name,
		&created.ClientOrganization,
		&created.CreatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, fmt.Errorf("%w: workspace '%s' already exists", store.ErrDuplicateKey, name)
		}
		return nil, fmt.Errorf("failed to insert workspace: %w", err)
	}

	return &created, nil
}

// GetByID queries a workspace by its UUID identifier.
func (r *pgWorkspaceRepo) GetByID(ctx context.Context, id string) (*store.Workspace, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		SELECT id, name, client_organization, created_at
		FROM workspaces
		WHERE id = $1;
	`

	var ws store.Workspace
	err := r.db.QueryRow(ctx, query, id).Scan(
		&ws.ID,
		&ws.Name,
		&ws.ClientOrganization,
		&ws.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query workspace by id: %w", err)
	}

	return &ws, nil
}

// GetByName queries a workspace by its unique name.
func (r *pgWorkspaceRepo) GetByName(ctx context.Context, name string) (*store.Workspace, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: workspace name cannot be empty", store.ErrValidation)
	}

	query := `
		SELECT id, name, client_organization, created_at
		FROM workspaces
		WHERE name = $1;
	`

	var ws store.Workspace
	err := r.db.QueryRow(ctx, query, name).Scan(
		&ws.ID,
		&ws.Name,
		&ws.ClientOrganization,
		&ws.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query workspace by name: %w", err)
	}

	return &ws, nil
}

// List returns all workspaces ordered by creation date ascending.
func (r *pgWorkspaceRepo) List(ctx context.Context) ([]store.Workspace, error) {
	query := `
		SELECT id, name, client_organization, created_at
		FROM workspaces
		ORDER BY created_at ASC;
	`

	rows, err := r.db.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to list workspaces: %w", err)
	}
	defer rows.Close()

	workspaces := make([]store.Workspace, 0)
	for rows.Next() {
		var ws store.Workspace
		if err := rows.Scan(&ws.ID, &ws.Name, &ws.ClientOrganization, &ws.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan workspace row: %w", err)
		}
		workspaces = append(workspaces, ws)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading workspace rows: %w", err)
	}

	return workspaces, nil
}

// Delete removes a workspace by its UUID.
func (r *pgWorkspaceRepo) Delete(ctx context.Context, id string) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `DELETE FROM workspaces WHERE id = $1;`
	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return fmt.Errorf("%w: cannot delete workspace with dependent records", store.ErrForeignKeyViolation)
		}
		return fmt.Errorf("failed to delete workspace: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}
