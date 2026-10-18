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

type pgCampaignRepo struct {
	db store.DBTX
}

// NewCampaignRepository instantiates a PostgreSQL-backed CampaignRepository.
func NewCampaignRepository(db store.DBTX) store.CampaignRepository {
	return &pgCampaignRepo{db: db}
}

func scanCampaignRow(s rowScanner) (*store.Campaign, error) {
	var (
		c            store.Campaign
		mitreProfile *string
		statusStr    string
	)

	err := s.Scan(
		&c.ID,
		&c.WorkspaceID,
		&c.Name,
		&mitreProfile,
		&statusStr,
		&c.StartedAt,
		&c.FinishedAt,
		&c.CreatedAt,
	)
	if err != nil {
		return nil, err
	}

	if mitreProfile != nil {
		c.MitreProfile = *mitreProfile
	}
	c.Status = store.CampaignStatus(statusStr)

	return &c, nil
}

// Create inserts a new campaign validating status enum and workspace association.
func (r *pgCampaignRepo) Create(ctx context.Context, campaign *store.Campaign) (*store.Campaign, error) {
	if campaign == nil {
		return nil, fmt.Errorf("%w: campaign cannot be nil", store.ErrValidation)
	}
	if !store.IsValidUUID(campaign.WorkspaceID) {
		return nil, fmt.Errorf("%w: invalid workspace UUID '%s'", store.ErrValidation, campaign.WorkspaceID)
	}

	if campaign.Status == "" {
		campaign.Status = store.CampaignStatusCreated
	}

	if err := campaign.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	var mitreVal *string
	if campaign.MitreProfile != "" {
		mitreVal = &campaign.MitreProfile
	}

	query := `
		INSERT INTO campaigns (workspace_id, name, mitre_profile, status, started_at, finished_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, workspace_id, name, mitre_profile, status, started_at, finished_at, created_at;
	`

	row := r.db.QueryRow(ctx, query,
		campaign.WorkspaceID,
		campaign.Name,
		mitreVal,
		string(campaign.Status),
		campaign.StartedAt,
		campaign.FinishedAt,
	)

	created, err := scanCampaignRow(row)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if pgErr.Code == "23503" {
				return nil, fmt.Errorf("%w: workspace '%s' does not exist", store.ErrForeignKeyViolation, campaign.WorkspaceID)
			}
			if pgErr.Code == "23514" {
				return nil, fmt.Errorf("%w: invalid campaign status '%s'", store.ErrValidation, campaign.Status)
			}
		}
		return nil, fmt.Errorf("failed to insert campaign: %w", err)
	}

	return created, nil
}

// GetByID queries a campaign by UUID.
func (r *pgCampaignRepo) GetByID(ctx context.Context, id string) (*store.Campaign, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		SELECT id, workspace_id, name, mitre_profile, status, started_at, finished_at, created_at
		FROM campaigns
		WHERE id = $1;
	`

	row := r.db.QueryRow(ctx, query, id)
	c, err := scanCampaignRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query campaign by id: %w", err)
	}

	return c, nil
}

// GetByWorkspaceID lists all campaigns under a workspace.
func (r *pgCampaignRepo) GetByWorkspaceID(ctx context.Context, workspaceID string) ([]store.Campaign, error) {
	if !store.IsValidUUID(workspaceID) {
		return nil, fmt.Errorf("%w: invalid workspace UUID '%s'", store.ErrValidation, workspaceID)
	}

	query := `
		SELECT id, workspace_id, name, mitre_profile, status, started_at, finished_at, created_at
		FROM campaigns
		WHERE workspace_id = $1
		ORDER BY created_at ASC;
	`

	rows, err := r.db.Query(ctx, query, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("failed to list campaigns for workspace: %w", err)
	}
	defer rows.Close()

	campaigns := make([]store.Campaign, 0)
	for rows.Next() {
		c, err := scanCampaignRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan campaign row: %w", err)
		}
		campaigns = append(campaigns, *c)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading campaign rows: %w", err)
	}

	return campaigns, nil
}

// UpdateStatus changes campaign lifecycle state, managing started_at and finished_at timestamps.
func (r *pgCampaignRepo) UpdateStatus(ctx context.Context, id string, status store.CampaignStatus) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	// Validate status transition enum
	dummy := store.Campaign{Name: "check", Status: status}
	if err := dummy.Validate(); err != nil {
		return fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	query := `
		UPDATE campaigns
		SET status = $2::varchar,
		    started_at = CASE WHEN $2::varchar = 'ACTIVE' AND started_at IS NULL THEN NOW() ELSE started_at END,
		    finished_at = CASE WHEN $2::varchar IN ('COMPLETED', 'ABORTED') AND finished_at IS NULL THEN NOW() ELSE finished_at END
		WHERE id = $1;
	`

	tag, err := r.db.Exec(ctx, query, id, string(status))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23514" {
			return fmt.Errorf("%w: invalid campaign status constraint violation", store.ErrValidation)
		}
		return fmt.Errorf("failed to update campaign status: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}

// SetStarted sets campaign status to ACTIVE and records start timestamp.
func (r *pgCampaignRepo) SetStarted(ctx context.Context, id string, startedAt time.Time) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}
	if startedAt.IsZero() {
		return fmt.Errorf("%w: started_at cannot be zero timestamp", store.ErrValidation)
	}

	query := `
		UPDATE campaigns
		SET started_at = $2, status = 'ACTIVE'
		WHERE id = $1;
	`

	tag, err := r.db.Exec(ctx, query, id, startedAt)
	if err != nil {
		return fmt.Errorf("failed to set campaign started_at: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}

// SetFinished sets campaign status to COMPLETED and records completion timestamp.
func (r *pgCampaignRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}
	if finishedAt.IsZero() {
		return fmt.Errorf("%w: finished_at cannot be zero timestamp", store.ErrValidation)
	}

	query := `
		UPDATE campaigns
		SET finished_at = $2, status = 'COMPLETED'
		WHERE id = $1;
	`

	tag, err := r.db.Exec(ctx, query, id, finishedAt)
	if err != nil {
		return fmt.Errorf("failed to set campaign finished_at: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}

// Delete removes a campaign by UUID.
func (r *pgCampaignRepo) Delete(ctx context.Context, id string) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `DELETE FROM campaigns WHERE id = $1;`
	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return fmt.Errorf("%w: cannot delete campaign referenced by validation runs", store.ErrForeignKeyViolation)
		}
		return fmt.Errorf("failed to delete campaign: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}
