package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rric00/control-plane/internal/store"
)

type pgPluginRepo struct {
	db store.DBTX
}

// NewPluginRepository instantiates a PostgreSQL-backed PluginRepository.
func NewPluginRepository(db store.DBTX) store.PluginRepository {
	return &pgPluginRepo{db: db}
}

// UpsertPlugin inserts a new plugin or updates an existing plugin by ID.
func (r *pgPluginRepo) UpsertPlugin(ctx context.Context, plugin *store.Plugin) error {
	if plugin == nil {
		return fmt.Errorf("%w: plugin cannot be nil", store.ErrValidation)
	}

	if err := plugin.Validate(); err != nil {
		return fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	query := `
		INSERT INTO plugins (
			id, name, version, category, mitre_tactic, mitre_technique_id,
			privileges_required, reversibility, impact_level, manifest_yaml,
			sha256_checksum, is_active, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10,
			$11, $12, NOW()
		)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			version = EXCLUDED.version,
			category = EXCLUDED.category,
			mitre_tactic = EXCLUDED.mitre_tactic,
			mitre_technique_id = EXCLUDED.mitre_technique_id,
			privileges_required = EXCLUDED.privileges_required,
			reversibility = EXCLUDED.reversibility,
			impact_level = EXCLUDED.impact_level,
			manifest_yaml = EXCLUDED.manifest_yaml,
			sha256_checksum = EXCLUDED.sha256_checksum,
			is_active = EXCLUDED.is_active,
			updated_at = NOW()
		RETURNING created_at, updated_at;
	`

	var createdAt, updatedAt time.Time
	err := r.db.QueryRow(
		ctx,
		query,
		plugin.ID,
		plugin.Name,
		plugin.Version,
		plugin.Category,
		plugin.MitreTactic,
		plugin.MitreTechniqueID,
		plugin.PrivilegesRequired,
		plugin.Reversibility,
		plugin.ImpactLevel,
		plugin.ManifestYAML,
		plugin.SHA256Checksum,
		plugin.IsActive,
	).Scan(&createdAt, &updatedAt)

	if err != nil {
		return fmt.Errorf("failed to upsert plugin '%s': %w", plugin.ID, err)
	}

	plugin.CreatedAt = createdAt
	plugin.UpdatedAt = updatedAt
	return nil
}

// GetPluginByID retrieves a single plugin by its unique identifier.
func (r *pgPluginRepo) GetPluginByID(ctx context.Context, id string) (*store.Plugin, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: plugin id cannot be empty", store.ErrValidation)
	}

	query := `
		SELECT
			id, name, version, category, mitre_tactic, mitre_technique_id,
			privileges_required, reversibility, impact_level, manifest_yaml,
			sha256_checksum, is_active, created_at, updated_at
		FROM plugins
		WHERE id = $1;
	`

	var p store.Plugin
	err := r.db.QueryRow(ctx, query, id).Scan(
		&p.ID,
		&p.Name,
		&p.Version,
		&p.Category,
		&p.MitreTactic,
		&p.MitreTechniqueID,
		&p.PrivilegesRequired,
		&p.Reversibility,
		&p.ImpactLevel,
		&p.ManifestYAML,
		&p.SHA256Checksum,
		&p.IsActive,
		&p.CreatedAt,
		&p.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query plugin by id '%s': %w", id, err)
	}

	return &p, nil
}

// ListPlugins returns all plugins in the catalog, optionally filtering for active plugins only.
func (r *pgPluginRepo) ListPlugins(ctx context.Context, activeOnly bool) ([]store.Plugin, error) {
	var query string
	if activeOnly {
		query = `
			SELECT
				id, name, version, category, mitre_tactic, mitre_technique_id,
				privileges_required, reversibility, impact_level, manifest_yaml,
				sha256_checksum, is_active, created_at, updated_at
			FROM plugins
			WHERE is_active = true
			ORDER BY id ASC;
		`
	} else {
		query = `
			SELECT
				id, name, version, category, mitre_tactic, mitre_technique_id,
				privileges_required, reversibility, impact_level, manifest_yaml,
				sha256_checksum, is_active, created_at, updated_at
			FROM plugins
			ORDER BY id ASC;
		`
	}

	rows, err := r.db.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to list plugins: %w", err)
	}
	defer rows.Close()

	plugins := make([]store.Plugin, 0)
	for rows.Next() {
		var p store.Plugin
		if err := rows.Scan(
			&p.ID,
			&p.Name,
			&p.Version,
			&p.Category,
			&p.MitreTactic,
			&p.MitreTechniqueID,
			&p.PrivilegesRequired,
			&p.Reversibility,
			&p.ImpactLevel,
			&p.ManifestYAML,
			&p.SHA256Checksum,
			&p.IsActive,
			&p.CreatedAt,
			&p.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed scanning plugin row: %w", err)
		}
		plugins = append(plugins, p)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error during rows iteration: %w", err)
	}

	return plugins, nil
}

// DeactivatePlugin marks a plugin as inactive.
func (r *pgPluginRepo) DeactivatePlugin(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: plugin id cannot be empty", store.ErrValidation)
	}

	query := `
		UPDATE plugins
		SET is_active = false, updated_at = NOW()
		WHERE id = $1;
	`

	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to deactivate plugin '%s': %w", id, err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}
