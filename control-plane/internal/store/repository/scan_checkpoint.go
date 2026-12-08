package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/rric00/control-plane/internal/store"
)

type pgScanCheckpointRepo struct {
	db store.DBTX
}

// NewScanCheckpointRepository instantiates a PostgreSQL-backed ScanCheckpointRepository (Port 5099).
func NewScanCheckpointRepository(db store.DBTX) store.ScanCheckpointRepository {
	return &pgScanCheckpointRepo{db: db}
}

func normalizeJSONBytes(b []byte, fallback string) []byte {
	if len(b) == 0 {
		return []byte(fallback)
	}
	return b
}

func (r *pgScanCheckpointRepo) Upsert(ctx context.Context, cp *store.ScanCheckpointRecord) error {
	if cp == nil || strings.TrimSpace(cp.ScanID) == "" {
		return fmt.Errorf("%w: scan_id is required", store.ErrValidation)
	}
	if strings.TrimSpace(cp.TargetHost) == "" {
		return fmt.Errorf("%w: target_host is required", store.ErrValidation)
	}
	if cp.TargetPort == store.ProhibitedDBPort || cp.TargetPort < 1 || cp.TargetPort > 65535 {
		return fmt.Errorf("%w: target_port %d invalid or prohibited", store.ErrValidation, cp.TargetPort)
	}
	if cp.ScanProfile == "" {
		cp.ScanProfile = "full_exploit"
	}
	if cp.ShardTotal <= 0 {
		cp.ShardTotal = 1
	}

	var wsArg any
	if strings.TrimSpace(cp.WorkspaceID) != "" {
		wsArg = cp.WorkspaceID
	}
	var wafArg any
	if len(cp.WAFReportJSON) > 0 {
		wafArg = cp.WAFReportJSON
	}

	query := `
		INSERT INTO public.scan_checkpoints (
			scan_id, workspace_id, target_host, target_port, use_tls, scan_profile,
			shard_index, shard_total, completed_phases, surface_json, waf_report_json, findings_json,
			updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9::jsonb, $10::jsonb, $11::jsonb, $12::jsonb,
			NOW()
		)
		ON CONFLICT (scan_id) DO UPDATE SET
			workspace_id     = COALESCE(EXCLUDED.workspace_id, public.scan_checkpoints.workspace_id),
			target_host      = EXCLUDED.target_host,
			target_port      = EXCLUDED.target_port,
			use_tls          = EXCLUDED.use_tls,
			scan_profile     = EXCLUDED.scan_profile,
			shard_index      = EXCLUDED.shard_index,
			shard_total      = EXCLUDED.shard_total,
			completed_phases = EXCLUDED.completed_phases,
			surface_json     = EXCLUDED.surface_json,
			waf_report_json  = EXCLUDED.waf_report_json,
			findings_json    = EXCLUDED.findings_json,
			updated_at       = NOW()
		RETURNING updated_at, created_at
	`
	return r.db.QueryRow(ctx, query,
		cp.ScanID,
		wsArg,
		cp.TargetHost,
		cp.TargetPort,
		cp.UseTLS,
		cp.ScanProfile,
		cp.ShardIndex,
		cp.ShardTotal,
		string(normalizeJSONBytes(cp.CompletedPhases, "{}")),
		string(normalizeJSONBytes(cp.SurfaceJSON, "{}")),
		wafArg,
		string(normalizeJSONBytes(cp.FindingsJSON, "[]")),
	).Scan(&cp.UpdatedAt, &cp.CreatedAt)
}

func (r *pgScanCheckpointRepo) GetByScanID(ctx context.Context, scanID string) (*store.ScanCheckpointRecord, error) {
	if strings.TrimSpace(scanID) == "" {
		return nil, fmt.Errorf("%w: scan_id is required", store.ErrValidation)
	}
	query := `
		SELECT scan_id, COALESCE(workspace_id::text, ''), target_host, target_port, use_tls, scan_profile,
		       shard_index, shard_total, completed_phases, surface_json, waf_report_json, findings_json,
		       updated_at, created_at
		FROM public.scan_checkpoints
		WHERE scan_id = $1
	`
	var rec store.ScanCheckpointRecord
	err := r.db.QueryRow(ctx, query, scanID).Scan(
		&rec.ScanID,
		&rec.WorkspaceID,
		&rec.TargetHost,
		&rec.TargetPort,
		&rec.UseTLS,
		&rec.ScanProfile,
		&rec.ShardIndex,
		&rec.ShardTotal,
		&rec.CompletedPhases,
		&rec.SurfaceJSON,
		&rec.WAFReportJSON,
		&rec.FindingsJSON,
		&rec.UpdatedAt,
		&rec.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (r *pgScanCheckpointRepo) ListRecent(ctx context.Context, limit int) ([]store.ScanCheckpointRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `
		SELECT scan_id, COALESCE(workspace_id::text, ''), target_host, target_port, use_tls, scan_profile,
		       shard_index, shard_total, completed_phases, surface_json, waf_report_json, findings_json,
		       updated_at, created_at
		FROM public.scan_checkpoints
		ORDER BY updated_at DESC
		LIMIT $1
	`
	rows, err := r.db.Query(ctx, query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []store.ScanCheckpointRecord
	for rows.Next() {
		var rec store.ScanCheckpointRecord
		if sErr := rows.Scan(
			&rec.ScanID,
			&rec.WorkspaceID,
			&rec.TargetHost,
			&rec.TargetPort,
			&rec.UseTLS,
			&rec.ScanProfile,
			&rec.ShardIndex,
			&rec.ShardTotal,
			&rec.CompletedPhases,
			&rec.SurfaceJSON,
			&rec.WAFReportJSON,
			&rec.FindingsJSON,
			&rec.UpdatedAt,
			&rec.CreatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (r *pgScanCheckpointRepo) Delete(ctx context.Context, scanID string) error {
	if strings.TrimSpace(scanID) == "" {
		return fmt.Errorf("%w: scan_id is required", store.ErrValidation)
	}
	tag, err := r.db.Exec(ctx, `DELETE FROM public.scan_checkpoints WHERE scan_id = $1`, scanID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}
