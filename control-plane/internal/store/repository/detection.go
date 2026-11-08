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

type pgDetectionRepo struct {
	db store.DBTX
}

// NewDetectionRepository instantiates a PostgreSQL-backed DetectionRepository (Strict Port 5099 compliance).
func NewDetectionRepository(db store.DBTX) store.DetectionRepository {
	return &pgDetectionRepo{db: db}
}

func mapPgError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return store.ErrDuplicateKey
		case "23503":
			return store.ErrForeignKeyViolation
		}
	}
	return err
}

func (r *pgDetectionRepo) Create(ctx context.Context, record *store.DetectionRecord) error {
	if record == nil {
		return fmt.Errorf("%w: detection record cannot be nil", store.ErrValidation)
	}
	if err := record.Validate(); err != nil {
		return fmt.Errorf("%w: %v", store.ErrValidation, err)
	}

	query := `
		INSERT INTO detection_records (
			run_id, source, alert_id, alert_title, severity, verdict,
			detected_at, latency_ms, raw_telemetry, matched_rule, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
		RETURNING id, created_at
	`

	var rawJSON any
	if len(record.RawTelemetry) > 0 {
		rawJSON = record.RawTelemetry
	}

	err := r.db.QueryRow(
		ctx,
		query,
		record.RunID,
		record.Source,
		record.AlertID,
		record.AlertTitle,
		record.Severity,
		record.Verdict,
		record.DetectedAt,
		record.LatencyMs,
		rawJSON,
		record.MatchedRule,
	).Scan(&record.ID, &record.CreatedAt)

	if err != nil {
		return mapPgError(err)
	}
	return nil
}

func (r *pgDetectionRepo) CreateBatch(ctx context.Context, records []store.DetectionRecord) error {
	for i := range records {
		if err := r.Create(ctx, &records[i]); err != nil {
			return err
		}
	}
	return nil
}

func (r *pgDetectionRepo) GetByRunID(ctx context.Context, runID string) ([]store.DetectionRecord, error) {
	if runID == "" {
		return nil, fmt.Errorf("%w: run_id cannot be empty", store.ErrValidation)
	}

	query := `
		SELECT id, run_id, source, alert_id, alert_title, severity, verdict,
		       detected_at, latency_ms, raw_telemetry, matched_rule, created_at
		FROM detection_records
		WHERE run_id = $1
		ORDER BY detected_at ASC
	`

	rows, err := r.db.Query(ctx, query, runID)
	if err != nil {
		return nil, mapPgError(err)
	}
	defer rows.Close()

	var records []store.DetectionRecord
	for rows.Next() {
		var rec store.DetectionRecord
		var rawTelemetry []byte
		var matchedRule *string

		err := rows.Scan(
			&rec.ID,
			&rec.RunID,
			&rec.Source,
			&rec.AlertID,
			&rec.AlertTitle,
			&rec.Severity,
			&rec.Verdict,
			&rec.DetectedAt,
			&rec.LatencyMs,
			&rawTelemetry,
			&matchedRule,
			&rec.CreatedAt,
		)
		if err != nil {
			return nil, err
		}

		rec.RawTelemetry = rawTelemetry
		if matchedRule != nil {
			rec.MatchedRule = *matchedRule
		}
		records = append(records, rec)
	}

	return records, rows.Err()
}

func (r *pgDetectionRepo) UpdateRunDetectionVerdict(ctx context.Context, runID string, verdict, dossierHash string, correlatedAt time.Time) error {
	if runID == "" {
		return fmt.Errorf("%w: run_id cannot be empty", store.ErrValidation)
	}

	query := `
		UPDATE validation_runs
		SET detection_verdict = $1,
		    detection_dossier_hash = $2,
		    detection_correlated_at = $3
		WHERE id = $4
	`

	cmdTag, err := r.db.Exec(ctx, query, verdict, dossierHash, correlatedAt, runID)
	if err != nil {
		return mapPgError(err)
	}
	if cmdTag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}
