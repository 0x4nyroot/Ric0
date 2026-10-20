package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
)

type pgEvidenceArtifactRepo struct {
	db store.DBTX
}

// NewEvidenceArtifactRepository instantiates a PostgreSQL-backed EvidenceArtifactRepository.
func NewEvidenceArtifactRepository(db store.DBTX) store.EvidenceArtifactRepository {
	return &pgEvidenceArtifactRepo{db: db}
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

const evidenceArtifactSelectColumns = `
	id, run_id, artifact_type, storage_backend, bucket_name, object_key,
	content_type, size_bytes, s3_etag, s3_version_id,
	worm_retention_until, worm_lock_mode, legal_hold_active,
	sha256_digest, metadata, captured_at
`

func scanEvidenceArtifactRow(s rowScanner) (*store.EvidenceArtifact, error) {
	var (
		ea            store.EvidenceArtifact
		s3VersionID   *string
		metadataBytes []byte
	)

	err := s.Scan(
		&ea.ID,
		&ea.RunID,
		&ea.ArtifactType,
		&ea.StorageBackend,
		&ea.BucketName,
		&ea.ObjectKey,
		&ea.ContentType,
		&ea.SizeBytes,
		&ea.S3ETag,
		&s3VersionID,
		&ea.WORMRetentionUntil,
		&ea.WORMLockMode,
		&ea.LegalHoldActive,
		&ea.SHA256Digest,
		&metadataBytes,
		&ea.CapturedAt,
	)
	if err != nil {
		return nil, err
	}

	ea.S3VersionID = s3VersionID

	if len(metadataBytes) > 0 {
		ea.Metadata = json.RawMessage(metadataBytes)
	}

	return &ea, nil
}

// Create inserts a forensic evidence artifact with WORM metadata and SHA-256 digest into PostgreSQL 5099.
// BLOB payload storage is eliminated in Migration 006; raw bytes are referenced via S3 WORM object key.
func (r *pgEvidenceArtifactRepo) Create(ctx context.Context, artifact *store.EvidenceArtifact) (*store.EvidenceArtifact, error) {
	if artifact == nil {
		return nil, fmt.Errorf("%w: evidence artifact cannot be nil", store.ErrValidation)
	}
	if !store.IsValidUUID(artifact.RunID) {
		return nil, fmt.Errorf("%w: invalid run UUID '%s'", store.ErrValidation, artifact.RunID)
	}
	if err := artifact.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	storageBackend := artifact.StorageBackend
	if storageBackend == "" {
		storageBackend = "s3_worm"
	}
	bucketName := artifact.BucketName
	if bucketName == "" {
		bucketName = "rric00-evidence-vault"
	}
	contentType := artifact.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	lockMode := artifact.WORMLockMode
	if lockMode == "" {
		lockMode = "COMPLIANCE"
	}
	retentionUntil := artifact.WORMRetentionUntil
	if retentionUntil.IsZero() {
		retentionUntil = time.Now().UTC().AddDate(0, 0, 365)
	}

	var metadataVal any
	if len(artifact.Metadata) > 0 {
		metadataVal = []byte(artifact.Metadata)
	}

	query := `
		INSERT INTO evidence_artifacts (
			run_id, artifact_type, storage_backend, bucket_name, object_key,
			content_type, size_bytes, s3_etag, s3_version_id,
			worm_retention_until, worm_lock_mode, legal_hold_active,
			sha256_digest, metadata
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9,
			$10, $11, $12,
			$13, $14
		)
		RETURNING ` + evidenceArtifactSelectColumns + `;
	`

	row := r.db.QueryRow(ctx, query,
		artifact.RunID,
		artifact.ArtifactType,
		storageBackend,
		bucketName,
		artifact.ObjectKey,
		contentType,
		artifact.SizeBytes,
		artifact.S3ETag,
		artifact.S3VersionID,
		retentionUntil,
		lockMode,
		artifact.LegalHoldActive,
		artifact.SHA256Digest,
		metadataVal,
	)

	created, err := scanEvidenceArtifactRow(row)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if pgErr.Code == "23503" {
				return nil, fmt.Errorf("%w: validation run '%s' does not exist", store.ErrForeignKeyViolation, artifact.RunID)
			}
			if pgErr.Code == "23505" {
				return nil, fmt.Errorf("%w: duplicate evidence object key: %s", store.ErrDuplicateKey, pgErr.Message)
			}
			if pgErr.Code == "23514" {
				return nil, fmt.Errorf("%w: invalid sha256_digest constraint violation: %s", store.ErrValidation, pgErr.Message)
			}
		}
		return nil, fmt.Errorf("failed to insert evidence artifact: %w", err)
	}

	return created, nil
}

// GetByID queries an evidence artifact by UUID.
func (r *pgEvidenceArtifactRepo) GetByID(ctx context.Context, id string) (*store.EvidenceArtifact, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		SELECT ` + evidenceArtifactSelectColumns + `
		FROM evidence_artifacts
		WHERE id = $1;
	`

	row := r.db.QueryRow(ctx, query, id)
	ea, err := scanEvidenceArtifactRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query evidence artifact by id: %w", err)
	}

	return ea, nil
}

// GetByRunID retrieves all artifacts captured during a validation run.
func (r *pgEvidenceArtifactRepo) GetByRunID(ctx context.Context, runID string) ([]store.EvidenceArtifact, error) {
	if !store.IsValidUUID(runID) {
		return nil, fmt.Errorf("%w: invalid run UUID '%s'", store.ErrValidation, runID)
	}

	query := `
		SELECT ` + evidenceArtifactSelectColumns + `
		FROM evidence_artifacts
		WHERE run_id = $1
		ORDER BY captured_at ASC;
	`

	rows, err := r.db.Query(ctx, query, runID)
	if err != nil {
		return nil, fmt.Errorf("failed to list evidence artifacts for run: %w", err)
	}
	defer rows.Close()

	artifacts := make([]store.EvidenceArtifact, 0)
	for rows.Next() {
		ea, err := scanEvidenceArtifactRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan evidence artifact row: %w", err)
		}
		artifacts = append(artifacts, *ea)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading evidence artifact rows: %w", err)
	}

	return artifacts, nil
}

// GetBySHA256 queries evidence artifacts by their cryptographic SHA-256 digest.
func (r *pgEvidenceArtifactRepo) GetBySHA256(ctx context.Context, digest string) ([]store.EvidenceArtifact, error) {
	if !isHex64(digest) {
		return nil, fmt.Errorf("%w: sha256 digest must be strictly 64 hexadecimal characters, got '%s'", store.ErrValidation, digest)
	}

	query := `
		SELECT ` + evidenceArtifactSelectColumns + `
		FROM evidence_artifacts
		WHERE sha256_digest = $1
		ORDER BY captured_at ASC;
	`

	rows, err := r.db.Query(ctx, query, digest)
	if err != nil {
		return nil, fmt.Errorf("failed to query evidence artifacts by sha256: %w", err)
	}
	defer rows.Close()

	artifacts := make([]store.EvidenceArtifact, 0)
	for rows.Next() {
		ea, err := scanEvidenceArtifactRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan evidence artifact row: %w", err)
		}
		artifacts = append(artifacts, *ea)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading evidence artifact rows by sha256: %w", err)
	}

	return artifacts, nil
}

// CountByRunID counts the total number of evidence artifacts produced by a validation run.
func (r *pgEvidenceArtifactRepo) CountByRunID(ctx context.Context, runID string) (int64, error) {
	if !store.IsValidUUID(runID) {
		return 0, fmt.Errorf("%w: invalid run UUID '%s'", store.ErrValidation, runID)
	}

	query := `
		SELECT COUNT(*)
		FROM evidence_artifacts
		WHERE run_id = $1;
	`

	var count int64
	err := r.db.QueryRow(ctx, query, runID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count evidence artifacts for run: %w", err)
	}

	return count, nil
}

// ListRecent returns up to limit recent evidence artifacts ordered by capture time descending.
func (r *pgEvidenceArtifactRepo) ListRecent(ctx context.Context, limit int) ([]store.EvidenceArtifact, error) {
	if limit <= 0 {
		limit = 50
	}

	query := `
		SELECT ` + evidenceArtifactSelectColumns + `
		FROM evidence_artifacts
		ORDER BY captured_at DESC
		LIMIT $1;
	`

	rows, err := r.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query recent evidence artifacts: %w", err)
	}
	defer rows.Close()

	var artifacts []store.EvidenceArtifact
	for rows.Next() {
		ea, err := scanEvidenceArtifactRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan evidence artifact row: %w", err)
		}
		artifacts = append(artifacts, *ea)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating evidence artifacts rows: %w", err)
	}

	return artifacts, nil
}

// Delete removes an evidence artifact by UUID.
func (r *pgEvidenceArtifactRepo) Delete(ctx context.Context, id string) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `DELETE FROM evidence_artifacts WHERE id = $1;`
	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to delete evidence artifact: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}
