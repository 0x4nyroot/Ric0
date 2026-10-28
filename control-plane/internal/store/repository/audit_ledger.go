package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
)

type pgAuditLedgerRepo struct {
	db store.DBTX
}

// NewAuditLedgerRepository creates a new PostgreSQL repository for WORM audit ledger operations.
func NewAuditLedgerRepository(db store.DBTX) store.AuditLedgerRepository {
	return &pgAuditLedgerRepo{db: db}
}

func scanAuditLedgerRow(s rowScanner) (*store.AuditLedgerEntry, error) {
	var (
		entry       store.AuditLedgerEntry
		runID       *string
		payloadData *string
	)

	err := s.Scan(
		&entry.SequenceID,
		&runID,
		&entry.EventType,
		&entry.PrevBlockHash,
		&entry.CurrentBlockHash,
		&entry.ArtifactSHA,
		&payloadData,
		&entry.AttestationPublicKey,
		&entry.AttestationSignature,
		&entry.BlockTimestamp,
	)
	if err != nil {
		return nil, err
	}

	entry.RunID = runID
	entry.PayloadData = payloadData
	entry.ArtifactSHA = strings.TrimSpace(entry.ArtifactSHA)

	return &entry, nil
}

// AppendBlock inserts a new tamper-evident ledger block protected by an advisory lock CTE.
func (r *pgAuditLedgerRepo) AppendBlock(ctx context.Context, entry *store.AuditLedgerEntry) (uint64, error) {
	if entry == nil {
		return 0, fmt.Errorf("%w: audit ledger entry cannot be nil", store.ErrValidation)
	}

	if entry.EventType == "" {
		return 0, fmt.Errorf("%w: event_type cannot be empty", store.ErrValidation)
	}

	if !isHex64(entry.PrevBlockHash) {
		return 0, fmt.Errorf("%w: prev_block_hash must be strictly 64 hexadecimal characters, got '%s'", store.ErrValidation, entry.PrevBlockHash)
	}

	if !isHex64(entry.CurrentBlockHash) {
		return 0, fmt.Errorf("%w: current_block_hash must be strictly 64 hexadecimal characters, got '%s'", store.ErrValidation, entry.CurrentBlockHash)
	}

	if entry.ArtifactSHA != "" && !isHex64(entry.ArtifactSHA) {
		return 0, fmt.Errorf("%w: artifact_sha must be strictly 64 hexadecimal characters, got '%s'", store.ErrValidation, entry.ArtifactSHA)
	}

	if entry.RunID != nil && *entry.RunID != "" {
		if !store.IsValidUUID(*entry.RunID) {
			return 0, fmt.Errorf("%w: invalid run UUID '%s'", store.ErrValidation, *entry.RunID)
		}
	}

	// Engineering rule: truncate timestamps to microsecond resolution for PostgreSQL TIMESTAMPTZ compatibility
	if entry.BlockTimestamp.IsZero() {
		entry.BlockTimestamp = time.Now().Truncate(time.Microsecond)
	} else {
		entry.BlockTimestamp = entry.BlockTimestamp.Truncate(time.Microsecond)
	}

	query := `
		INSERT INTO audit_ledger (
			run_id, event_type, prev_block_hash, current_block_hash, artifact_sha, payload_data,
			attestation_public_key, attestation_signature, block_timestamp
		)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9
		FROM (SELECT pg_advisory_xact_lock(hashtext('audit_ledger_chain'))) AS lock_barrier
		RETURNING sequence_id, block_timestamp;
	`

	var (
		seqID          uint64
		blockTimestamp time.Time
	)

	err := r.db.QueryRow(ctx, query,
		entry.RunID,
		entry.EventType,
		entry.PrevBlockHash,
		entry.CurrentBlockHash,
		entry.ArtifactSHA,
		entry.PayloadData,
		entry.AttestationPublicKey,
		entry.AttestationSignature,
		entry.BlockTimestamp,
	).Scan(&seqID, &blockTimestamp)

	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if pgErr.Code == "23503" {
				return 0, fmt.Errorf("%w: referenced validation run does not exist", store.ErrForeignKeyViolation)
			}
		}
		return 0, fmt.Errorf("failed to append audit ledger block: %w", err)
	}

	entry.SequenceID = seqID
	entry.BlockTimestamp = blockTimestamp

	return seqID, nil
}

// ReadChain reads an ordered range of ledger blocks starting from sequence_id >= fromSeq.
func (r *pgAuditLedgerRepo) ReadChain(ctx context.Context, fromSeq uint64, limit int) ([]store.AuditLedgerEntry, error) {
	if limit <= 0 {
		limit = 1000
	}

	query := `
		SELECT sequence_id, run_id, event_type, prev_block_hash, current_block_hash, artifact_sha, payload_data,
		       attestation_public_key, attestation_signature, block_timestamp
		FROM audit_ledger
		WHERE sequence_id >= $1
		ORDER BY sequence_id ASC
		LIMIT $2;
	`

	rows, err := r.db.Query(ctx, query, fromSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to read audit ledger chain: %w", err)
	}
	defer rows.Close()

	entries := make([]store.AuditLedgerEntry, 0)
	for rows.Next() {
		entry, err := scanAuditLedgerRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan audit ledger row: %w", err)
		}
		entries = append(entries, *entry)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading audit ledger rows: %w", err)
	}

	return entries, nil
}

// GetLatestBlock retrieves the most recently appended block in the ledger chain.
func (r *pgAuditLedgerRepo) GetLatestBlock(ctx context.Context) (*store.AuditLedgerEntry, error) {
	query := `
		SELECT sequence_id, run_id, event_type, prev_block_hash, current_block_hash, artifact_sha, payload_data,
		       attestation_public_key, attestation_signature, block_timestamp
		FROM audit_ledger
		ORDER BY sequence_id DESC
		LIMIT 1;
	`

	row := r.db.QueryRow(ctx, query)
	entry, err := scanAuditLedgerRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query latest audit ledger block: %w", err)
	}

	return entry, nil
}

// CountBlocks returns the total count of blocks recorded in the audit ledger.
func (r *pgAuditLedgerRepo) CountBlocks(ctx context.Context) (int64, error) {
	query := `SELECT COUNT(*) FROM audit_ledger;`

	var count int64
	err := r.db.QueryRow(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count audit ledger blocks: %w", err)
	}

	return count, nil
}
