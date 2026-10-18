package repository

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
)

type pgTargetRepo struct {
	db store.DBTX
}

// NewTargetRepository instantiates a PostgreSQL-backed TargetRepository.
func NewTargetRepository(db store.DBTX) store.TargetRepository {
	return &pgTargetRepo{db: db}
}

func scanTargetRow(s rowScanner) (*store.Target, error) {
	var (
		tg       store.Target
		ipStr    string
		hostname *string
	)

	err := s.Scan(
		&tg.ID,
		&tg.ScopeID,
		&ipStr,
		&hostname,
		&tg.OSType,
		&tg.Arch,
		&tg.LastVerifiedAt,
		&tg.CreatedAt,
	)
	if err != nil {
		return nil, err
	}

	tg.IPAddress = net.ParseIP(ipStr)
	if tg.IPAddress == nil {
		if ip, _, err := net.ParseCIDR(ipStr); err == nil {
			tg.IPAddress = ip
		} else {
			return nil, fmt.Errorf("failed to parse IP address from database: '%s'", ipStr)
		}
	}

	if hostname != nil {
		tg.Hostname = *hostname
	}

	return &tg, nil
}

// Create inserts a target, converting net.IP to PostgreSQL INET.
func (r *pgTargetRepo) Create(ctx context.Context, target *store.Target) (*store.Target, error) {
	if target == nil {
		return nil, fmt.Errorf("%w: target cannot be nil", store.ErrValidation)
	}
	if !store.IsValidUUID(target.ScopeID) {
		return nil, fmt.Errorf("%w: invalid scope UUID '%s'", store.ErrValidation, target.ScopeID)
	}
	if err := target.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %s", store.ErrValidation, err.Error())
	}

	osType := target.OSType
	if osType == "" {
		osType = "linux"
	}
	arch := target.Arch
	if arch == "" {
		arch = "x86_64"
	}

	var hostnameVal *string
	if target.Hostname != "" {
		hostnameVal = &target.Hostname
	}

	query := `
		INSERT INTO targets (scope_id, ip_address, hostname, os_type, arch)
		VALUES ($1, $2::inet, $3, $4, $5)
		RETURNING id, scope_id, host(ip_address), hostname, os_type, arch, last_verified_at, created_at;
	`

	row := r.db.QueryRow(ctx, query,
		target.ScopeID,
		target.IPAddress.String(),
		hostnameVal,
		osType,
		arch,
	)

	created, err := scanTargetRow(row)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return nil, fmt.Errorf("%w: scope '%s' does not exist", store.ErrForeignKeyViolation, target.ScopeID)
		}
		return nil, fmt.Errorf("failed to insert target: %w", err)
	}

	return created, nil
}

// GetByID queries a target by UUID.
func (r *pgTargetRepo) GetByID(ctx context.Context, id string) (*store.Target, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `
		SELECT id, scope_id, host(ip_address), hostname, os_type, arch, last_verified_at, created_at
		FROM targets
		WHERE id = $1;
	`

	row := r.db.QueryRow(ctx, query, id)
	tg, err := scanTargetRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("failed to query target by id: %w", err)
	}

	return tg, nil
}

// GetByScopeID queries all targets assigned to a specific scope.
func (r *pgTargetRepo) GetByScopeID(ctx context.Context, scopeID string) ([]store.Target, error) {
	if !store.IsValidUUID(scopeID) {
		return nil, fmt.Errorf("%w: invalid scope UUID '%s'", store.ErrValidation, scopeID)
	}

	query := `
		SELECT id, scope_id, host(ip_address), hostname, os_type, arch, last_verified_at, created_at
		FROM targets
		WHERE scope_id = $1
		ORDER BY created_at ASC;
	`

	rows, err := r.db.Query(ctx, query, scopeID)
	if err != nil {
		return nil, fmt.Errorf("failed to list targets for scope: %w", err)
	}
	defer rows.Close()

	targets := make([]store.Target, 0)
	for rows.Next() {
		tg, err := scanTargetRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan target row: %w", err)
		}
		targets = append(targets, *tg)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error reading target rows: %w", err)
	}

	return targets, nil
}

// UpdateLastVerified sets the verification timestamp for a target.
func (r *pgTargetRepo) UpdateLastVerified(ctx context.Context, id string, verifiedAt time.Time) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}
	if verifiedAt.IsZero() {
		return fmt.Errorf("%w: verified_at cannot be zero timestamp", store.ErrValidation)
	}

	query := `
		UPDATE targets
		SET last_verified_at = $2
		WHERE id = $1;
	`

	tag, err := r.db.Exec(ctx, query, id, verifiedAt)
	if err != nil {
		return fmt.Errorf("failed to update last_verified_at for target: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}

// Delete removes a target by UUID.
func (r *pgTargetRepo) Delete(ctx context.Context, id string) error {
	if !store.IsValidUUID(id) {
		return fmt.Errorf("%w: invalid UUID '%s'", store.ErrValidation, id)
	}

	query := `DELETE FROM targets WHERE id = $1;`
	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return fmt.Errorf("%w: cannot delete target referenced by validation runs", store.ErrForeignKeyViolation)
		}
		return fmt.Errorf("failed to delete target: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	return nil
}
