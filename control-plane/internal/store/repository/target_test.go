package repository_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func TestPgTargetRepo_Create(t *testing.T) {
	ctx := context.Background()
	scopeUUID := "c0000000-0000-0000-0000-000000000001"
	targetUUID := "c0000000-0000-0000-0000-000000000002"
	now := time.Now().UTC()

	t.Run("success with IPv4", func(t *testing.T) {
		ipv4 := net.ParseIP("192.168.10.50")
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = targetUUID
						*dest[1].(*string) = scopeUUID
						*dest[2].(*string) = "192.168.10.50"
						host := "srv-edge-01.corp.internal"
						*dest[3].(**string) = &host
						*dest[4].(*string) = "linux"
						*dest[5].(*string) = "x86_64"
						*dest[6].(**time.Time) = nil
						*dest[7].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewTargetRepository(db)
		target := &store.Target{
			ScopeID:   scopeUUID,
			IPAddress: ipv4,
			Hostname:  "srv-edge-01.corp.internal",
			OSType:    "linux",
			Arch:      "x86_64",
		}

		created, err := repo.Create(ctx, target)
		if err != nil {
			t.Fatalf("unexpected error creating target: %v", err)
		}
		if created.ID != targetUUID {
			t.Errorf("expected ID %s, got %s", targetUUID, created.ID)
		}
		if !created.IPAddress.Equal(ipv4) {
			t.Errorf("expected IP %s, got %s", ipv4, created.IPAddress)
		}
		if created.Hostname != "srv-edge-01.corp.internal" {
			t.Errorf("unexpected hostname: %s", created.Hostname)
		}
	})

	t.Run("success with IPv6", func(t *testing.T) {
		ipv6 := net.ParseIP("2001:db8::dead:beef")
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = targetUUID
						*dest[1].(*string) = scopeUUID
						*dest[2].(*string) = "2001:db8::dead:beef"
						*dest[3].(**string) = nil
						*dest[4].(*string) = "linux"
						*dest[5].(*string) = "arm64"
						*dest[6].(**time.Time) = nil
						*dest[7].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewTargetRepository(db)
		target := &store.Target{
			ScopeID:   scopeUUID,
			IPAddress: ipv6,
			OSType:    "linux",
			Arch:      "arm64",
		}

		created, err := repo.Create(ctx, target)
		if err != nil {
			t.Fatalf("unexpected error creating IPv6 target: %v", err)
		}
		if !created.IPAddress.Equal(ipv6) {
			t.Errorf("expected IP %s, got %s", ipv6, created.IPAddress)
		}
	})

	t.Run("nil IP address rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewTargetRepository(db)
		target := &store.Target{
			ScopeID:   scopeUUID,
			IPAddress: nil,
		}

		_, err := repo.Create(ctx, target)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for nil IP, got %v", err)
		}
	})

	t.Run("empty IP slice rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewTargetRepository(db)
		target := &store.Target{
			ScopeID:   scopeUUID,
			IPAddress: net.IP{},
		}

		_, err := repo.Create(ctx, target)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for empty IP, got %v", err)
		}
	})

	t.Run("invalid scope UUID rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewTargetRepository(db)
		target := &store.Target{
			ScopeID:   "not-a-valid-uuid",
			IPAddress: net.ParseIP("10.0.0.1"),
		}

		_, err := repo.Create(ctx, target)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for bad UUID, got %v", err)
		}
	})

	t.Run("foreign key violation for non-existent scope", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return &pgconn.PgError{Code: "23503", Message: "violates foreign key scope_id"}
					},
				}
			},
		}

		repo := repository.NewTargetRepository(db)
		target := &store.Target{
			ScopeID:   scopeUUID,
			IPAddress: net.ParseIP("10.0.0.1"),
		}

		_, err := repo.Create(ctx, target)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}

func TestPgTargetRepo_GetByID(t *testing.T) {
	ctx := context.Background()
	targetUUID := "c0000000-0000-0000-0000-000000000002"
	scopeUUID := "c0000000-0000-0000-0000-000000000001"
	now := time.Now().UTC()

	t.Run("success", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = targetUUID
						*dest[1].(*string) = scopeUUID
						*dest[2].(*string) = "172.16.5.12"
						*dest[3].(**string) = nil
						*dest[4].(*string) = "linux"
						*dest[5].(*string) = "x86_64"
						*dest[6].(**time.Time) = &now
						*dest[7].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewTargetRepository(db)
		tg, err := repo.GetByID(ctx, targetUUID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tg.ID != targetUUID || !tg.IPAddress.Equal(net.ParseIP("172.16.5.12")) {
			t.Errorf("unexpected target: %+v", tg)
		}
		if tg.LastVerifiedAt == nil {
			t.Errorf("expected non-nil LastVerifiedAt")
		}
	})

	t.Run("success parsing CIDR suffixed INET", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = targetUUID
						*dest[1].(*string) = scopeUUID
						*dest[2].(*string) = "192.168.10.50/32"
						*dest[3].(**string) = nil
						*dest[4].(*string) = "linux"
						*dest[5].(*string) = "x86_64"
						*dest[6].(**time.Time) = nil
						*dest[7].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewTargetRepository(db)
		got, err := repo.GetByID(ctx, targetUUID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !got.IPAddress.Equal(net.ParseIP("192.168.10.50")) {
			t.Errorf("expected 192.168.10.50, got %s", got.IPAddress)
		}
	})

	t.Run("not found", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return pgx.ErrNoRows
					},
				}
			},
		}

		repo := repository.NewTargetRepository(db)
		_, err := repo.GetByID(ctx, targetUUID)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})
}

func TestPgTargetRepo_UpdateLastVerified(t *testing.T) {
	ctx := context.Background()
	targetUUID := "c0000000-0000-0000-0000-000000000002"

	t.Run("success", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 1"), nil
			},
		}

		repo := repository.NewTargetRepository(db)
		if err := repo.UpdateLastVerified(ctx, targetUUID, time.Now()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.NewCommandTag("UPDATE 0"), nil
			},
		}

		repo := repository.NewTargetRepository(db)
		err := repo.UpdateLastVerified(ctx, targetUUID, time.Now())
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})

	t.Run("zero timestamp rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewTargetRepository(db)
		err := repo.UpdateLastVerified(ctx, targetUUID, time.Time{})
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for zero timestamp, got %v", err)
		}
	})
}

func TestPgTargetRepo_Delete(t *testing.T) {
	ctx := context.Background()
	targetUUID := "c0000000-0000-0000-0000-000000000002"

	t.Run("cannot delete target referenced by validation runs (RESTRICT)", func(t *testing.T) {
		db := &mockDB{
			execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
				return pgconn.CommandTag{}, &pgconn.PgError{Code: "23503", Message: "violates foreign key validation_runs_target_id_fkey"}
			},
		}

		repo := repository.NewTargetRepository(db)
		err := repo.Delete(ctx, targetUUID)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}
