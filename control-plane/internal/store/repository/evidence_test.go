package repository_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func TestPgEvidenceArtifactRepo_Create(t *testing.T) {
	ctx := context.Background()
	runUUID := "f0000000-0000-0000-0000-000000000001"
	artifactUUID := "f0000000-0000-0000-0000-000000000002"
	now := time.Now().UTC()
	validSHA := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	t.Run("success with JSONB metadata and SHA-256", func(t *testing.T) {
		metaRaw := json.RawMessage(`{"tool": "whoami", "exit_code": 0}`)

		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = artifactUUID
						*dest[1].(*string) = runUUID
						*dest[2].(*string) = "stdout"
						raw := "root"
						*dest[3].(**string) = &raw
						*dest[4].(*string) = validSHA
						*dest[5].(*[]byte) = []byte(metaRaw)
						*dest[6].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewEvidenceArtifactRepository(db)
		artifact := &store.EvidenceArtifact{
			RunID:        runUUID,
			ArtifactType: "stdout",
			RawOutput:    "root",
			SHA256Digest: validSHA,
			Metadata:     metaRaw,
		}

		created, err := repo.Create(ctx, artifact)
		if err != nil {
			t.Fatalf("unexpected error creating evidence: %v", err)
		}
		if created.ID != artifactUUID || created.SHA256Digest != validSHA {
			t.Errorf("unexpected artifact created: %+v", created)
		}
		if string(created.Metadata) != string(metaRaw) {
			t.Errorf("metadata mismatch: got %s, want %s", string(created.Metadata), string(metaRaw))
		}
	})

	t.Run("reject invalid SHA-256 length", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewEvidenceArtifactRepository(db)
		artifact := &store.EvidenceArtifact{
			RunID:        runUUID,
			ArtifactType: "stdout",
			SHA256Digest: "short-sha",
		}

		_, err := repo.Create(ctx, artifact)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for short SHA, got %v", err)
		}
	})

	t.Run("reject non-hex SHA-256 digest in create", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewEvidenceArtifactRepository(db)
		artifact := &store.EvidenceArtifact{
			RunID:        runUUID,
			ArtifactType: "stdout",
			SHA256Digest: "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
		}

		_, err := repo.Create(ctx, artifact)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for non-hex SHA, got %v", err)
		}
	})

	t.Run("reject invalid JSON metadata in create", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewEvidenceArtifactRepository(db)
		artifact := &store.EvidenceArtifact{
			RunID:        runUUID,
			ArtifactType: "stdout",
			SHA256Digest: validSHA,
			Metadata:     []byte("{invalid-json"),
		}

		_, err := repo.Create(ctx, artifact)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for invalid metadata JSON, got %v", err)
		}
	})

	t.Run("reject empty artifact_type", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewEvidenceArtifactRepository(db)
		artifact := &store.EvidenceArtifact{
			RunID:        runUUID,
			ArtifactType: "",
			SHA256Digest: validSHA,
		}

		_, err := repo.Create(ctx, artifact)
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for empty artifact_type, got %v", err)
		}
	})

	t.Run("foreign key violation for non-existent run", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return &pgconn.PgError{Code: "23503", Message: "violates foreign key run_id"}
					},
				}
			},
		}

		repo := repository.NewEvidenceArtifactRepository(db)
		artifact := &store.EvidenceArtifact{
			RunID:        runUUID,
			ArtifactType: "stdout",
			SHA256Digest: validSHA,
		}

		_, err := repo.Create(ctx, artifact)
		if !errors.Is(err, store.ErrForeignKeyViolation) {
			t.Errorf("expected ErrForeignKeyViolation, got %v", err)
		}
	})
}

func TestPgEvidenceArtifactRepo_GetBySHA256(t *testing.T) {
	ctx := context.Background()
	validSHA := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	t.Run("invalid digest length rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewEvidenceArtifactRepository(db)
		_, err := repo.GetBySHA256(ctx, "too-short")
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for bad length, got %v", err)
		}
	})

	t.Run("non-hex digest rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewEvidenceArtifactRepository(db)
		_, err := repo.GetBySHA256(ctx, "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ")
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation for non-hex digest, got %v", err)
		}
	})

	t.Run("success query with 64-char hex", func(t *testing.T) {
		db := &mockDB{
			queryFn: func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
				return newMockRows(nil), nil
			},
		}

		repo := repository.NewEvidenceArtifactRepository(db)
		artifacts, err := repo.GetBySHA256(ctx, validSHA)
		if err != nil {
			t.Fatalf("unexpected error querying by sha256: %v", err)
		}
		if len(artifacts) != 0 {
			t.Errorf("expected 0 artifacts, got %d", len(artifacts))
		}
	})
}

func TestPgEvidenceArtifactRepo_CountByRunID(t *testing.T) {
	ctx := context.Background()
	runUUID := "f0000000-0000-0000-0000-000000000001"

	t.Run("success count", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*int64) = 4
						return nil
					},
				}
			},
		}

		repo := repository.NewEvidenceArtifactRepository(db)
		count, err := repo.CountByRunID(ctx, runUUID)
		if err != nil {
			t.Fatalf("unexpected error counting artifacts: %v", err)
		}
		if count != 4 {
			t.Errorf("expected count 4, got %d", count)
		}
	})

	t.Run("invalid run UUID rejected", func(t *testing.T) {
		db := &mockDB{}
		repo := repository.NewEvidenceArtifactRepository(db)
		_, err := repo.CountByRunID(ctx, "bad-uuid")
		if !errors.Is(err, store.ErrValidation) {
			t.Errorf("expected ErrValidation, got %v", err)
		}
	})
}

func TestNewRepositories_Factory(t *testing.T) {
	db := &mockDB{}
	repos := repository.NewRepositories(db)
	if repos == nil {
		t.Fatal("expected non-nil Repositories struct")
	}
	if repos.Workspaces == nil {
		t.Error("Workspaces repo must not be nil")
	}
	if repos.Scopes == nil {
		t.Error("Scopes repo must not be nil")
	}
	if repos.Targets == nil {
		t.Error("Targets repo must not be nil")
	}
	if repos.Campaigns == nil {
		t.Error("Campaigns repo must not be nil")
	}
	if repos.ValidationRuns == nil {
		t.Error("ValidationRuns repo must not be nil")
	}
	if repos.Evidence == nil {
		t.Error("Evidence repo must not be nil")
	}
}
