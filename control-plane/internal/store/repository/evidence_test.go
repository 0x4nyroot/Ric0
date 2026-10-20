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
						*dest[3].(*string) = "s3_worm"
						*dest[4].(*string) = "rric00-evidence-vault"
						*dest[5].(*string) = "runs/run-1/stdout.bin"
						*dest[6].(*string) = "application/octet-stream"
						*dest[7].(*int64) = 1024
						*dest[8].(*string) = "etag-12345"
						*dest[9].(**string) = nil
						*dest[10].(*time.Time) = now.Add(365 * 24 * time.Hour)
						*dest[11].(*string) = "COMPLIANCE"
						*dest[12].(*bool) = false
						*dest[13].(*string) = validSHA
						*dest[14].(*[]byte) = []byte(metaRaw)
						*dest[15].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewEvidenceArtifactRepository(db)
		artifact := &store.EvidenceArtifact{
			RunID:          runUUID,
			ArtifactType:   "stdout",
			StorageBackend: "s3_worm",
			BucketName:     "rric00-evidence-vault",
			ObjectKey:      "runs/run-1/stdout.bin",
			SizeBytes:      1024,
			S3ETag:         "etag-12345",
			WORMLockMode:   "COMPLIANCE",
			SHA256Digest:   validSHA,
			Metadata:       metaRaw,
		}

		created, err := repo.Create(ctx, artifact)
		if err != nil {
			t.Fatalf("unexpected error creating evidence: %v", err)
		}
		if created.ID != artifactUUID || created.SHA256Digest != validSHA {
			t.Errorf("unexpected artifact created: %+v", created)
		}
		if created.ObjectKey != "runs/run-1/stdout.bin" || created.StorageBackend != "s3_worm" {
			t.Errorf("WORM fields mismatch on created artifact: %+v", created)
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

	t.Run("duplicate object key violation", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						return &pgconn.PgError{Code: "23505", Message: "uq_evidence_object_key"}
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
		if !errors.Is(err, store.ErrDuplicateKey) {
			t.Errorf("expected ErrDuplicateKey, got %v", err)
		}
	})
}

func TestPgEvidenceArtifactRepo_GetByID(t *testing.T) {
	ctx := context.Background()
	runUUID := "f0000000-0000-0000-0000-000000000001"
	artifactUUID := "f0000000-0000-0000-0000-000000000002"
	now := time.Now().UTC()
	validSHA := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	t.Run("success get by ID with WORM metadata", func(t *testing.T) {
		db := &mockDB{
			queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*dest[0].(*string) = artifactUUID
						*dest[1].(*string) = runUUID
						*dest[2].(*string) = "pcap"
						*dest[3].(*string) = "s3_worm"
						*dest[4].(*string) = "rric00-evidence-vault"
						*dest[5].(*string) = "runs/run-1/traffic.pcap"
						*dest[6].(*string) = "application/vnd.tcpdump.pcap"
						*dest[7].(*int64) = 65536
						*dest[8].(*string) = "etag-pcap"
						*dest[9].(**string) = nil
						*dest[10].(*time.Time) = now.Add(365 * 24 * time.Hour)
						*dest[11].(*string) = "COMPLIANCE"
						*dest[12].(*bool) = true
						*dest[13].(*string) = validSHA
						*dest[14].(*[]byte) = []byte(`{"packets": 42}`)
						*dest[15].(*time.Time) = now
						return nil
					},
				}
			},
		}

		repo := repository.NewEvidenceArtifactRepository(db)
		art, err := repo.GetByID(ctx, artifactUUID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if art.ObjectKey != "runs/run-1/traffic.pcap" {
			t.Errorf("expected object key runs/run-1/traffic.pcap, got %s", art.ObjectKey)
		}
		if art.LegalHoldActive != true {
			t.Errorf("expected legal hold active true")
		}
		if art.WORMLockMode != "COMPLIANCE" {
			t.Errorf("expected lock mode COMPLIANCE, got %s", art.WORMLockMode)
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

		repo := repository.NewEvidenceArtifactRepository(db)
		_, err := repo.GetByID(ctx, artifactUUID)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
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
