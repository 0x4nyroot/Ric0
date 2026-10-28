package evidence

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/rric00/control-plane/internal/store/worm"
)

var (
	// ErrChecksumMismatch indicates in-flight calculated SHA-256 does not match client attestation.
	ErrChecksumMismatch = errors.New("calculated in-flight sha256 does not match client attestation")

	// ErrStorageDown indicates MinIO/S3 WORM vault is unreachable or failed to commit.
	ErrStorageDown = errors.New("worm object storage unavailable, backpressure triggered")

	// ErrNilSourceStream indicates the input reader for streaming ingestion is nil.
	ErrNilSourceStream = errors.New("source stream reader cannot be nil")
)

// WORMStorageConfig holds settings for streaming WORM object ingestion.
type WORMStorageConfig struct {
	BucketName    string
	Endpoint      string
	UseSSL        bool
	RetentionDays int
	RetentionMode minio.RetentionMode // COMPLIANCE
}

// WORMUploadResult captures the cryptographic digest and storage identifiers for an ingested artifact.
type WORMUploadResult struct {
	ObjectKey      string    `json:"object_key"`
	BucketName     string    `json:"bucket_name"`
	Size           int64     `json:"size"`
	SHA256Digest   string    `json:"sha256_digest"`
	ETag           string    `json:"etag"`
	VersionID      string    `json:"version_id,omitempty"`
	RetentionUntil time.Time `json:"retention_until"`
}

// StreamingIngester manages zero-copy, fail-closed evidence stream ingestion into WORM S3 storage.
type StreamingIngester struct {
	storage worm.WORMStorage
	cfg     WORMStorageConfig
}

// NewStreamingIngester creates a new StreamingIngester backed by a WORMStorage provider.
func NewStreamingIngester(storage worm.WORMStorage, cfg WORMStorageConfig) *StreamingIngester {
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 365
	}
	if cfg.RetentionMode == "" {
		cfg.RetentionMode = minio.Compliance
	}
	if cfg.BucketName == "" && storage != nil {
		cfg.BucketName = storage.BucketName()
	}
	return &StreamingIngester{
		storage: storage,
		cfg:     cfg,
	}
}

// NewStreamingIngesterWithClient creates a StreamingIngester from a raw *minio.Client.
func NewStreamingIngesterWithClient(client *minio.Client, cfg WORMStorageConfig) *StreamingIngester {
	wClient := worm.NewWORMClientWithRaw(client, worm.WORMClientConfig{
		Endpoint:      cfg.Endpoint,
		BucketName:    cfg.BucketName,
		UseSSL:        cfg.UseSSL,
		RetentionDays: cfg.RetentionDays,
		RetentionMode: cfg.RetentionMode,
	})
	return NewStreamingIngester(wClient, cfg)
}

// Storage returns the underlying WORMStorage provider.
func (s *StreamingIngester) Storage() worm.WORMStorage {
	return s.storage
}

// Config returns the active WORM storage configuration.
func (s *StreamingIngester) Config() WORMStorageConfig {
	return s.cfg
}

// IngestEvidenceStream streams bytes directly from sourceStream to S3 WORM storage without RAM accumulation,
// while simultaneously calculating the SHA-256 cryptographic digest via io.TeeReader.
// Fail-Closed: If the stream breaks or S3 rejects the upload, the pipe is immediately closed with error.
func (s *StreamingIngester) IngestEvidenceStream(
	ctx context.Context,
	runID string,
	artifactType string,
	sourceStream io.Reader,
	expectedSHA256 string,
) (*WORMUploadResult, error) {
	if sourceStream == nil {
		return nil, ErrNilSourceStream
	}
	if s.storage == nil {
		return nil, fmt.Errorf("%w: no storage backend initialized", ErrStorageDown)
	}

	if runID == "" {
		runID = "system"
	}
	if artifactType == "" {
		artifactType = "evidence"
	}

	pipeReader, pipeWriter := io.Pipe()
	hasher := sha256.New()
	teeReader := io.TeeReader(sourceStream, hasher)

	now := time.Now().UTC()
	objectKey := fmt.Sprintf("runs/%s/%s_%s_%06d.bin",
		runID, artifactType, now.Format("20060102_150405"), now.Nanosecond()/1000)
	retentionUntil := now.AddDate(0, 0, s.cfg.RetentionDays)

	errChan := make(chan error, 1)

	// Background worker: pulls from source through TeeReader into PipeWriter
	go func() {
		_, copyErr := io.Copy(pipeWriter, teeReader)
		if copyErr != nil {
			_ = pipeWriter.CloseWithError(copyErr)
		} else {
			_ = pipeWriter.Close()
		}
		errChan <- copyErr
	}()

	metadata := map[string]string{
		"x-rric00-run-id":        runID,
		"x-rric00-artifact-type": artifactType,
	}

	// Stream into WORM S3 via PipeReader
	info, err := s.storage.PutObjectStream(
		ctx,
		objectKey,
		pipeReader,
		-1, // Stream with unknown size
		"application/octet-stream",
		metadata,
		retentionUntil,
	)
	if err != nil {
		// Close pipe with error to unblock writer goroutine
		_ = pipeReader.CloseWithError(err)
		return nil, fmt.Errorf("%w: %v", ErrStorageDown, err)
	}

	// Verify pipe copy completed cleanly
	if streamErr := <-errChan; streamErr != nil {
		return nil, fmt.Errorf("evidence stream transmission failed: %w", streamErr)
	}

	calculatedSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA256 != "" {
		normalizedExpected := strings.ToLower(strings.TrimSpace(expectedSHA256))
		if subtle.ConstantTimeCompare([]byte(calculatedSHA256), []byte(normalizedExpected)) != 1 {
			// Quarantine corrupted artifact in WORM vault by tagging with corruption metadata
			_ = s.storage.TagObject(ctx, info.ObjectKey, info.VersionID, map[string]string{
				"x-rric00-corrupted":    "true",
				"x-rric00-expected-sha": normalizedExpected,
				"x-rric00-actual-sha":   calculatedSHA256,
			})
			return nil, fmt.Errorf("%w: expected=%s, got=%s", ErrChecksumMismatch, expectedSHA256, calculatedSHA256)
		}
	}

	return &WORMUploadResult{
		ObjectKey:      info.ObjectKey,
		BucketName:     info.BucketName,
		Size:           info.Size,
		SHA256Digest:   calculatedSHA256,
		ETag:           info.ETag,
		VersionID:      info.VersionID,
		RetentionUntil: retentionUntil,
	}, nil
}
