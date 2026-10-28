package worm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/tags"
)

var (
	ErrInvalidConfig      = errors.New("worm: invalid s3 configuration")
	ErrBucketNotFound     = errors.New("worm: bucket not found")
	ErrObjectNotFound     = errors.New("worm: object not found")
	ErrStorageUnavailable = errors.New("worm: storage backend unavailable")
)

// WORMClientConfig encapsulates S3 / MinIO WORM connection and compliance retention settings.
type WORMClientConfig struct {
	Endpoint        string
	AccessKeyID     string
	SecretAccessKey string
	UseSSL          bool
	BucketName      string
	RetentionDays   int
	RetentionMode   minio.RetentionMode // Defaults to minio.Compliance
}

// WORMObjectInfo represents the cryptographic and object metadata returned after an upload or stat.
type WORMObjectInfo struct {
	BucketName      string            `json:"bucket_name"`
	ObjectKey       string            `json:"object_key"`
	Size            int64             `json:"size"`
	ETag            string            `json:"etag"`
	VersionID       string            `json:"version_id,omitempty"`
	ContentType     string            `json:"content_type"`
	UserMetadata    map[string]string `json:"user_metadata,omitempty"`
	RetentionUntil  time.Time         `json:"retention_until"`
	RetentionMode   string            `json:"retention_mode"`
	LegalHoldActive bool              `json:"legal_hold_active"`
}

// WORMStorage defines the enterprise WORM storage interface contract.
type WORMStorage interface {
	EnsureBucket(ctx context.Context) error
	PutObjectStream(ctx context.Context, objectKey string, reader io.Reader, size int64, contentType string, metadata map[string]string, retentionUntil time.Time) (*WORMObjectInfo, error)
	GetObjectStream(ctx context.Context, objectKey string) (io.ReadCloser, *WORMObjectInfo, error)
	StatObject(ctx context.Context, objectKey string) (*WORMObjectInfo, error)
	SetLegalHold(ctx context.Context, objectKey string, versionID string, enabled bool) error
	TagObject(ctx context.Context, objectKey string, versionID string, tags map[string]string) error
	DeleteObject(ctx context.Context, objectKey string, versionID string) error
	RawClient() *minio.Client
	BucketName() string
}

// WORMClient wraps minio.Client with strict WORM compliance guarantees.
type WORMClient struct {
	client     *minio.Client
	cfg        WORMClientConfig
	bucketName string
}

// NewWORMClient initializes a new WORM storage client with the given configuration.
func NewWORMClient(cfg WORMClientConfig) (*WORMClient, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("%w: endpoint is required", ErrInvalidConfig)
	}
	if cfg.BucketName == "" {
		cfg.BucketName = "rric00-evidence-vault"
	}
	if cfg.RetentionMode == "" {
		cfg.RetentionMode = minio.Compliance
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 365
	}

	client, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		Secure: cfg.UseSSL,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: failed to initialize minio client: %v", ErrInvalidConfig, err)
	}

	return &WORMClient{
		client:     client,
		cfg:        cfg,
		bucketName: cfg.BucketName,
	}, nil
}

// NewWORMClientWithRaw wraps an existing *minio.Client for testing and dependency injection.
func NewWORMClientWithRaw(client *minio.Client, cfg WORMClientConfig) *WORMClient {
	if cfg.BucketName == "" {
		cfg.BucketName = "rric00-evidence-vault"
	}
	if cfg.RetentionMode == "" {
		cfg.RetentionMode = minio.Compliance
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 365
	}
	return &WORMClient{
		client:     client,
		cfg:        cfg,
		bucketName: cfg.BucketName,
	}
}

// BucketName returns the target WORM vault bucket name.
func (c *WORMClient) BucketName() string {
	return c.bucketName
}

// RawClient returns the underlying *minio.Client.
func (c *WORMClient) RawClient() *minio.Client {
	return c.client
}

// EnsureBucket verifies bucket existence and enables Object Locking in COMPLIANCE mode.
func (c *WORMClient) EnsureBucket(ctx context.Context) error {
	exists, err := c.client.BucketExists(ctx, c.bucketName)
	if err != nil {
		return fmt.Errorf("%w: check bucket exists: %v", ErrStorageUnavailable, err)
	}

	if !exists {
		opts := minio.MakeBucketOptions{
			ObjectLocking: true,
		}
		if err := c.client.MakeBucket(ctx, c.bucketName, opts); err != nil {
			return fmt.Errorf("%w: make bucket with object lock: %v", ErrStorageUnavailable, err)
		}
	}

	if c.cfg.RetentionDays > 0 {
		days := uint(c.cfg.RetentionDays)
		unit := minio.Days
		mode := c.cfg.RetentionMode
		if err := c.client.SetObjectLockConfig(ctx, c.bucketName, &mode, &days, &unit); err != nil {
			// In some setups default config might already exist or need admin role; log but fail-closed if error
			return fmt.Errorf("set object lock config failed: %w", err)
		}
	}

	return nil
}

// PutObjectStream streams evidence bytes directly into WORM S3 with Object Lock COMPLIANCE retention.
func (c *WORMClient) PutObjectStream(
	ctx context.Context,
	objectKey string,
	reader io.Reader,
	size int64,
	contentType string,
	metadata map[string]string,
	retentionUntil time.Time,
) (*WORMObjectInfo, error) {
	if objectKey == "" {
		return nil, errors.New("worm: object key cannot be empty")
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	mode := c.cfg.RetentionMode
	if mode == "" {
		mode = minio.Compliance
	}

	if retentionUntil.IsZero() && c.cfg.RetentionDays > 0 {
		retentionUntil = time.Now().UTC().AddDate(0, 0, c.cfg.RetentionDays)
	}

	opts := minio.PutObjectOptions{
		ContentType:     contentType,
		UserMetadata:    metadata,
		Mode:            mode,
		RetainUntilDate: retentionUntil,
	}

	uploadInfo, err := c.client.PutObject(ctx, c.bucketName, objectKey, reader, size, opts)
	if err != nil {
		return nil, fmt.Errorf("%w: put object failed: %v", ErrStorageUnavailable, err)
	}

	return &WORMObjectInfo{
		BucketName:     uploadInfo.Bucket,
		ObjectKey:      uploadInfo.Key,
		Size:           uploadInfo.Size,
		ETag:           uploadInfo.ETag,
		VersionID:      uploadInfo.VersionID,
		ContentType:    contentType,
		UserMetadata:   metadata,
		RetentionUntil: retentionUntil,
		RetentionMode:  string(mode),
	}, nil
}

// GetObjectStream streams an object out of the WORM vault.
func (c *WORMClient) GetObjectStream(ctx context.Context, objectKey string) (io.ReadCloser, *WORMObjectInfo, error) {
	stat, err := c.client.StatObject(ctx, c.bucketName, objectKey, minio.StatObjectOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrObjectNotFound, err)
	}

	obj, err := c.client.GetObject(ctx, c.bucketName, objectKey, minio.GetObjectOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrStorageUnavailable, err)
	}

	info := &WORMObjectInfo{
		BucketName:   c.bucketName,
		ObjectKey:    stat.Key,
		Size:         stat.Size,
		ETag:         stat.ETag,
		VersionID:    stat.VersionID,
		ContentType:  stat.ContentType,
		UserMetadata: stat.UserMetadata,
	}
	return obj, info, nil
}

// StatObject retrieves metadata for a stored WORM object.
func (c *WORMClient) StatObject(ctx context.Context, objectKey string) (*WORMObjectInfo, error) {
	stat, err := c.client.StatObject(ctx, c.bucketName, objectKey, minio.StatObjectOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrObjectNotFound, err)
	}

	return &WORMObjectInfo{
		BucketName:   c.bucketName,
		ObjectKey:    stat.Key,
		Size:         stat.Size,
		ETag:         stat.ETag,
		VersionID:    stat.VersionID,
		ContentType:  stat.ContentType,
		UserMetadata: stat.UserMetadata,
	}, nil
}

// SetLegalHold applies or removes a legal hold on an object version.
func (c *WORMClient) SetLegalHold(ctx context.Context, objectKey string, versionID string, enabled bool) error {
	status := minio.LegalHoldDisabled
	if enabled {
		status = minio.LegalHoldEnabled
	}
	opts := minio.PutObjectLegalHoldOptions{
		Status:    &status,
		VersionID: versionID,
	}
	return c.client.PutObjectLegalHold(ctx, c.bucketName, objectKey, opts)
}

// TagObject applies metadata tags to an object version in the WORM storage.
func (c *WORMClient) TagObject(ctx context.Context, objectKey string, versionID string, tagMap map[string]string) error {
	otags, err := tags.MapToObjectTags(tagMap)
	if err != nil {
		return fmt.Errorf("%w: invalid tags: %v", ErrInvalidConfig, err)
	}
	opts := minio.PutObjectTaggingOptions{
		VersionID: versionID,
	}
	return c.client.PutObjectTagging(ctx, c.bucketName, objectKey, otags, opts)
}

// DeleteObject attempts to delete an object. In COMPLIANCE mode before retention expires, S3 will reject this.
func (c *WORMClient) DeleteObject(ctx context.Context, objectKey string, versionID string) error {
	opts := minio.RemoveObjectOptions{
		VersionID: versionID,
	}
	return c.client.RemoveObject(ctx, c.bucketName, objectKey, opts)
}
