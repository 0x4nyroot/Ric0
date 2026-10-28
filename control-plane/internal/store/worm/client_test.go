package worm_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/rric00/control-plane/internal/store/worm"
)

func TestNewWORMClient_ConfigValidation(t *testing.T) {
	// 1. Missing endpoint fails
	_, err := worm.NewWORMClient(worm.WORMClientConfig{
		Endpoint: "",
	})
	if err == nil {
		t.Fatal("expected error for empty endpoint, got nil")
	}

	// 2. Valid config sets defaults
	c, err := worm.NewWORMClient(worm.WORMClientConfig{
		Endpoint:        "127.0.0.1:9000",
		AccessKeyID:     "minioadmin",
		SecretAccessKey: "minioadmin",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.BucketName() != "rric00-evidence-vault" {
		t.Fatalf("expected default bucket name 'rric00-evidence-vault', got %q", c.BucketName())
	}
}

func TestWORMClient_MockS3Lifecycle(t *testing.T) {
	var (
		capturedLockMode   string
		capturedRetainDate string
		capturedUserMeta   string
		putPayload         []byte
	)

	// Mock S3 HTTP server
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			// BucketExists or StatObject
			if r.URL.Path == "/test-vault" || r.URL.Path == "/test-vault/" {
				w.WriteHeader(http.StatusOK)
				return
			}
			// StatObject for runs/run-1/evidence.bin
			w.Header().Set("ETag", `"mock-etag-12345"`)
			w.Header().Set("Content-Length", "14")
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			w.Header().Set("x-amz-meta-task-id", "task-mitre-t1082")
			w.WriteHeader(http.StatusOK)

		case http.MethodPut:
			if strings.Contains(r.URL.RawQuery, "legal-hold") {
				// PutObjectLegalHold
				w.WriteHeader(http.StatusOK)
				return
			}
			if strings.Contains(r.URL.RawQuery, "object-lock") {
				// SetObjectLockConfig
				w.WriteHeader(http.StatusOK)
				return
			}
			if strings.Contains(r.URL.RawQuery, "tagging") {
				// PutObjectTagging
				w.WriteHeader(http.StatusOK)
				return
			}
			// PutObject
			capturedLockMode = r.Header.Get("X-Amz-Object-Lock-Mode")
			capturedRetainDate = r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")
			capturedUserMeta = r.Header.Get("X-Amz-Meta-Task-Id")

			var buf bytes.Buffer
			_, _ = io.Copy(&buf, r.Body)
			putPayload = buf.Bytes()

			w.Header().Set("ETag", `"mock-etag-12345"`)
			w.Header().Set("x-amz-version-id", "v1.0")
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			if strings.Contains(r.URL.RawQuery, "location") {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`))
				return
			}
			// GetObject
			w.Header().Set("ETag", `"mock-etag-12345"`)
			w.Header().Set("Content-Length", "14")
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("mock test data"))

		case http.MethodDelete:
			// DeleteObject
			w.WriteHeader(http.StatusNoContent)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer mockServer.Close()

	endpoint := strings.TrimPrefix(mockServer.URL, "http://")
	minioClient, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4("mockaccess", "mocksecret", ""),
		Secure: false,
	})
	if err != nil {
		t.Fatalf("failed to create minio client: %v", err)
	}

	cfg := worm.WORMClientConfig{
		Endpoint:      endpoint,
		BucketName:    "test-vault",
		RetentionDays: 30,
		RetentionMode: minio.Compliance,
	}
	client := worm.NewWORMClientWithRaw(minioClient, cfg)

	ctx := context.Background()

	// 1. EnsureBucket
	if err := client.EnsureBucket(ctx); err != nil {
		t.Fatalf("EnsureBucket failed: %v", err)
	}

	// 2. PutObjectStream
	evidenceContent := []byte("mock test data")
	retentionUntil := time.Now().UTC().Add(30 * 24 * time.Hour)
	meta := map[string]string{"task-id": "task-mitre-t1082"}

	info, err := client.PutObjectStream(
		ctx,
		"runs/run-1/evidence.bin",
		bytes.NewReader(evidenceContent),
		int64(len(evidenceContent)),
		"application/octet-stream",
		meta,
		retentionUntil,
	)
	if err != nil {
		t.Fatalf("PutObjectStream failed: %v", err)
	}

	if info.ObjectKey != "runs/run-1/evidence.bin" {
		t.Fatalf("unexpected object key: %s", info.ObjectKey)
	}
	if info.BucketName != "test-vault" {
		t.Fatalf("unexpected bucket name: %s", info.BucketName)
	}
	if info.ETag != "mock-etag-12345" {
		t.Fatalf("unexpected ETag: %s", info.ETag)
	}

	// Verify compliance headers were sent
	if capturedLockMode != "COMPLIANCE" {
		t.Fatalf("expected X-Amz-Object-Lock-Mode=COMPLIANCE, got %q", capturedLockMode)
	}
	if capturedRetainDate == "" {
		t.Fatal("expected X-Amz-Object-Lock-Retain-Until-Date header to be present")
	}
	if capturedUserMeta != "task-mitre-t1082" {
		t.Fatalf("expected user metadata header task-id=task-mitre-t1082, got %q", capturedUserMeta)
	}
	if !strings.Contains(string(putPayload), string(evidenceContent)) {
		t.Fatalf("expected payload to contain %q, got %q", string(evidenceContent), string(putPayload))
	}

	// 3. StatObject
	statInfo, err := client.StatObject(ctx, "runs/run-1/evidence.bin")
	if err != nil {
		t.Fatalf("StatObject failed: %v", err)
	}
	if statInfo.Size != int64(len(evidenceContent)) {
		t.Fatalf("StatObject size mismatch: got %d, want %d", statInfo.Size, len(evidenceContent))
	}

	// 4. GetObjectStream
	readCloser, getInfo, err := client.GetObjectStream(ctx, "runs/run-1/evidence.bin")
	if err != nil {
		t.Fatalf("GetObjectStream failed: %v", err)
	}
	defer readCloser.Close()

	if getInfo.ObjectKey != "runs/run-1/evidence.bin" {
		t.Fatalf("unexpected GetObjectStream object key: %s", getInfo.ObjectKey)
	}
	readBytes, err := io.ReadAll(readCloser)
	if err != nil {
		t.Fatalf("failed to read from GetObjectStream: %v", err)
	}
	if string(readBytes) != "mock test data" {
		t.Fatalf("read bytes mismatch: got %q, want 'mock test data'", string(readBytes))
	}

	// 5. SetLegalHold
	if err := client.SetLegalHold(ctx, "runs/run-1/evidence.bin", "v1.0", true); err != nil {
		t.Fatalf("SetLegalHold failed: %v", err)
	}

	// 6. DeleteObject
	if err := client.DeleteObject(ctx, "runs/run-1/evidence.bin", "v1.0"); err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}
}

func TestWORMClient_PutObjectValidation(t *testing.T) {
	c := worm.NewWORMClientWithRaw(nil, worm.WORMClientConfig{
		BucketName: "test-vault",
	})
	ctx := context.Background()

	// Empty object key must fail
	_, err := c.PutObjectStream(ctx, "", bytes.NewReader([]byte("data")), 4, "", nil, time.Time{})
	if err == nil {
		t.Fatal("expected error for empty object key, got nil")
	}
	if !strings.Contains(err.Error(), "object key cannot be empty") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestWORMClient_ComplianceImmutabilityDeleteRejection(t *testing.T) {
	// Mock S3 server simulating S3 Object Lock 403 Access Denied
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.RawQuery, "location") {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodDelete {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<Error>
    <Code>AccessDenied</Code>
    <Message>Object is WORM compliance locked and cannot be deleted until retention period expires</Message>
    <Resource>/rric00-evidence-vault/runs/run-1/evidence.bin</Resource>
</Error>`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mockServer.Close()

	endpoint := strings.TrimPrefix(mockServer.URL, "http://")
	minioClient, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4("minioadmin", "minioadmin", ""),
		Secure: false,
	})
	if err != nil {
		t.Fatalf("failed creating minio client: %v", err)
	}

	client := worm.NewWORMClientWithRaw(minioClient, worm.WORMClientConfig{
		Endpoint:   endpoint,
		BucketName: "rric00-evidence-vault",
	})

	ctx := context.Background()
	delErr := client.DeleteObject(ctx, "runs/run-1/evidence.bin", "v1")
	if delErr == nil {
		t.Fatal("expected 403 Forbidden deletion error for compliance locked object, got nil")
	}

	if !strings.Contains(delErr.Error(), "AccessDenied") && !strings.Contains(delErr.Error(), "WORM compliance locked") {
		t.Fatalf("expected compliance lock error message, got: %v", delErr)
	}
}

func TestWORMClient_TagObject(t *testing.T) {
	var capturedTagQuery bool
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.RawQuery, "location") {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodPut && strings.Contains(r.URL.RawQuery, "tagging") {
			capturedTagQuery = true
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mockServer.Close()

	endpoint := strings.TrimPrefix(mockServer.URL, "http://")
	minioClient, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4("minioadmin", "minioadmin", ""),
		Secure: false,
	})
	if err != nil {
		t.Fatalf("failed creating minio client: %v", err)
	}

	client := worm.NewWORMClientWithRaw(minioClient, worm.WORMClientConfig{
		Endpoint:   endpoint,
		BucketName: "rric00-evidence-vault",
	})

	ctx := context.Background()
	tagMap := map[string]string{
		"x-rric00-corrupted": "true",
	}
	if err := client.TagObject(ctx, "runs/run-1/evidence.bin", "v1", tagMap); err != nil {
		t.Fatalf("TagObject failed: %v", err)
	}

	if !capturedTagQuery {
		t.Fatal("expected tagging query to be sent to S3 server")
	}
}
