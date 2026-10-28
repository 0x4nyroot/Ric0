package evidence_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/store/worm"
)

// mockWORMStorage provides an in-memory mock implementation of worm.WORMStorage for testing.
type mockWORMStorage struct {
	bucketName    string
	putErr        error
	uploadedBytes []byte
	lastInfo      *worm.WORMObjectInfo
	lastTags      map[string]string
}

func (m *mockWORMStorage) EnsureBucket(ctx context.Context) error {
	return nil
}

func (m *mockWORMStorage) PutObjectStream(
	ctx context.Context,
	objectKey string,
	reader io.Reader,
	size int64,
	contentType string,
	metadata map[string]string,
	retentionUntil time.Time,
) (*worm.WORMObjectInfo, error) {
	if m.putErr != nil {
		return nil, m.putErr
	}

	buf := new(bytes.Buffer)
	n, err := io.Copy(buf, reader)
	if err != nil {
		return nil, err
	}
	m.uploadedBytes = buf.Bytes()

	m.lastInfo = &worm.WORMObjectInfo{
		BucketName:     m.bucketName,
		ObjectKey:      objectKey,
		Size:           n,
		ETag:           "mock-etag-hash",
		VersionID:      "v1",
		ContentType:    contentType,
		UserMetadata:   metadata,
		RetentionUntil: retentionUntil,
		RetentionMode:  "COMPLIANCE",
	}
	return m.lastInfo, nil
}

func (m *mockWORMStorage) GetObjectStream(ctx context.Context, objectKey string) (io.ReadCloser, *worm.WORMObjectInfo, error) {
	return io.NopCloser(bytes.NewReader(m.uploadedBytes)), m.lastInfo, nil
}

func (m *mockWORMStorage) StatObject(ctx context.Context, objectKey string) (*worm.WORMObjectInfo, error) {
	return m.lastInfo, nil
}

func (m *mockWORMStorage) SetLegalHold(ctx context.Context, objectKey string, versionID string, enabled bool) error {
	return nil
}

func (m *mockWORMStorage) TagObject(ctx context.Context, objectKey string, versionID string, tags map[string]string) error {
	m.lastTags = tags
	return nil
}

func (m *mockWORMStorage) DeleteObject(ctx context.Context, objectKey string, versionID string) error {
	return nil
}

func (m *mockWORMStorage) RawClient() *minio.Client {
	return nil
}

func (m *mockWORMStorage) BucketName() string {
	return m.bucketName
}

func TestStreamingIngester_SuccessMatchingSHA(t *testing.T) {
	mockStore := &mockWORMStorage{bucketName: "rric00-evidence-vault"}
	cfg := evidence.WORMStorageConfig{
		BucketName:    "rric00-evidence-vault",
		RetentionDays: 365,
		RetentionMode: minio.Compliance,
	}
	ingester := evidence.NewStreamingIngester(mockStore, cfg)

	evidencePayload := []byte("Linux host 6.8.0-generic x86_64; audit log output; user=root")
	h := sha256.Sum256(evidencePayload)
	expectedSHA := hex.EncodeToString(h[:])

	ctx := context.Background()
	res, err := ingester.IngestEvidenceStream(
		ctx,
		"run-sec-001",
		"stdout",
		bytes.NewReader(evidencePayload),
		expectedSHA,
	)
	if err != nil {
		t.Fatalf("expected successful ingestion, got: %v", err)
	}

	if res.SHA256Digest != expectedSHA {
		t.Fatalf("expected digest %s, got %s", expectedSHA, res.SHA256Digest)
	}
	if res.Size != int64(len(evidencePayload)) {
		t.Fatalf("expected size %d, got %d", len(evidencePayload), res.Size)
	}
	if !strings.HasPrefix(res.ObjectKey, "runs/run-sec-001/stdout_") {
		t.Fatalf("unexpected object key pattern: %s", res.ObjectKey)
	}
	if string(mockStore.uploadedBytes) != string(evidencePayload) {
		t.Fatalf("uploaded bytes do not match original stream")
	}
}

func TestStreamingIngester_ChecksumMismatchFailClosed(t *testing.T) {
	mockStore := &mockWORMStorage{bucketName: "rric00-evidence-vault"}
	cfg := evidence.WORMStorageConfig{BucketName: "rric00-evidence-vault", RetentionDays: 30}
	ingester := evidence.NewStreamingIngester(mockStore, cfg)

	evidencePayload := []byte("legitimate runner evidence data")
	claimedTamperedSHA := "0000000000000000000000000000000000000000000000000000000000000000"

	ctx := context.Background()
	_, err := ingester.IngestEvidenceStream(
		ctx,
		"run-tamper-002",
		"pcap",
		bytes.NewReader(evidencePayload),
		claimedTamperedSHA,
	)
	if err == nil {
		t.Fatal("expected ErrChecksumMismatch, got nil")
	}
	if !errors.Is(err, evidence.ErrChecksumMismatch) {
		t.Fatalf("expected error wrapping ErrChecksumMismatch, got: %v", err)
	}
}

func TestStreamingIngester_StorageDownError(t *testing.T) {
	mockStore := &mockWORMStorage{
		bucketName: "rric00-evidence-vault",
		putErr:     errors.New("connection refused to minio 9000"),
	}
	cfg := evidence.WORMStorageConfig{BucketName: "rric00-evidence-vault"}
	ingester := evidence.NewStreamingIngester(mockStore, cfg)

	ctx := context.Background()
	_, err := ingester.IngestEvidenceStream(
		ctx,
		"run-storage-down",
		"stderr",
		bytes.NewReader([]byte("test")),
		"",
	)
	if err == nil {
		t.Fatal("expected ErrStorageDown, got nil")
	}
	if !errors.Is(err, evidence.ErrStorageDown) {
		t.Fatalf("expected error wrapping ErrStorageDown, got: %v", err)
	}
}

func TestStreamingIngester_NilSourceStream(t *testing.T) {
	mockStore := &mockWORMStorage{bucketName: "rric00-evidence-vault"}
	cfg := evidence.WORMStorageConfig{BucketName: "rric00-evidence-vault"}
	ingester := evidence.NewStreamingIngester(mockStore, cfg)

	_, err := ingester.IngestEvidenceStream(context.Background(), "run-1", "stdout", nil, "")
	if !errors.Is(err, evidence.ErrNilSourceStream) {
		t.Fatalf("expected ErrNilSourceStream, got: %v", err)
	}
}

// faultyReader simulates a broken socket connection midway through streaming.
type faultyReader struct {
	readBytes int
	limit     int
}

func (f *faultyReader) Read(p []byte) (n int, err error) {
	if f.readBytes >= f.limit {
		return 0, errors.New("socket broken by network partition")
	}
	n = copy(p, []byte("valid chunk "))
	f.readBytes += n
	return n, nil
}

func TestStreamingIngester_StreamBrokenFailClosed(t *testing.T) {
	mockStore := &mockWORMStorage{bucketName: "rric00-evidence-vault"}
	cfg := evidence.WORMStorageConfig{BucketName: "rric00-evidence-vault"}
	ingester := evidence.NewStreamingIngester(mockStore, cfg)

	reader := &faultyReader{limit: 24}
	_, err := ingester.IngestEvidenceStream(context.Background(), "run-net-break", "stdout", reader, "")
	if err == nil {
		t.Fatal("expected stream transmission error, got nil")
	}
	if !strings.Contains(err.Error(), "socket broken by network partition") {
		t.Fatalf("expected broken socket message, got: %v", err)
	}
}

func TestStreamingIngester_CorruptedEvidenceTaggingAndQuarantine(t *testing.T) {
	mockStore := &mockWORMStorage{bucketName: "rric00-evidence-vault"}
	cfg := evidence.WORMStorageConfig{BucketName: "rric00-evidence-vault"}
	ingester := evidence.NewStreamingIngester(mockStore, cfg)

	payload := []byte("legitimate forensic payload from runner")
	expectedSHA256 := "0000000000000000000000000000000000000000000000000000000000000000" // Deliberate mismatch

	_, err := ingester.IngestEvidenceStream(
		context.Background(),
		"run-corrupt-1",
		"stdout",
		bytes.NewReader(payload),
		expectedSHA256,
	)
	if err == nil {
		t.Fatal("expected ErrChecksumMismatch, got nil")
	}
	if !errors.Is(err, evidence.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got: %v", err)
	}

	// Verify that the uploaded object in WORM vault was tagged as corrupted for quarantine
	if mockStore.lastTags == nil || mockStore.lastTags["x-rric00-corrupted"] != "true" {
		t.Fatalf("expected x-rric00-corrupted=true tag on quarantined object, got %v", mockStore.lastTags)
	}
}

func TestStreamingIngester_BitFlipTamperingFailClosed(t *testing.T) {
	mockStore := &mockWORMStorage{bucketName: "rric00-evidence-vault"}
	cfg := evidence.WORMStorageConfig{BucketName: "rric00-evidence-vault"}
	ingester := evidence.NewStreamingIngester(mockStore, cfg)

	original := []byte("kernel audit log stream data block")
	// Expected hash of original
	expectedDigest := "2bc083515438c82ce025b34015690b84c8be1a8c983a4c4314aa7c570b542037"

	// Manipulate 1 bit in transit
	tampered := make([]byte, len(original))
	copy(tampered, original)
	tampered[5] ^= 0x01

	_, err := ingester.IngestEvidenceStream(
		context.Background(),
		"run-tamper-bitflip",
		"auditd",
		bytes.NewReader(tampered),
		expectedDigest,
	)
	if err == nil {
		t.Fatal("expected fail-closed ErrChecksumMismatch on 1-bit tampering, got nil")
	}
	if !errors.Is(err, evidence.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got: %v", err)
	}
}
