package evidence

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/rric00/control-plane/pkg/protocol"
)

func TestEvidenceValidator_ValidChunk(t *testing.T) {
	data := []byte("Linux 6.8.0-generic x86_64 system information evidence")
	digest := sha256.Sum256(data)
	checksum := hex.EncodeToString(digest[:])

	chunk := &protocol.EvidenceChunkPayload{
		TaskID:         "task-1234",
		ChunkIndex:     0,
		TotalChunks:    1,
		IsLastChunk:    true,
		SHA256Checksum: checksum,
		Data:           data,
	}

	if err := ValidateChunkPayload(chunk); err != nil {
		t.Fatalf("expected valid chunk to pass validation, got: %v", err)
	}
}

func TestEvidenceValidator_ChecksumMismatch(t *testing.T) {
	data := []byte("authentic forensic evidence")
	digest := sha256.Sum256(data)
	checksum := hex.EncodeToString(digest[:])

	// Corrupt 1 byte of data
	tamperedData := []byte("tampered forensic evidence")

	chunk := &protocol.EvidenceChunkPayload{
		TaskID:         "task-1234",
		ChunkIndex:     0,
		TotalChunks:    1,
		IsLastChunk:    true,
		SHA256Checksum: checksum,
		Data:           tamperedData,
	}

	err := ValidateChunkPayload(chunk)
	if !errors.Is(err, ErrEvidenceChecksumMismatch) {
		t.Fatalf("expected ErrEvidenceChecksumMismatch on corrupted payload, got: %v", err)
	}
}

func TestEvidenceValidator_CaseInsensitiveChecksum(t *testing.T) {
	data := []byte("case insensitive hash check")
	digest := sha256.Sum256(data)
	upperChecksum := strings.ToUpper(hex.EncodeToString(digest[:]))

	chunk := &protocol.EvidenceChunkPayload{
		TaskID:         "task-case",
		ChunkIndex:     0,
		TotalChunks:    1,
		IsLastChunk:    true,
		SHA256Checksum: upperChecksum,
		Data:           data,
	}

	if err := ValidateChunkPayload(chunk); err != nil {
		t.Fatalf("expected uppercase checksum to pass validation, got: %v", err)
	}
}

func TestEvidenceValidator_StructuralErrors(t *testing.T) {
	data := []byte("test")
	digest := sha256.Sum256(data)
	checksum := hex.EncodeToString(digest[:])

	// 1. Empty TaskID
	chunk := &protocol.EvidenceChunkPayload{
		TaskID:         "",
		ChunkIndex:     0,
		TotalChunks:    1,
		SHA256Checksum: checksum,
		Data:           data,
	}
	if err := ValidateChunkPayload(chunk); !errors.Is(err, ErrInvalidEvidencePayload) {
		t.Fatalf("expected ErrInvalidEvidencePayload for empty TaskID, got: %v", err)
	}

	// 2. ChunkIndex >= TotalChunks
	chunk = &protocol.EvidenceChunkPayload{
		TaskID:         "task-1",
		ChunkIndex:     2,
		TotalChunks:    2,
		SHA256Checksum: checksum,
		Data:           data,
	}
	if err := ValidateChunkPayload(chunk); !errors.Is(err, ErrInvalidEvidencePayload) {
		t.Fatalf("expected ErrInvalidEvidencePayload for out of bounds chunk index, got: %v", err)
	}

	// 3. Short Checksum
	chunk = &protocol.EvidenceChunkPayload{
		TaskID:         "task-1",
		ChunkIndex:     0,
		TotalChunks:    1,
		SHA256Checksum: "abc123",
		Data:           data,
	}
	if err := ValidateChunkPayload(chunk); !errors.Is(err, ErrInvalidEvidencePayload) {
		t.Fatalf("expected ErrInvalidEvidencePayload for short checksum, got: %v", err)
	}

	// 4. Non-hex Checksum
	chunk = &protocol.EvidenceChunkPayload{
		TaskID:         "task-1",
		ChunkIndex:     0,
		TotalChunks:    1,
		SHA256Checksum: strings.Repeat("z", 64),
		Data:           data,
	}
	if err := ValidateChunkPayload(chunk); !errors.Is(err, ErrInvalidEvidencePayload) {
		t.Fatalf("expected ErrInvalidEvidencePayload for non-hex checksum, got: %v", err)
	}
}

func TestEvidenceValidator_ValidateJSON_E2E(t *testing.T) {
	rawOutput := "uid=0(root) gid=0(root) groups=0(root)"
	digest := sha256.Sum256([]byte(rawOutput))
	shaHex := hex.EncodeToString(digest[:])
	b64Data := base64.StdEncoding.EncodeToString([]byte(rawOutput))

	jsonPayload := fmt.Sprintf(`{
		"task_id": "task-runner-ephemeral",
		"chunk_index": 0,
		"total_chunks": 1,
		"is_last_chunk": true,
		"sha256_checksum": "%s",
		"data": "%s"
	}`, shaHex, b64Data)

	chunk, err := ValidateEvidenceJSON([]byte(jsonPayload))
	if err != nil {
		t.Fatalf("ValidateEvidenceJSON failed on valid runner JSON: %v", err)
	}

	if chunk.TaskID != "task-runner-ephemeral" {
		t.Errorf("expected task-runner-ephemeral, got %s", chunk.TaskID)
	}
	if string(chunk.Data) != rawOutput {
		t.Errorf("expected decoded data '%s', got '%s'", rawOutput, string(chunk.Data))
	}

	// Corrupt JSON
	badJSON := []byte(`{not valid json}`)
	_, err = ValidateEvidenceJSON(badJSON)
	if !errors.Is(err, ErrMalformedEvidenceJSON) {
		t.Fatalf("expected ErrMalformedEvidenceJSON, got: %v", err)
	}
}
