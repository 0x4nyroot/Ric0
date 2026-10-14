package evidence

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/rric00/control-plane/pkg/protocol"
)

var (
	ErrEvidenceChecksumMismatch = errors.New("EVIDENCE_INTEGRITY_VIOLATION: SHA-256 checksum mismatch")
	ErrMalformedEvidenceJSON    = errors.New("malformed evidence chunk JSON")
	ErrInvalidEvidencePayload   = errors.New("invalid evidence payload structure")
)

// EvidenceValidator inspects structured evidence payloads received from Ephemeral Runners,
// enforcing strict JSON schema parsing and constant-time SHA-256 integrity checks.
type EvidenceValidator struct{}

// NewValidator creates a new EvidenceValidator instance.
func NewValidator() *EvidenceValidator {
	return &EvidenceValidator{}
}

// ValidateChunk validates the schema and verifies the SHA-256 integrity checksum
// of a decoded EvidenceChunkPayload in constant time.
func (v *EvidenceValidator) ValidateChunk(chunk *protocol.EvidenceChunkPayload) error {
	if chunk == nil {
		return fmt.Errorf("%w: chunk cannot be nil", ErrInvalidEvidencePayload)
	}

	if strings.TrimSpace(chunk.TaskID) == "" {
		return fmt.Errorf("%w: task_id cannot be empty", ErrInvalidEvidencePayload)
	}

	if chunk.TotalChunks == 0 {
		return fmt.Errorf("%w: total_chunks must be greater than zero", ErrInvalidEvidencePayload)
	}

	if chunk.ChunkIndex >= chunk.TotalChunks {
		return fmt.Errorf("%w: chunk_index (%d) must be less than total_chunks (%d)",
			ErrInvalidEvidencePayload, chunk.ChunkIndex, chunk.TotalChunks)
	}

	expectedChecksum := strings.ToLower(strings.TrimSpace(chunk.SHA256Checksum))
	if len(expectedChecksum) != 64 {
		return fmt.Errorf("%w: sha256_checksum must be exactly 64 hex characters, got length %d",
			ErrInvalidEvidencePayload, len(expectedChecksum))
	}

	if _, err := hex.DecodeString(expectedChecksum); err != nil {
		return fmt.Errorf("%w: sha256_checksum contains invalid hex characters: %v",
			ErrInvalidEvidencePayload, err)
	}

	// Compute SHA-256 over raw chunk data bytes
	actualDigest := sha256.Sum256(chunk.Data)
	actualChecksum := hex.EncodeToString(actualDigest[:])

	// Constant-time verification to prevent side-channel timing attacks
	if subtle.ConstantTimeCompare([]byte(actualChecksum), []byte(expectedChecksum)) != 1 {
		return fmt.Errorf("%w: expected '%s', got '%s'",
			ErrEvidenceChecksumMismatch, expectedChecksum, actualChecksum)
	}

	return nil
}

// ValidateJSON parses raw JSON received from an Ephemeral Runner into an EvidenceChunkPayload
// and validates both its schema structure and SHA-256 payload integrity.
func (v *EvidenceValidator) ValidateJSON(rawJSON []byte) (*protocol.EvidenceChunkPayload, error) {
	if len(rawJSON) == 0 {
		return nil, fmt.Errorf("%w: input JSON cannot be empty", ErrMalformedEvidenceJSON)
	}

	var chunk protocol.EvidenceChunkPayload
	if err := json.Unmarshal(rawJSON, &chunk); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedEvidenceJSON, err)
	}

	if err := v.ValidateChunk(&chunk); err != nil {
		return nil, err
	}

	return &chunk, nil
}

// ValidateChunkPayload is a package-level helper using the default validator.
func ValidateChunkPayload(chunk *protocol.EvidenceChunkPayload) error {
	return NewValidator().ValidateChunk(chunk)
}

// ValidateEvidenceJSON is a package-level helper that parses and validates evidence JSON in one call.
func ValidateEvidenceJSON(rawJSON []byte) (*protocol.EvidenceChunkPayload, error) {
	return NewValidator().ValidateJSON(rawJSON)
}
