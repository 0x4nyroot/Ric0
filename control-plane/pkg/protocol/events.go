package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

/* ============================================================================
 * OLAY VE MESAJLAŞMA HATALARI (ERRORS)
 * ============================================================================ */

var (
	ErrEvidenceChecksumMismatch = errors.New("events: evidence chunk SHA-256 checksum mismatch (corrupted evidence)")
	ErrInvalidTaskPayload       = errors.New("events: task_id and plugin_id are required in TaskAssignPayload")
	ErrEmptyEvidenceData        = errors.New("events: evidence chunk data cannot be empty")
)

/* ============================================================================
 * YAPILANDIRILMIŞ PROTOKOL YÜKLERİ (STRUCTURED PAYLOADS)
 * ============================================================================ */

// TaskAssignPayload, Runner'a atanacak görevin parametrelerini, yük tipini ve zaman aşımını taşır.
type TaskAssignPayload struct {
	TaskID           string            `json:"task_id"`
	ScopeID          string            `json:"scope_id"`
	PluginID         string            `json:"plugin_id"`
	PayloadType      string            `json:"payload_type"` // "script", "binary", "plugin"
	PayloadData      []byte            `json:"payload_data"` // Çalıştırılacak kod / betik
	Parameters       map[string]string `json:"parameters,omitempty"`
	TimeoutSeconds   int64             `json:"timeout_seconds"`
	SignedScopeToken []byte            `json:"signed_scope_token,omitempty"`
}

// TaskAckPayload, Runner'ın görevi aldığını ve kapsamını doğruladığını teyit eder.
type TaskAckPayload struct {
	TaskID       string `json:"task_id"`
	Status       string `json:"status"` // "ACCEPTED", "REJECTED"
	Timestamp    int64  `json:"timestamp"`
	ErrorMessage string `json:"error_message,omitempty"`
}

// EvidenceChunkPayload, Runner tarafından toplanan kanıt parçasını, SHA-256 sağlama özetini
// ve ephemeral Ed25519 tasdik imzasını taşır.
type EvidenceChunkPayload struct {
	TaskID               string `json:"task_id"`
	ChunkIndex           uint32 `json:"chunk_index"`
	TotalChunks          uint32 `json:"total_chunks"`
	IsLastChunk          bool   `json:"is_last_chunk"`
	SHA256Checksum       string `json:"sha256_checksum"` // 64-karakter hex
	Data                 []byte `json:"data"`
	AttestationPublicKey []byte `json:"attestation_public_key,omitempty"` // 32-bayt ephemeral Ed25519 açık anahtarı
	AttestationSignature []byte `json:"attestation_signature,omitempty"`  // 64-bayt Ed25519 tasdik imzası
}

// EvidenceAckPayload, kanıt parçasının SHA-256 ile doğrulandığını bildirir.
type EvidenceAckPayload struct {
	TaskID        string `json:"task_id"`
	ChunkIndex    uint32 `json:"chunk_index"`
	Verified      bool   `json:"verified"`
	LedgerEntryID string `json:"ledger_entry_id,omitempty"`
}

// CleanupOrderPayload, test sonrası kalıntı temizleme ve süreç sonlandırma emrini taşır.
type CleanupOrderPayload struct {
	TaskID string `json:"task_id"`
	Force  bool   `json:"force"`
}

// CleanupAckPayload, hedef sistemde sıfır kalıntı bırakıldığını (zero-residue) teyit eder.
type CleanupAckPayload struct {
	TaskID       string `json:"task_id"`
	Success      bool   `json:"success"`
	ResidualZero bool   `json:"residual_zero"` // 0 proses, 0 artık dosya güvencesi
	ErrorMessage string `json:"error_message,omitempty"`
}

// HeartbeatPayload, çift yönlü canlılık yoklaması ve sistem yükü telemetrisini taşır.
type HeartbeatPayload struct {
	Timestamp int64   `json:"timestamp"` // UnixMicro
	LoadAvg   float64 `json:"load_avg,omitempty"`
}

// EmergencyAbortPayload, acil durum killswitch gerekçesini ve zaman damgasını taşır.
type EmergencyAbortPayload struct {
	Reason    string `json:"reason"`
	Timestamp int64  `json:"timestamp"`
}

// ScopeRevokePayload represents an in-band scope/task revocation command.
type ScopeRevokePayload struct {
	TaskID    string `json:"task_id"`
	ScopeID   string `json:"scope_id"`
	Reason    string `json:"reason"`
	RevokedAt int64  `json:"revoked_at"` // UnixMicro
	Signature []byte `json:"signature,omitempty"`
}

// ScopeRevokeAckPayload represents runner confirmation of task termination and clean state.
type ScopeRevokeAckPayload struct {
	TaskID       string `json:"task_id"`
	Status       string `json:"status"` // e.g. "REVOKED", "TERMINATED"
	ResidualZero bool   `json:"residual_zero"`
	Timestamp    int64  `json:"timestamp"`
	ErrorMessage string `json:"error_message,omitempty"`
}

/* ============================================================================
 * KANIT DOĞRULAMA YARDIMCILARI (EVIDENCE FIDELITY HELPERS)
 * ============================================================================ */

// ComputeEvidenceChecksum, kanıt bayt dizisinin 64-karakterlik SHA-256 hex özetini üretir.
func ComputeEvidenceChecksum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// VerifyEvidenceChecksum, verilen kanıt verisinin beklenen SHA-256 özetiyle
// sabit zamanlı (constant-time) eşleşip eşleşmediğini doğrular.
func VerifyEvidenceChecksum(data []byte, expectedHex string) bool {
	actualHex := ComputeEvidenceChecksum(data)
	return subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) == 1
}

// ComputeEvidenceAttestationDigest, kanıt tasdik imzalaması için SHA256(TaskID || ChunkSeq || ArtifactSHA256) özetini üretir.
func ComputeEvidenceAttestationDigest(taskID string, chunkSeq uint32, artifactSHA string) [32]byte {
	h := sha256.New()
	h.Write([]byte(taskID))
	var seqBytes [4]byte
	binary.BigEndian.PutUint32(seqBytes[:], chunkSeq)
	h.Write(seqBytes[:])
	h.Write([]byte(artifactSHA))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SignEvidenceAttestation, verilen geçici Ed25519 gizli anahtarı ile kanıt tasdik özetini imzalar.
func SignEvidenceAttestation(privKey ed25519.PrivateKey, taskID string, chunkSeq uint32, artifactSHA string) ([]byte, error) {
	if len(privKey) != Ed25519PrivKeySize {
		return nil, ErrInvalidKeyLength
	}
	digest := ComputeEvidenceAttestationDigest(taskID, chunkSeq, artifactSHA)
	return ed25519.Sign(privKey, digest[:]), nil
}

// VerifyEvidenceAttestation, kanıt parçasının ephemeral Ed25519 tasdik imzasını doğrular.
func VerifyEvidenceAttestation(pubKey, sig []byte, taskID string, chunkSeq uint32, artifactSHA string) bool {
	if len(pubKey) != Ed25519PubKeySize || len(sig) != Ed25519SignatureSize {
		return false
	}
	digest := ComputeEvidenceAttestationDigest(taskID, chunkSeq, artifactSHA)
	return ed25519.Verify(pubKey, digest[:], sig)
}

/* ============================================================================
 * SERİLEŞTİRME VE ÇÖZÜMLEME FONKSİYONLARI (CODEC)
 * ============================================================================ */

func EncodeJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

func DecodeJSON[T any](data []byte) (*T, error) {
	var target T
	if err := json.Unmarshal(data, &target); err != nil {
		return nil, fmt.Errorf("failed to decode payload: %w", err)
	}
	return &target, nil
}

/* ============================================================================
 * PROTOKOL ÇERÇEVE ŞİFRELEME VE ÇÖZÜMLEME (FRAME ENCRYPT/DECRYPT WITH 20B AAD)
 * ============================================================================ */

// EncryptFrame encrypts plaintext payload using sessionKey and binds 20-byte binary header as AAD.
func EncryptFrame(f *Frame, plaintext, sessionKey []byte) error {
	if f == nil || f.Header == nil {
		return ErrNilFrame
	}
	f.Header.Flags |= FlagEncrypted
	if len(plaintext) > int(MaxPayloadLength) {
		return ErrPayloadTooLarge
	}
	f.Header.PayloadLength = uint32(len(plaintext)) // #nosec G115
	aad := SerializeFrameHeaderAAD(f.Header)
	ciphertext, tag, err := EncryptPayload(sessionKey, f.Header.Nonce[:], plaintext, aad)
	if err != nil {
		return err
	}
	f.Payload = ciphertext
	f.Tag = tag
	return nil
}

// DecryptFrame verifies the Poly1305 MAC over (20-byte AAD || ciphertext) and decrypts the payload.
func DecryptFrame(f *Frame, sessionKey []byte) ([]byte, error) {
	if f == nil || f.Header == nil {
		return nil, ErrNilFrame
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if f.Header.Flags&FlagEncrypted == 0 {
		return nil, ErrUnencryptedFrame
	}
	aad := SerializeFrameHeaderAAD(f.Header)
	return DecryptPayload(sessionKey, f.Header.Nonce[:], f.Payload, f.Tag, aad)
}

/* ============================================================================
 * PROTOKOL ÇERÇEVE ÜRETİCİLERİ (FRAME BUILDERS)
 * ============================================================================ */

// BuildTaskAssignFrame, imzalı ve şifreli FRAME_TASK_ASSIGN çerçevesi üretir.
func BuildTaskAssignFrame(streamID uint16, seq uint32, task *TaskAssignPayload, sessionKey []byte) (*Frame, error) {
	if task == nil || task.TaskID == "" || task.PluginID == "" {
		return nil, ErrInvalidTaskPayload
	}

	payloadBytes, err := EncodeJSON(task)
	if err != nil {
		return nil, err
	}

	nonce := ConstructRFC8439Nonce(uint32(streamID), false, uint64(seq))
	frame := NewEncryptedFrame(FrameTaskAssign, streamID, seq, nonce, nil, nil, 0)
	if err := EncryptFrame(frame, payloadBytes, sessionKey); err != nil {
		return nil, fmt.Errorf("task encryption failed: %w", err)
	}

	return frame, nil
}

// BuildEvidenceChunkFrame, kanıt parçasını SHA-256 özetiyle mühürleyip şifreleyerek çerçeveler.
func BuildEvidenceChunkFrame(streamID uint16, seq uint32, chunk *EvidenceChunkPayload, sessionKey []byte) (*Frame, error) {
	if chunk == nil {
		return nil, errors.New("evidence chunk cannot be nil")
	}
	if len(chunk.Data) == 0 {
		return nil, ErrEmptyEvidenceData
	}

	// SHA-256 sağlama özetini hesapla
	chunk.SHA256Checksum = ComputeEvidenceChecksum(chunk.Data)

	payloadBytes, err := EncodeJSON(chunk)
	if err != nil {
		return nil, err
	}

	var flags uint8
	if chunk.IsLastChunk {
		flags |= FlagLastChunk
	}

	nonce := ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
	frame := NewEncryptedFrame(FrameEvidenceStream, streamID, seq, nonce, nil, nil, flags)
	if err := EncryptFrame(frame, payloadBytes, sessionKey); err != nil {
		return nil, fmt.Errorf("evidence encryption failed: %w", err)
	}

	return frame, nil
}

// BuildEvidenceAckFrame, kanıt parçasının doğrulandığını teyit eden FRAME_EVIDENCE_ACK üretir.
func BuildEvidenceAckFrame(streamID uint16, seq uint32, ack *EvidenceAckPayload, sessionKey []byte) (*Frame, error) {
	payloadBytes, err := EncodeJSON(ack)
	if err != nil {
		return nil, err
	}

	nonce := ConstructRFC8439Nonce(uint32(streamID), false, uint64(seq))
	frame := NewEncryptedFrame(FrameEvidenceAck, streamID, seq, nonce, nil, nil, 0)
	if err := EncryptFrame(frame, payloadBytes, sessionKey); err != nil {
		return nil, fmt.Errorf("evidence ack encryption failed: %w", err)
	}

	return frame, nil
}

// BuildEmergencyAbortFrame, acil durum killswitch çerçevesi (`FRAME_ABORT_EMERGENCY`) üretir.
// FlagEmergencyAbort (0x08) bayrağını kesinlikle zorunlu tutar.
func BuildEmergencyAbortFrame(streamID uint16, seq uint32, reason string, sessionKey []byte) (*Frame, error) {
	abortPayload := &EmergencyAbortPayload{
		Reason:    reason,
		Timestamp: time.Now().UnixMicro(),
	}

	payloadBytes, err := EncodeJSON(abortPayload)
	if err != nil {
		return nil, err
	}

	nonce := ConstructRFC8439Nonce(uint32(streamID), false, uint64(seq))
	frame := NewEncryptedFrame(FrameAbortEmergency, streamID, seq, nonce, nil, nil, FlagEmergencyAbort)
	if err := EncryptFrame(frame, payloadBytes, sessionKey); err != nil {
		return nil, fmt.Errorf("abort encryption failed: %w", err)
	}

	return frame, nil
}

// BuildScopeRevokeFrame constructs an encrypted FRAME_SCOPE_REVOKE frame (0x1F).
func BuildScopeRevokeFrame(streamID uint16, seq uint32, revoke *ScopeRevokePayload, sessionKey []byte) (*Frame, error) {
	if revoke == nil || revoke.TaskID == "" {
		return nil, errors.New("scope revoke payload cannot be nil and task_id is required")
	}

	payloadBytes, err := EncodeJSON(revoke)
	if err != nil {
		return nil, err
	}

	nonce := ConstructRFC8439Nonce(uint32(streamID), false, uint64(seq))
	frame := NewEncryptedFrame(FrameScopeRevoke, streamID, seq, nonce, nil, nil, FlagEmergencyAbort)
	if err := EncryptFrame(frame, payloadBytes, sessionKey); err != nil {
		return nil, fmt.Errorf("scope revoke encryption failed: %w", err)
	}

	return frame, nil
}

// BuildScopeRevokeAckFrame constructs an encrypted FRAME_SCOPE_REVOKE_ACK frame (0x1E).
func BuildScopeRevokeAckFrame(streamID uint16, seq uint32, ack *ScopeRevokeAckPayload, sessionKey []byte) (*Frame, error) {
	if ack == nil || ack.TaskID == "" {
		return nil, errors.New("scope revoke ack payload cannot be nil and task_id is required")
	}

	payloadBytes, err := EncodeJSON(ack)
	if err != nil {
		return nil, err
	}

	nonce := ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
	frame := NewEncryptedFrame(FrameScopeRevokeAck, streamID, seq, nonce, nil, nil, 0)
	if err := EncryptFrame(frame, payloadBytes, sessionKey); err != nil {
		return nil, fmt.Errorf("scope revoke ack encryption failed: %w", err)
	}

	return frame, nil
}
