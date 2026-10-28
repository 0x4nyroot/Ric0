package protocol_test

import (
	"bytes"
	"testing"

	"github.com/rric00/control-plane/pkg/protocol"
)

// TestEvents_TaskAssignAndAckSerialization, görev atama ve ACK yüklerinin
// şifreli çerçeveler üzerinden serileştirilip eksiksiz çözüldüğünü doğrular.
func TestEvents_TaskAssignAndAckSerialization(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 42)
	}

	task := &protocol.TaskAssignPayload{
		TaskID:         "task-mitre-t1082-001",
		ScopeID:        "scope-datacenter-v3",
		PluginID:       "t1082_system_info",
		PayloadType:    "script",
		PayloadData:    []byte("#!/bin/sh\nuname -a\nid\n"),
		Parameters:     map[string]string{"timeout": "30", "verbose": "true"},
		TimeoutSeconds: 30,
	}

	// 1. Şifreli Çerçeve Üretimi
	frame, err := protocol.BuildTaskAssignFrame(1, 10, task, sessionKey)
	if err != nil {
		t.Fatalf("BuildTaskAssignFrame failed: %v", err)
	}

	if frame.Header.FrameType != protocol.FrameTaskAssign {
		t.Errorf("FrameType mismatch: got %v, want %v", frame.Header.FrameType, protocol.FrameTaskAssign)
	}

	// 2. Çözümleme ve Veri Bütünlüğü Doğrulaması (AAD doğrulamalı DecryptFrame)
	decrypted, err := protocol.DecryptFrame(frame, sessionKey)
	if err != nil {
		t.Fatalf("Failed to decrypt task frame: %v", err)
	}

	decodedTask, err := protocol.DecodeJSON[protocol.TaskAssignPayload](decrypted)
	if err != nil {
		t.Fatalf("Failed to decode task JSON: %v", err)
	}

	if decodedTask.TaskID != task.TaskID || decodedTask.PluginID != task.PluginID {
		t.Errorf("Decoded task metadata mismatch")
	}
	if !bytes.Equal(decodedTask.PayloadData, task.PayloadData) {
		t.Errorf("Payload script bytes mismatch")
	}

	// 3. TaskAckPayload Testi
	ack := &protocol.TaskAckPayload{
		TaskID:    task.TaskID,
		Status:    "ACCEPTED",
		Timestamp: 1728840000,
	}
	ackBytes, err := protocol.EncodeJSON(ack)
	if err != nil {
		t.Fatalf("EncodeJSON ACK failed: %v", err)
	}
	decodedAck, err := protocol.DecodeJSON[protocol.TaskAckPayload](ackBytes)
	if err != nil {
		t.Fatalf("DecodeJSON ACK failed: %v", err)
	}
	if decodedAck.Status != "ACCEPTED" || decodedAck.TaskID != task.TaskID {
		t.Errorf("Decoded ACK mismatch")
	}
}

// TestEvents_EvidenceChunkAndChecksumVerification, toplanan adli kanıtların
// SHA-256 sağlama özetinin doğruluğunu ve tahrifat durumunda yakalandığını kanıtlar.
func TestEvents_EvidenceChunkAndChecksumVerification(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 1)
	}

	evidenceData := []byte("Linux 6.8.0-45-generic x86_64; uid=1000(mehmet) gid=1000(mehmet)")
	expectedHex := protocol.ComputeEvidenceChecksum(evidenceData)

	if len(expectedHex) != 64 {
		t.Fatalf("Expected 64-char hex checksum, got %d chars", len(expectedHex))
	}

	// 1. Doğrulama Yardımcısı (VerifyEvidenceChecksum)
	if !protocol.VerifyEvidenceChecksum(evidenceData, expectedHex) {
		t.Fatalf("Legitimate evidence checksum verification failed")
	}

	// 2. Tahrifat Denetimi (1-bit değiştirildiğinde fail-closed)
	corruptedData := append([]byte(nil), evidenceData...)
	corruptedData[0] ^= 0x01
	if protocol.VerifyEvidenceChecksum(corruptedData, expectedHex) {
		t.Fatalf("Corrupted evidence must not pass checksum verification")
	}

	// 3. Şifreli Kanıt Çerçevesi Üretimi
	chunk := &protocol.EvidenceChunkPayload{
		TaskID:      "task-mitre-t1082-001",
		ChunkIndex:  1,
		TotalChunks: 1,
		IsLastChunk: true,
		Data:        evidenceData,
	}

	frame, err := protocol.BuildEvidenceChunkFrame(2, 5, chunk, sessionKey)
	if err != nil {
		t.Fatalf("BuildEvidenceChunkFrame failed: %v", err)
	}

	if (frame.Header.Flags & protocol.FlagLastChunk) == 0 {
		t.Errorf("FlagLastChunk must be set for final chunk")
	}

	// 4. Çözümleme ve Kanıt Özeti Eşleşmesi (AAD doğrulamalı DecryptFrame)
	decrypted, err := protocol.DecryptFrame(frame, sessionKey)
	if err != nil {
		t.Fatalf("Evidence decryption failed: %v", err)
	}

	decodedChunk, err := protocol.DecodeJSON[protocol.EvidenceChunkPayload](decrypted)
	if err != nil {
		t.Fatalf("DecodeJSON evidence failed: %v", err)
	}

	if !protocol.VerifyEvidenceChecksum(decodedChunk.Data, decodedChunk.SHA256Checksum) {
		t.Fatalf("Decoded evidence failed checksum verification")
	}
}

// TestEvents_EmergencyAbortPriorityFrame, acil durum killswitch çerçevesinin
// FlagEmergencyAbort bayrağını kesinlikle zorunlu kıldığını ve neden gerekçesini taşıdığını test eder.
func TestEvents_EmergencyAbortPriorityFrame(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 99)
	}

	reason := "SCOPE_BREACH: Target IP 192.168.1.5 is blacklisted Primary Domain Controller"
	frame, err := protocol.BuildEmergencyAbortFrame(1, 999, reason, sessionKey)
	if err != nil {
		t.Fatalf("BuildEmergencyAbortFrame failed: %v", err)
	}

	if frame.Header.FrameType != protocol.FrameAbortEmergency {
		t.Errorf("FrameType mismatch: got %v, want %v", frame.Header.FrameType, protocol.FrameAbortEmergency)
	}
	if (frame.Header.Flags & protocol.FlagEmergencyAbort) == 0 {
		t.Errorf("FlagEmergencyAbort flag must be strictly set on emergency abort frame")
	}

	decrypted, err := protocol.DecryptFrame(frame, sessionKey)
	if err != nil {
		t.Fatalf("Abort frame decryption failed: %v", err)
	}

	abortPayload, err := protocol.DecodeJSON[protocol.EmergencyAbortPayload](decrypted)
	if err != nil {
		t.Fatalf("DecodeJSON abort failed: %v", err)
	}

	if abortPayload.Reason != reason {
		t.Errorf("Abort reason mismatch: got %q, want %q", abortPayload.Reason, reason)
	}
	if abortPayload.Timestamp <= 0 {
		t.Errorf("Abort timestamp must be positive")
	}
}

// TestEvents_CleanupOrderAndAck, temizlik emri ve sıfır kalıntı onayının (zero-residue)
// doğru serileştirildiğini test eder.
func TestEvents_CleanupOrderAndAck(t *testing.T) {
	order := &protocol.CleanupOrderPayload{
		TaskID: "task-cleanup-01",
		Force:  true,
	}
	orderBytes, err := protocol.EncodeJSON(order)
	if err != nil {
		t.Fatalf("EncodeJSON CleanupOrder failed: %v", err)
	}

	decodedOrder, err := protocol.DecodeJSON[protocol.CleanupOrderPayload](orderBytes)
	if err != nil {
		t.Fatalf("DecodeJSON CleanupOrder failed: %v", err)
	}
	if !decodedOrder.Force || decodedOrder.TaskID != "task-cleanup-01" {
		t.Errorf("Decoded CleanupOrder mismatch")
	}

	ack := &protocol.CleanupAckPayload{
		TaskID:       "task-cleanup-01",
		Success:      true,
		ResidualZero: true,
	}
	ackBytes, err := protocol.EncodeJSON(ack)
	if err != nil {
		t.Fatalf("EncodeJSON CleanupAck failed: %v", err)
	}

	decodedAck, err := protocol.DecodeJSON[protocol.CleanupAckPayload](ackBytes)
	if err != nil {
		t.Fatalf("DecodeJSON CleanupAck failed: %v", err)
	}
	if !decodedAck.Success || !decodedAck.ResidualZero {
		t.Errorf("Decoded CleanupAck must have Success=true and ResidualZero=true")
	}
}

// TestEvents_AADTamperRejection verifies that tampering with any field of the 20-byte
// binary header results in Poly1305 MAC authentication rejection during DecryptFrame.
func TestEvents_AADTamperRejection(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 13)
	}

	task := &protocol.TaskAssignPayload{
		TaskID:         "task-aad-tamper-001",
		ScopeID:        "scope-001",
		PluginID:       "t1082",
		PayloadType:    "script",
		PayloadData:    []byte("id"),
		TimeoutSeconds: 10,
	}

	frame, err := protocol.BuildTaskAssignFrame(1, 42, task, sessionKey)
	if err != nil {
		t.Fatalf("BuildTaskAssignFrame failed: %v", err)
	}

	// 1. Legitimate DecryptFrame must succeed
	if _, err := protocol.DecryptFrame(frame, sessionKey); err != nil {
		t.Fatalf("legitimate frame decryption failed: %v", err)
	}

	// 2. Tampering with StreamID must fail Poly1305 MAC check
	frame.Header.StreamID ^= 0xFFFF
	if _, err := protocol.DecryptFrame(frame, sessionKey); err == nil {
		t.Error("expected authentication failure when StreamID is tampered, got nil")
	}
	frame.Header.StreamID ^= 0xFFFF // restore

	// 3. Tampering with SequenceNumber must fail Poly1305 MAC check
	frame.Header.SequenceNumber ^= 1
	if _, err := protocol.DecryptFrame(frame, sessionKey); err == nil {
		t.Error("expected authentication failure when SequenceNumber is tampered, got nil")
	}
	frame.Header.SequenceNumber ^= 1 // restore

	// 4. Tampering with FrameType must fail Poly1305 MAC check
	frame.Header.FrameType ^= 1
	if _, err := protocol.DecryptFrame(frame, sessionKey); err == nil {
		t.Error("expected authentication failure when FrameType is tampered, got nil")
	}
	frame.Header.FrameType ^= 1 // restore

	// 5. Tampering with Flags must fail Poly1305 MAC check
	frame.Header.Flags ^= protocol.FlagEmergencyAbort
	if _, err := protocol.DecryptFrame(frame, sessionKey); err == nil {
		t.Error("expected authentication failure when Flags are tampered, got nil")
	}
}

// TestEvents_EvidenceAttestationSignature verifies that ephemeral Ed25519 attestation signatures
// over evidence chunks are deterministically signed, verified, and rejected on any tampering.
func TestEvents_EvidenceAttestationSignature(t *testing.T) {
	pub, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair failed: %v", err)
	}

	taskID := "task-attest-001"
	chunkSeq := uint32(0)
	evidenceData := []byte("uname -a && id")
	artifactSHA := protocol.ComputeEvidenceChecksum(evidenceData)

	// 1. Sign evidence attestation
	sig, err := protocol.SignEvidenceAttestation(priv, taskID, chunkSeq, artifactSHA)
	if err != nil {
		t.Fatalf("SignEvidenceAttestation failed: %v", err)
	}
	if len(sig) != protocol.Ed25519SignatureSize {
		t.Fatalf("Signature size mismatch: got %d, want %d", len(sig), protocol.Ed25519SignatureSize)
	}

	// 2. Legitimate verification must succeed
	if !protocol.VerifyEvidenceAttestation(pub, sig, taskID, chunkSeq, artifactSHA) {
		t.Fatal("VerifyEvidenceAttestation failed for valid attestation")
	}

	// 3. Tampering with TaskID must fail
	if protocol.VerifyEvidenceAttestation(pub, sig, "task-attest-999", chunkSeq, artifactSHA) {
		t.Fatal("VerifyEvidenceAttestation must fail when TaskID is altered")
	}

	// 4. Tampering with ChunkSeq must fail
	if protocol.VerifyEvidenceAttestation(pub, sig, taskID, chunkSeq+1, artifactSHA) {
		t.Fatal("VerifyEvidenceAttestation must fail when ChunkSeq is altered")
	}

	// 5. Tampering with ArtifactSHA must fail
	corruptSHA := protocol.ComputeEvidenceChecksum([]byte("corrupt"))
	if protocol.VerifyEvidenceAttestation(pub, sig, taskID, chunkSeq, corruptSHA) {
		t.Fatal("VerifyEvidenceAttestation must fail when ArtifactSHA is altered")
	}

	// 6. Tampering with signature byte must fail
	corruptSig := make([]byte, len(sig))
	copy(corruptSig, sig)
	corruptSig[0] ^= 0xFF
	if protocol.VerifyEvidenceAttestation(pub, corruptSig, taskID, chunkSeq, artifactSHA) {
		t.Fatal("VerifyEvidenceAttestation must fail when signature is tampered")
	}

	// 7. Verify JSON roundtrip of EvidenceChunkPayload with attestation fields
	chunkPayload := &protocol.EvidenceChunkPayload{
		TaskID:               taskID,
		ChunkIndex:           chunkSeq,
		TotalChunks:          1,
		IsLastChunk:          true,
		SHA256Checksum:       artifactSHA,
		Data:                 evidenceData,
		AttestationPublicKey: pub,
		AttestationSignature: sig,
	}
	encoded, err := protocol.EncodeJSON(chunkPayload)
	if err != nil {
		t.Fatalf("EncodeJSON failed: %v", err)
	}
	decoded, err := protocol.DecodeJSON[protocol.EvidenceChunkPayload](encoded)
	if err != nil {
		t.Fatalf("DecodeJSON failed: %v", err)
	}
	if !bytes.Equal(decoded.AttestationPublicKey, pub) {
		t.Fatal("AttestationPublicKey mismatch after JSON roundtrip")
	}
	if !bytes.Equal(decoded.AttestationSignature, sig) {
		t.Fatal("AttestationSignature mismatch after JSON roundtrip")
	}
}

// TestEvents_ScopeRevokeAndAckSerialization verifies that FRAME_SCOPE_REVOKE (0x1F) and
// FRAME_SCOPE_REVOKE_ACK (0x1E) frames are properly built, encrypted, and decrypted.
func TestEvents_ScopeRevokeAndAckSerialization(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 44)
	}

	taskID := "task-revocation-test-01"
	scopeID := "scope-dc-prod"
	reason := "Emergency containment requested by SecOps"

	revokePayload := &protocol.ScopeRevokePayload{
		TaskID:    taskID,
		ScopeID:   scopeID,
		Reason:    reason,
		RevokedAt: 1729700000000,
	}

	// 1. Build & Decrypt Scope Revoke Frame (0x1F)
	frame, err := protocol.BuildScopeRevokeFrame(1, 100, revokePayload, sessionKey)
	if err != nil {
		t.Fatalf("BuildScopeRevokeFrame failed: %v", err)
	}
	if frame.Header.FrameType != protocol.FrameScopeRevoke {
		t.Fatalf("FrameType mismatch: got 0x%02X, want 0x%02X", frame.Header.FrameType, protocol.FrameScopeRevoke)
	}
	if (frame.Header.Flags & protocol.FlagEmergencyAbort) == 0 {
		t.Fatal("expected FlagEmergencyAbort to be set on scope revoke frame")
	}

	decrypted, err := protocol.DecryptFrame(frame, sessionKey)
	if err != nil {
		t.Fatalf("DecryptFrame failed: %v", err)
	}
	decodedRevoke, err := protocol.DecodeJSON[protocol.ScopeRevokePayload](decrypted)
	if err != nil {
		t.Fatalf("DecodeJSON failed: %v", err)
	}
	if decodedRevoke.TaskID != taskID || decodedRevoke.ScopeID != scopeID || decodedRevoke.Reason != reason {
		t.Fatalf("Decoded revoke payload mismatch: %+v", decodedRevoke)
	}

	// 2. Build & Decrypt Scope Revoke ACK Frame (0x1E)
	ackPayload := &protocol.ScopeRevokeAckPayload{
		TaskID:       taskID,
		Status:       "REVOKED",
		ResidualZero: true,
		Timestamp:    1729700001000,
	}
	ackFrame, err := protocol.BuildScopeRevokeAckFrame(1, 101, ackPayload, sessionKey)
	if err != nil {
		t.Fatalf("BuildScopeRevokeAckFrame failed: %v", err)
	}
	if ackFrame.Header.FrameType != protocol.FrameScopeRevokeAck {
		t.Fatalf("FrameType mismatch: got 0x%02X, want 0x%02X", ackFrame.Header.FrameType, protocol.FrameScopeRevokeAck)
	}

	decryptedAck, err := protocol.DecryptFrame(ackFrame, sessionKey)
	if err != nil {
		t.Fatalf("DecryptFrame failed: %v", err)
	}
	decodedAck, err := protocol.DecodeJSON[protocol.ScopeRevokeAckPayload](decryptedAck)
	if err != nil {
		t.Fatalf("DecodeJSON failed: %v", err)
	}
	if decodedAck.TaskID != taskID || decodedAck.Status != "REVOKED" || !decodedAck.ResidualZero {
		t.Fatalf("Decoded ack payload mismatch: %+v", decodedAck)
	}

	// 3. Validation errors
	if _, err := protocol.BuildScopeRevokeFrame(1, 1, nil, sessionKey); err == nil {
		t.Fatal("expected error on nil revoke payload, got nil")
	}
	if _, err := protocol.BuildScopeRevokeFrame(1, 1, &protocol.ScopeRevokePayload{}, sessionKey); err == nil {
		t.Fatal("expected error on empty TaskID, got nil")
	}
	if _, err := protocol.BuildScopeRevokeAckFrame(1, 1, nil, sessionKey); err == nil {
		t.Fatal("expected error on nil ack payload, got nil")
	}
	if _, err := protocol.BuildScopeRevokeAckFrame(1, 1, &protocol.ScopeRevokeAckPayload{}, sessionKey); err == nil {
		t.Fatal("expected error on empty TaskID, got nil")
	}
}

