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

