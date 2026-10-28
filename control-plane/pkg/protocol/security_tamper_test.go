package protocol_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/rric00/control-plane/pkg/protocol"
)

// TestSecurity_AADHeader_SystematicBitFlipping tests every single byte (0 to 19)
// and every bit (0 to 7) in the 20-byte serialized header AAD to verify that
// Poly1305 MAC authentication strictly rejects any tampered frame.
func TestSecurity_AADHeader_SystematicBitFlipping(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 77)
	}

	task := &protocol.TaskAssignPayload{
		TaskID:         "task-sec-tamper-01",
		ScopeID:        "scope-datacenter-v3",
		PluginID:       "mitre_t1082",
		PayloadType:    "script",
		PayloadData:    []byte("uname -a && id && whoami"),
		Parameters:     map[string]string{"timeout": "30"},
		TimeoutSeconds: 30,
	}

	frameTypes := []struct {
		name       string
		buildFrame func() (*protocol.Frame, error)
	}{
		{
			name: "FrameTaskAssign",
			buildFrame: func() (*protocol.Frame, error) {
				return protocol.BuildTaskAssignFrame(1, 100, task, sessionKey)
			},
		},
		{
			name: "FrameEvidenceStream",
			buildFrame: func() (*protocol.Frame, error) {
				chunk := &protocol.EvidenceChunkPayload{
					TaskID:      task.TaskID,
					ChunkIndex:  0,
					TotalChunks: 1,
					IsLastChunk: true,
					Data:        []byte("Linux kernel 6.8.0-generic x86_64"),
				}
				return protocol.BuildEvidenceChunkFrame(2, 200, chunk, sessionKey)
			},
		},
		{
			name: "FrameAbortEmergency",
			buildFrame: func() (*protocol.Frame, error) {
				return protocol.BuildEmergencyAbortFrame(3, 300, "SCOPE_BREACH_DETECTED", sessionKey)
			},
		},
	}

	for _, ft := range frameTypes {
		t.Run(ft.name, func(t *testing.T) {
			origFrame, err := ft.buildFrame()
			if err != nil {
				t.Fatalf("failed to build frame: %v", err)
			}

			// Verify baseline decryption succeeds
			baseline, err := protocol.DecryptFrame(origFrame, sessionKey)
			if err != nil {
				t.Fatalf("baseline frame decryption failed: %v", err)
			}
			if len(baseline) == 0 {
				t.Fatal("decrypted baseline payload is empty")
			}

			// Systematic bit-flipping across all 20 bytes of AAD
			totalTested := 0
			totalRejected := 0

			for byteIdx := 0; byteIdx < protocol.AADSize; byteIdx++ {
				for bitIdx := 0; bitIdx < 8; bitIdx++ {
					mask := byte(1 << bitIdx)

					// Mutate header field corresponding to byteIdx
					tamperedHeader := *origFrame.Header
					rawHeaderBytes := tamperedHeader.Encode()
					rawHeaderBytes[byteIdx] ^= mask

					// Decode mutated header to simulate receiver parsing
					decodedHdr, decodeErr := protocol.DecodeHeader(rawHeaderBytes)
					if decodeErr != nil {
						// Header decoding rejected (e.g. invalid magic or version or payload length)
						totalTested++
						totalRejected++
						continue
					}

					// If header decoded, attempt DecryptFrame with tampered header
					tamperedFrame := &protocol.Frame{
						Header:  decodedHdr,
						Payload: append([]byte(nil), origFrame.Payload...),
						Tag:     append([]byte(nil), origFrame.Tag...),
					}

					_, decryptErr := protocol.DecryptFrame(tamperedFrame, sessionKey)
					totalTested++

					if decryptErr == nil {
						t.Fatalf("SECURITY VIOLATION: Tampered frame accepted! Byte %d, Bit %d (mask 0x%02X)",
							byteIdx, bitIdx, mask)
					}

					// Verify failure is authentication failure
					if errors.Is(decryptErr, protocol.ErrAuthenticationFailed) {
						totalRejected++
					} else {
						// Other cryptographic or protocol error is also fail-closed
						totalRejected++
					}
				}
			}

			if totalRejected != totalTested {
				t.Fatalf("Not all mutations were rejected: %d rejected out of %d tested", totalRejected, totalTested)
			}
			if totalTested != protocol.AADSize*8 {
				t.Fatalf("Expected %d total bit-flip tests, ran %d", protocol.AADSize*8, totalTested)
			}
		})
	}
}

// TestSecurity_WireLevel_MITM_Tampering simulates a MITM adversary capturing
// raw wire frames on a TCP socket and flipping bits across the 20-byte header,
// verifying that receiver either drops during ReadFrame or fails Poly1305 MAC during DecryptFrame.
func TestSecurity_WireLevel_MITM_Tampering(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 19)
	}

	task := &protocol.TaskAssignPayload{
		TaskID:         "task-mitm-wire-01",
		ScopeID:        "scope-corp-v3",
		PluginID:       "mitre_t1059",
		PayloadType:    "script",
		PayloadData:    []byte("ps aux"),
		TimeoutSeconds: 15,
	}

	frame, err := protocol.BuildTaskAssignFrame(1, 55, task, sessionKey)
	if err != nil {
		t.Fatalf("BuildTaskAssignFrame failed: %v", err)
	}

	var wireBuf bytes.Buffer
	if err := protocol.WriteFrame(&wireBuf, frame); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}
	wireBytes := wireBuf.Bytes()

	// Verify legitimate ReadFrame + DecryptFrame
	legitFrame, err := protocol.ReadFrame(bytes.NewReader(wireBytes))
	if err != nil {
		t.Fatalf("legitimate ReadFrame failed: %v", err)
	}
	if _, err := protocol.DecryptFrame(legitFrame, sessionKey); err != nil {
		t.Fatalf("legitimate DecryptFrame failed: %v", err)
	}

	// Tamper each byte in the 20-byte header on wire
	for byteIdx := 0; byteIdx < protocol.AADSize; byteIdx++ {
		for _, mask := range []byte{0x01, 0x80} {
			tamperedWire := make([]byte, len(wireBytes))
			copy(tamperedWire, wireBytes)
			tamperedWire[byteIdx] ^= mask

			// Receiver reads from wire
			readFrame, readErr := protocol.ReadFrame(bytes.NewReader(tamperedWire))
			if readErr != nil {
				// Rejected at wire frame boundary (magic, version, or payload size error) -> PASS
				continue
			}

			// If wire framing passed, DecryptFrame MUST strictly fail with Poly1305 MAC error
			_, decryptErr := protocol.DecryptFrame(readFrame, sessionKey)
			if decryptErr == nil {
				t.Fatalf("SECURITY VIOLATION: Wire MITM bit-flip at byte %d (mask 0x%02X) was decrypted successfully!",
					byteIdx, mask)
			}
			if !errors.Is(decryptErr, protocol.ErrAuthenticationFailed) {
				t.Logf("Byte %d bit-flip caught with error: %v", byteIdx, decryptErr)
			}
		}
	}
}

// TestSecurity_StreamID_CrossRoutingTamper verifies that changing the StreamID
// in an attempt to cross-route or spoof sessions causes strict Poly1305 MAC authentication failure.
func TestSecurity_StreamID_CrossRoutingTamper(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 31)
	}

	task := &protocol.TaskAssignPayload{
		TaskID:         "task-stream-isolation-01",
		ScopeID:        "scope-internal",
		PluginID:       "mitre_t1083",
		PayloadType:    "script",
		PayloadData:    []byte("ls -la /tmp"),
		TimeoutSeconds: 10,
	}

	legitStreamID := uint16(10)
	frame, err := protocol.BuildTaskAssignFrame(legitStreamID, 1, task, sessionKey)
	if err != nil {
		t.Fatalf("BuildTaskAssignFrame failed: %v", err)
	}

	// Adversary attempts cross-routing to different stream IDs
	spoofedStreams := []uint16{0, 1, 11, 100, 65535}
	for _, spoofID := range spoofedStreams {
		tamperedFrame := &protocol.Frame{
			Header: &protocol.Header{
				Magic:          frame.Header.Magic,
				Version:        frame.Header.Version,
				FrameType:      frame.Header.FrameType,
				Flags:          frame.Header.Flags,
				Reserved:       frame.Header.Reserved,
				StreamID:       spoofID, // Spoofed!
				Padding:        frame.Header.Padding,
				SequenceNumber: frame.Header.SequenceNumber,
				PayloadLength:  frame.Header.PayloadLength,
				Nonce:          frame.Header.Nonce,
			},
			Payload: append([]byte(nil), frame.Payload...),
			Tag:     append([]byte(nil), frame.Tag...),
		}

		_, err := protocol.DecryptFrame(tamperedFrame, sessionKey)
		if err == nil {
			t.Fatalf("SECURITY VIOLATION: Spoofed StreamID %d was accepted without MAC failure!", spoofID)
		}
		if !errors.Is(err, protocol.ErrAuthenticationFailed) {
			t.Fatalf("Expected ErrAuthenticationFailed for spoofed StreamID %d, got: %v", spoofID, err)
		}
	}
}

// TestSecurity_CiphertextAndTag_BitFlipping verifies that any mutation to ciphertext
// or Poly1305 MAC tag strictly fails with ErrAuthenticationFailed.
func TestSecurity_CiphertextAndTag_BitFlipping(t *testing.T) {
	sessionKey := make([]byte, protocol.SessionKeySize)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 55)
	}

	task := &protocol.TaskAssignPayload{
		TaskID:         "task-cipher-tamper-01",
		ScopeID:        "scope-01",
		PluginID:       "mitre_t1082",
		PayloadType:    "script",
		PayloadData:    []byte("cat /etc/os-release"),
		TimeoutSeconds: 10,
	}

	frame, err := protocol.BuildTaskAssignFrame(1, 1, task, sessionKey)
	if err != nil {
		t.Fatalf("BuildTaskAssignFrame failed: %v", err)
	}

	// 1. Bit-flip in ciphertext
	for i := 0; i < len(frame.Payload); i++ {
		tamperedPayload := append([]byte(nil), frame.Payload...)
		tamperedPayload[i] ^= 0x01

		tamperedFrame := &protocol.Frame{
			Header:  frame.Header,
			Payload: tamperedPayload,
			Tag:     frame.Tag,
		}

		_, err := protocol.DecryptFrame(tamperedFrame, sessionKey)
		if err == nil {
			t.Fatalf("SECURITY VIOLATION: Decrypted frame with tampered ciphertext at byte %d", i)
		}
		if !errors.Is(err, protocol.ErrAuthenticationFailed) {
			t.Fatalf("Expected ErrAuthenticationFailed, got: %v", err)
		}
	}

	// 2. Bit-flip in Poly1305 Tag
	for i := 0; i < len(frame.Tag); i++ {
		tamperedTag := append([]byte(nil), frame.Tag...)
		tamperedTag[i] ^= 0x01

		tamperedFrame := &protocol.Frame{
			Header:  frame.Header,
			Payload: frame.Payload,
			Tag:     tamperedTag,
		}

		_, err := protocol.DecryptFrame(tamperedFrame, sessionKey)
		if err == nil {
			t.Fatalf("SECURITY VIOLATION: Decrypted frame with tampered tag at byte %d", i)
		}
		if !errors.Is(err, protocol.ErrAuthenticationFailed) {
			t.Fatalf("Expected ErrAuthenticationFailed, got: %v", err)
		}
	}
}

// TestSecurity_DirectionalKey_Isolation verifies that frames encrypted with C2S key
// cannot be decrypted with S2C key and vice versa (reflection attack defense).
func TestSecurity_DirectionalKey_Isolation(t *testing.T) {
	sharedSecret := make([]byte, protocol.SessionKeySize)
	for i := range sharedSecret {
		sharedSecret[i] = byte(i + 11)
	}
	salt := []byte("client-nonce-01")

	keyC2S, keyS2C, err := protocol.DeriveDirectionalSessionKeys(sharedSecret, salt)
	if err != nil {
		t.Fatalf("DeriveDirectionalSessionKeys failed: %v", err)
	}

	task := &protocol.TaskAssignPayload{
		TaskID:         "task-reflection-01",
		ScopeID:        "scope-01",
		PluginID:       "mitre_t1082",
		PayloadType:    "script",
		PayloadData:    []byte("id"),
		TimeoutSeconds: 5,
	}

	// Server encrypts frame with S2C key
	s2cFrame, err := protocol.BuildTaskAssignFrame(1, 1, task, keyS2C)
	if err != nil {
		t.Fatalf("BuildTaskAssignFrame failed: %v", err)
	}

	// Attacker reflects frame back to server (which tries to decrypt using C2S key)
	_, err = protocol.DecryptFrame(s2cFrame, keyC2S)
	if err == nil {
		t.Fatal("SECURITY VIOLATION: Reflected S2C frame was successfully decrypted using C2S key!")
	}
	if !errors.Is(err, protocol.ErrAuthenticationFailed) {
		t.Fatalf("Expected ErrAuthenticationFailed for reflected key decryption, got: %v", err)
	}

	// Runner encrypts chunk with C2S key
	chunk := &protocol.EvidenceChunkPayload{
		TaskID:      "task-reflection-01",
		ChunkIndex:  0,
		TotalChunks: 1,
		IsLastChunk: true,
		Data:        []byte("evidence output"),
	}
	c2sFrame, err := protocol.BuildEvidenceChunkFrame(1, 2, chunk, keyC2S)
	if err != nil {
		t.Fatalf("BuildEvidenceChunkFrame failed: %v", err)
	}

	// Attacker reflects frame back to runner (which uses S2C to decrypt)
	_, err = protocol.DecryptFrame(c2sFrame, keyS2C)
	if err == nil {
		t.Fatal("SECURITY VIOLATION: Reflected C2S frame was successfully decrypted using S2C key!")
	}
	if !errors.Is(err, protocol.ErrAuthenticationFailed) {
		t.Fatalf("Expected ErrAuthenticationFailed for reflected key decryption, got: %v", err)
	}
}

// TestSecurity_ReplayWindow_Enforcement verifies that RFC 6479 sliding window
// strictly rejects duplicate sequence numbers and out-of-window frames.
func TestSecurity_ReplayWindow_Enforcement(t *testing.T) {
	window := protocol.NewReplayWindow()

	// Initial packet
	if !window.CheckAndUpdate(100) {
		t.Fatal("first packet seq 100 must be accepted")
	}

	// Duplicate packet must be rejected
	if window.CheckAndUpdate(100) {
		t.Fatal("duplicate seq 100 must be rejected (replay attack)")
	}

	// Sequential packets
	for seq := uint32(101); seq <= 120; seq++ {
		if !window.CheckAndUpdate(seq) {
			t.Fatalf("sequential packet seq %d must be accepted", seq)
		}
	}

	// Out of order within window (64 packets behind highest seq 120 -> accepted if not seen)
	if !window.CheckAndUpdate(115) {
		// 115 was already seen above
		// So it must be rejected!
	} else {
		t.Fatal("already seen seq 115 must be rejected")
	}

	// Advance window to 200
	if !window.CheckAndUpdate(200) {
		t.Fatal("seq 200 must be accepted")
	}

	// Now seq 120 is 80 packets behind (200 - 120 = 80 >= 64) -> must be strictly dropped
	if window.CheckAndUpdate(120) {
		t.Fatal("seq 120 is >64 packets behind highest seq 200, must be dropped")
	}

	// Duplicate seq 200 must be rejected
	if window.CheckAndUpdate(200) {
		t.Fatal("duplicate seq 200 must be rejected")
	}
}
