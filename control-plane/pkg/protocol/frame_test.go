package protocol_test

import (
	"bytes"
	"testing"

	"github.com/rric00/control-plane/pkg/protocol"
)

func TestHeader_EncodeDecode(t *testing.T) {
	orig := &protocol.Header{
		Magic:          protocol.Magic,
		Version:        protocol.Version,
		FrameType:      protocol.FrameTaskAssign,
		Flags:          protocol.FlagEncrypted | protocol.FlagLastChunk,
		Reserved:       0,
		StreamID:       42,
		Padding:        0,
		SequenceNumber: 1337,
		PayloadLength:  1024,
		Nonce:          protocol.ConstructRFC8439Nonce(42, false, 1337),
	}

	encoded := orig.Encode()
	if len(encoded) != protocol.HeaderSize {
		t.Fatalf("Encoded size mismatch: got %d, want %d", len(encoded), protocol.HeaderSize)
	}

	decoded, err := protocol.DecodeHeader(encoded)
	if err != nil {
		t.Fatalf("Failed to decode header: %v", err)
	}

	if decoded.Magic != orig.Magic {
		t.Errorf("Magic mismatch: got 0x%X, want 0x%X", decoded.Magic, orig.Magic)
	}
	if decoded.Version != orig.Version {
		t.Errorf("Version mismatch: got %d, want %d", decoded.Version, orig.Version)
	}
	if decoded.FrameType != orig.FrameType {
		t.Errorf("FrameType mismatch: got %d, want %d", decoded.FrameType, orig.FrameType)
	}
	if decoded.Flags != orig.Flags {
		t.Errorf("Flags mismatch: got %d, want %d", decoded.Flags, orig.Flags)
	}
	if decoded.StreamID != orig.StreamID {
		t.Errorf("StreamID mismatch: got %d, want %d", decoded.StreamID, orig.StreamID)
	}
	if decoded.SequenceNumber != orig.SequenceNumber {
		t.Errorf("SequenceNumber mismatch: got %d, want %d", decoded.SequenceNumber, orig.SequenceNumber)
	}
	if decoded.PayloadLength != orig.PayloadLength {
		t.Errorf("PayloadLength mismatch: got %d, want %d", decoded.PayloadLength, orig.PayloadLength)
	}
	if !bytes.Equal(decoded.Nonce[:], orig.Nonce[:]) {
		t.Errorf("Nonce mismatch: got %x, want %x", decoded.Nonce, orig.Nonce)
	}
}

func TestHeader_ValidationErrors(t *testing.T) {
	// 1. Buffer too short
	shortBuf := make([]byte, 16)
	if _, err := protocol.DecodeHeader(shortBuf); err != protocol.ErrBufferTooSmall {
		t.Errorf("Expected ErrBufferTooSmall, got %v", err)
	}

	// 2. Invalid magic
	badMagicBuf := (&protocol.Header{
		Magic:   0xDEADBEEF,
		Version: protocol.Version,
	}).Encode()
	badMagicBuf[0] = 0xDE // Corrupt magic
	if _, err := protocol.DecodeHeader(badMagicBuf); err == nil {
		t.Errorf("Expected error for corrupt magic, got nil")
	}

	// 3. Unsupported version
	badVerBuf := (&protocol.Header{
		Magic:   protocol.Magic,
		Version: 99,
	}).Encode()
	badVerBuf[4] = 99
	if _, err := protocol.DecodeHeader(badVerBuf); err == nil {
		t.Errorf("Expected error for bad version, got nil")
	}
}

func TestConstructRFC8439Nonce(t *testing.T) {
	nonceCP := protocol.ConstructRFC8439Nonce(1, false, 42)
	nonceRunner := protocol.ConstructRFC8439Nonce(1, true, 42)

	// Control Plane MSB must be 0
	if (nonceCP[0] & 0x80) != 0 {
		t.Errorf("Control plane nonce MSB should be 0")
	}

	// Runner MSB must be 1
	if (nonceRunner[0] & 0x80) == 0 {
		t.Errorf("Runner nonce MSB should be 1")
	}

	// Nonces must be strictly different
	if bytes.Equal(nonceCP[:], nonceRunner[:]) {
		t.Errorf("CP and Runner nonces must never collide")
	}
}

func TestReplayWindow(t *testing.T) {
	w := protocol.NewReplayWindow()

	// Normal sequential packets
	if !w.CheckAndUpdate(10) {
		t.Errorf("Seq 10 should be accepted")
	}
	if !w.CheckAndUpdate(11) {
		t.Errorf("Seq 11 should be accepted")
	}
	if !w.CheckAndUpdate(12) {
		t.Errorf("Seq 12 should be accepted")
	}

	// Replay exact packet 11 -> must drop
	if w.CheckAndUpdate(11) {
		t.Errorf("Replayed seq 11 should be rejected")
	}

	// Out of order within window: seq 9
	if !w.CheckAndUpdate(9) {
		t.Errorf("Seq 9 within window should be accepted")
	}
	// Replay seq 9 -> must drop
	if w.CheckAndUpdate(9) {
		t.Errorf("Replayed seq 9 should be rejected")
	}

	// Ancient packet: seq 100 followed by seq 10 (diff 90 >= 64) -> must drop
	if !w.CheckAndUpdate(100) {
		t.Errorf("Seq 100 should be accepted")
	}
	if w.CheckAndUpdate(10) {
		t.Errorf("Ancient seq 10 (diff 90 >= 64) should be rejected")
	}
}
