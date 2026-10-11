package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// Magic is the 4-byte protocol identifier "RICO" (0x5249434F).
	Magic uint32 = 0x5249434F

	// Version is the current Wire Protocol version (v3).
	Version uint8 = 3

	// HeaderSize is the strictly enforced 32-byte header length.
	HeaderSize = 32

	// NonceSize is the RFC 8439 12-byte AEAD nonce length.
	NonceSize = 12

	// TagSize is the Poly1305 16-byte authentication tag length.
	TagSize = 16

	// MaxPayloadLength is the maximum allowed payload size (16 MB).
	MaxPayloadLength uint32 = 16 * 1024 * 1024
)

// Flags defining frame properties.
const (
	FlagCompressed     uint8 = 0x01
	FlagEncrypted      uint8 = 0x02
	FlagLastChunk      uint8 = 0x04
	FlagEmergencyAbort uint8 = 0x08
)

// FrameType identifies the frame operation code.
type FrameType uint8

const (
	FrameHandshakeInit      FrameType = 0x01
	FrameHandshakeResp      FrameType = 0x02
	FrameSessionEstablished FrameType = 0x03

	FrameTaskAssign FrameType = 0x10
	FrameTaskAck    FrameType = 0x11

	FrameEvidenceStream FrameType = 0x20
	FrameEvidenceAck    FrameType = 0x21

	FrameCleanupOrder FrameType = 0x30
	FrameCleanupAck   FrameType = 0x31

	FrameHeartbeat      FrameType = 0x40
	FrameHeartbeatAck   FrameType = 0x41
	FrameAbortEmergency FrameType = 0xFE
	FrameTerminate      FrameType = 0xFF
)

// Header represents the 32-byte binary frame header of Wire Protocol v3.
type Header struct {
	Magic          uint32
	Version        uint8
	FrameType      FrameType
	Flags          uint8
	Reserved       uint8
	StreamID       uint16
	Padding        uint16
	SequenceNumber uint32
	PayloadLength  uint32
	Nonce          [NonceSize]byte
}

var (
	ErrBufferTooSmall    = errors.New("buffer is smaller than 32-byte protocol header")
	ErrInvalidMagic      = errors.New("invalid protocol magic (expected 'RICO')")
	ErrUnsupportedVersion = errors.New("unsupported protocol version (expected v3)")
	ErrPayloadTooLarge   = errors.New("payload length exceeds maximum allowed limit (16 MB)")
)

// Encode serializes the Header into a 32-byte slice matching C struct frame_header_t layout.
func (h *Header) Encode() []byte {
	buf := make([]byte, HeaderSize)
	binary.BigEndian.PutUint32(buf[0:4], h.Magic)
	buf[4] = h.Version
	buf[5] = byte(h.FrameType)
	buf[6] = h.Flags
	buf[7] = h.Reserved
	binary.BigEndian.PutUint16(buf[8:10], h.StreamID)
	binary.BigEndian.PutUint16(buf[10:12], h.Padding)
	binary.BigEndian.PutUint32(buf[12:16], h.SequenceNumber)
	binary.BigEndian.PutUint32(buf[16:20], h.PayloadLength)
	copy(buf[20:32], h.Nonce[:])
	return buf
}

// DecodeHeader deserializes a 32-byte slice into a Header struct and validates integrity.
func DecodeHeader(data []byte) (*Header, error) {
	if len(data) < HeaderSize {
		return nil, ErrBufferTooSmall
	}

	magic := binary.BigEndian.Uint32(data[0:4])
	if magic != Magic {
		return nil, fmt.Errorf("%w: got 0x%08X", ErrInvalidMagic, magic)
	}

	version := data[4]
	if version != Version {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, version)
	}

	payloadLen := binary.BigEndian.Uint32(data[16:20])
	if payloadLen > MaxPayloadLength {
		return nil, fmt.Errorf("%w: %d bytes", ErrPayloadTooLarge, payloadLen)
	}

	h := &Header{
		Magic:          magic,
		Version:        version,
		FrameType:      FrameType(data[5]),
		Flags:          data[6],
		Reserved:       data[7],
		StreamID:       binary.BigEndian.Uint16(data[8:10]),
		Padding:        binary.BigEndian.Uint16(data[10:12]),
		SequenceNumber: binary.BigEndian.Uint32(data[12:16]),
		PayloadLength:  payloadLen,
	}
	copy(h.Nonce[:], data[20:32])

	return h, nil
}

// ConstructRFC8439Nonce builds a 12-byte nonce according to RFC 8439 & Wire Protocol v3 specs.
func ConstructRFC8439Nonce(streamID uint32, isRunner bool, packetCounter uint64) [NonceSize]byte {
	var nonce [NonceSize]byte

	streamField := streamID & 0x7FFFFFFF
	if isRunner {
		streamField |= 0x80000000
	}
	binary.BigEndian.PutUint32(nonce[0:4], streamField)
	binary.BigEndian.PutUint64(nonce[4:12], packetCounter)

	return nonce
}

// ReplayWindow implements RFC 6479 64-packet sliding window anti-replay protection.
type ReplayWindow struct {
	lastSeq      uint32
	windowBitmap uint64
	initialized  bool
}

// NewReplayWindow creates an uninitialized sliding replay window.
func NewReplayWindow() *ReplayWindow {
	return &ReplayWindow{}
}

// CheckAndUpdate verifies if seq is within acceptable window and not previously processed.
func (w *ReplayWindow) CheckAndUpdate(seq uint32) bool {
	if !w.initialized {
		w.lastSeq = seq
		w.windowBitmap = 1
		w.initialized = true
		return true
	}

	diff := int32(seq - w.lastSeq)
	if diff > 0 { // Newer packet ahead of current lastSeq
		if diff < 64 {
			w.windowBitmap = (w.windowBitmap << diff) | 1
		} else {
			w.windowBitmap = 1 // Reset bitmap on large forward jump
		}
		w.lastSeq = seq
		return true
	}

	// Packet is older or equal
	absDiff := uint32(-diff)
	if absDiff >= 64 {
		return false // Ancient packet outside window -> reject
	}

	if (w.windowBitmap & (1 << absDiff)) != 0 {
		return false // Already seen packet -> replay detected, reject
	}

	w.windowBitmap |= (1 << absDiff)
	return true // Valid out-of-order packet within window
}
