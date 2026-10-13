package protocol_test

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	"github.com/rric00/control-plane/pkg/protocol"
)

// TestStreamCodec_WriteAndReadPlainFrame, şifresiz bir çerçevenin akış üzerinden
// serileştirilip geri okunduğunda tüm alanlarının ve yükünün korunduğunu doğrular.
func TestStreamCodec_WriteAndReadPlainFrame(t *testing.T) {
	buf := new(bytes.Buffer)
	codec := protocol.NewStreamCodec(buf)

	payload := []byte("HANDSHAKE_INIT: client_ephemeral_pubkey_and_nonce")
	frame := protocol.NewPlainFrame(protocol.FrameHandshakeInit, 1, 100, payload, 0)

	if err := codec.WriteFrame(frame); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	readFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}

	if readFrame.Header.FrameType != protocol.FrameHandshakeInit {
		t.Errorf("FrameType mismatch: got %v, want %v", readFrame.Header.FrameType, protocol.FrameHandshakeInit)
	}
	if readFrame.Header.StreamID != 1 {
		t.Errorf("StreamID mismatch: got %d, want 1", readFrame.Header.StreamID)
	}
	if readFrame.Header.SequenceNumber != 100 {
		t.Errorf("SequenceNumber mismatch: got %d, want 100", readFrame.Header.SequenceNumber)
	}
	if !bytes.Equal(readFrame.Payload, payload) {
		t.Errorf("Payload mismatch: got %q, want %q", readFrame.Payload, payload)
	}
	if len(readFrame.Tag) != 0 {
		t.Errorf("Tag must be empty for plain frame, got %d bytes", len(readFrame.Tag))
	}
}

// TestStreamCodec_WriteAndReadEncryptedFrame, ChaCha20-Poly1305 ile şifrelenmiş ve 16-baytlık
// Poly1305 MAC etiketi içeren çerçevenin akışta kayıpsız iletildiğini doğrular.
func TestStreamCodec_WriteAndReadEncryptedFrame(t *testing.T) {
	buf := new(bytes.Buffer)
	codec := protocol.NewStreamCodec(buf)

	nonce := protocol.ConstructRFC8439Nonce(42, true, 5)
	ciphertext := []byte("ENCRYPTED_TASK_ASSIGNMENT_DATA_STREAM")
	tag := []byte("0123456789ABCDEF") // 16 baytlık etiket

	frame := protocol.NewEncryptedFrame(protocol.FrameTaskAssign, 42, 5, nonce, ciphertext, tag, protocol.FlagLastChunk)

	if err := codec.WriteFrame(frame); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	readFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}

	if (readFrame.Header.Flags & protocol.FlagEncrypted) == 0 {
		t.Errorf("FlagEncrypted must be set")
	}
	if (readFrame.Header.Flags & protocol.FlagLastChunk) == 0 {
		t.Errorf("FlagLastChunk must be preserved")
	}
	if readFrame.Header.Nonce != nonce {
		t.Errorf("Nonce mismatch")
	}
	if !bytes.Equal(readFrame.Payload, ciphertext) {
		t.Errorf("Ciphertext mismatch: got %q, want %q", readFrame.Payload, ciphertext)
	}
	if !bytes.Equal(readFrame.Tag, tag) {
		t.Errorf("Tag mismatch: got %x, want %x", readFrame.Tag, tag)
	}
}

// TestStreamCodec_PartialByteReads, TCP ağ parçalanmasını (MTU / Fragmentation) simüle etmek için
// verinin her seferinde yalnızca 1 bayt okunduğu senaryoda (iotest.OneByteReader) akışın
// çerçeveyi io.ReadFull güvencesiyle eksiksiz birleştirebildiğini kanıtlar.
func TestStreamCodec_PartialByteReads(t *testing.T) {
	rawBuf := new(bytes.Buffer)
	payload := []byte("Testing robust TCP streaming fragmentation resilience with single-byte reads.")
	tag := []byte("1234567890123456")
	nonce := protocol.ConstructRFC8439Nonce(7, false, 99)

	frame := protocol.NewEncryptedFrame(protocol.FrameEvidenceStream, 7, 99, nonce, payload, tag, 0)
	if err := protocol.WriteFrame(rawBuf, frame); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	// iotest.OneByteReader ile her Read çağrısında sadece 1 bayt dönmesini sağla
	fragmentedReader := iotest.OneByteReader(rawBuf)

	readFrame, err := protocol.ReadFrame(fragmentedReader)
	if err != nil {
		t.Fatalf("ReadFrame failed under 1-byte fragmentation: %v", err)
	}

	if !bytes.Equal(readFrame.Payload, payload) {
		t.Errorf("Payload mismatch under fragmentation: got %q, want %q", readFrame.Payload, payload)
	}
	if !bytes.Equal(readFrame.Tag, tag) {
		t.Errorf("Tag mismatch under fragmentation")
	}
}

// TestStreamCodec_CleanEOF, akış başlangıcında soket kapandığında io.EOF döndüğünü doğrular.
func TestStreamCodec_CleanEOF(t *testing.T) {
	emptyBuf := new(bytes.Buffer)
	_, err := protocol.ReadFrame(emptyBuf)
	if !errors.Is(err, io.EOF) {
		t.Errorf("Expected io.EOF on empty stream, got %v", err)
	}
}

// TestStreamCodec_UnexpectedEOF, akışın başlık, yük veya etiket ortasında kopması durumunda
// güvenli biçimde hata üretildiğini doğrular.
func TestStreamCodec_UnexpectedEOF(t *testing.T) {
	// 1. Başlık ortasında kopma (32 yerine 15 bayt)
	shortHeaderBuf := bytes.NewReader(make([]byte, 15))
	if _, err := protocol.ReadFrame(shortHeaderBuf); err == nil {
		t.Errorf("Expected error for truncated header, got nil")
	}

	// 2. Yük ortasında kopma
	payload := []byte("Long payload that will be cut prematurely")
	frame := protocol.NewPlainFrame(protocol.FrameHeartbeat, 1, 1, payload, 0)
	rawBuf := new(bytes.Buffer)
	_ = protocol.WriteFrame(rawBuf, frame)

	// Tampondan son 10 baytı kes
	truncatedData := rawBuf.Bytes()[:rawBuf.Len()-10]
	if _, err := protocol.ReadFrame(bytes.NewReader(truncatedData)); err == nil {
		t.Errorf("Expected error for truncated payload, got nil")
	}
}

// TestStreamCodec_SequentialMultipleFrames, ardışık birden fazla çerçevenin
// FIFO sırasında hiçbir bayt kayması olmadan okunduğunu doğrular.
func TestStreamCodec_SequentialMultipleFrames(t *testing.T) {
	pipeBuf := new(bytes.Buffer)
	codec := protocol.NewStreamCodec(pipeBuf)

	framesToSend := []*protocol.Frame{
		protocol.NewPlainFrame(protocol.FrameHandshakeInit, 1, 1, []byte("INIT"), 0),
		protocol.NewPlainFrame(protocol.FrameHandshakeResp, 1, 2, []byte("RESP"), 0),
		protocol.NewPlainFrame(protocol.FrameSessionEstablished, 1, 3, []byte("OK"), 0),
		protocol.NewPlainFrame(protocol.FrameTerminate, 1, 4, nil, 0),
	}

	for i, f := range framesToSend {
		if err := codec.WriteFrame(f); err != nil {
			t.Fatalf("Failed to write frame %d: %v", i, err)
		}
	}

	for i, expected := range framesToSend {
		received, err := codec.ReadFrame()
		if err != nil {
			t.Fatalf("Failed to read frame %d: %v", i, err)
		}
		if received.Header.FrameType != expected.Header.FrameType {
			t.Errorf("Frame %d type mismatch: got %v, want %v", i, received.Header.FrameType, expected.Header.FrameType)
		}
		if received.Header.SequenceNumber != expected.Header.SequenceNumber {
			t.Errorf("Frame %d seq mismatch: got %d, want %d", i, received.Header.SequenceNumber, expected.Header.SequenceNumber)
		}
		if !bytes.Equal(received.Payload, expected.Payload) {
			t.Errorf("Frame %d payload mismatch: got %q, want %q", i, received.Payload, expected.Payload)
		}
	}

	// Akış sonunda temiz EOF beklenir
	if _, err := codec.ReadFrame(); !errors.Is(err, io.EOF) {
		t.Errorf("Expected io.EOF after all frames, got %v", err)
	}
}

// TestStreamCodec_ValidationErrors, geçersiz çerçeve yapılarının yazım ve okuma
// anında fail-closed reddedildiğini test eder.
func TestStreamCodec_ValidationErrors(t *testing.T) {
	buf := new(bytes.Buffer)

	// 1. Nil Frame
	if err := protocol.WriteFrame(buf, nil); !errors.Is(err, protocol.ErrNilFrame) {
		t.Errorf("Expected ErrNilFrame, got %v", err)
	}

	// 2. Yük boyutu tutarsızlığı (Header.PayloadLength != len(Payload))
	badFrame := protocol.NewPlainFrame(protocol.FrameTaskAssign, 1, 1, []byte("DATA"), 0)
	badFrame.Header.PayloadLength = 100 // Gerçekte 4 bayt
	if err := protocol.WriteFrame(buf, badFrame); !errors.Is(err, protocol.ErrPayloadMismatch) {
		t.Errorf("Expected ErrPayloadMismatch, got %v", err)
	}

	// 3. Şifreli bayrağı varken eksik Tag
	badEncFrame := protocol.NewPlainFrame(protocol.FrameTaskAssign, 1, 1, []byte("DATA"), 0)
	badEncFrame.Header.Flags |= protocol.FlagEncrypted
	badEncFrame.Tag = []byte("short-tag") // 9 bayt (16 olmalı)
	if err := protocol.WriteFrame(buf, badEncFrame); !errors.Is(err, protocol.ErrTagRequired) {
		t.Errorf("Expected ErrTagRequired, got %v", err)
	}

	// 4. Şifresiz çerçevede gereksiz Tag
	badPlainFrame := protocol.NewPlainFrame(protocol.FrameTaskAssign, 1, 1, []byte("DATA"), 0)
	badPlainFrame.Tag = make([]byte, 16)
	if err := protocol.WriteFrame(buf, badPlainFrame); !errors.Is(err, protocol.ErrTagUnexpected) {
		t.Errorf("Expected ErrTagUnexpected, got %v", err)
	}
}

// TestStreamCodec_PayloadChunkingAndAssembly, büyük veri bloklarının parçalanması (chunking)
// ve hedefte tekrar birleştirilmesinin bütünlüğünü doğrular.
func TestStreamCodec_PayloadChunkingAndAssembly(t *testing.T) {
	originalData := make([]byte, 150*1024) // 150 KB
	for i := range originalData {
		originalData[i] = byte(i % 256)
	}

	chunkSize := 32 * 1024 // 32 KB parçalar
	chunks := protocol.SplitPayloadIntoChunks(originalData, chunkSize)

	// 150 KB / 32 KB = 5 parça (4x32KB + 1x22KB)
	if len(chunks) != 5 {
		t.Fatalf("Expected 5 chunks, got %d", len(chunks))
	}

	assembled := protocol.AssembleChunks(chunks)
	if !bytes.Equal(assembled, originalData) {
		t.Fatalf("Assembled chunks do not match original data")
	}
}
