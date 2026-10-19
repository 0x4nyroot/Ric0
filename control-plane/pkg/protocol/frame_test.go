package protocol_test

import (
	"bytes"
	"testing"

	"github.com/rric00/control-plane/pkg/protocol"
)

// TestHeader_EncodeDecode, 32-baytlık protokol başlığının Big-Endian formatında
// serileştirilip geri çözüldüğünde tüm alanlarının eksiksiz korunduğunu doğrular.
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

	// Alan doğrulamaları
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

// TestHeader_SerializeAAD verifies 20-byte binary frame header AAD serialization.
func TestHeader_SerializeAAD(t *testing.T) {
	hdr := &protocol.Header{
		Magic:          protocol.Magic,
		Version:        protocol.Version,
		FrameType:      protocol.FrameTaskAssign,
		Flags:          protocol.FlagEncrypted,
		Reserved:       0,
		StreamID:       10,
		Padding:        0,
		SequenceNumber: 500,
		PayloadLength:  256,
		Nonce:          protocol.ConstructRFC8439Nonce(10, false, 500),
	}

	aad := protocol.SerializeFrameHeaderAAD(hdr)
	if len(aad) != protocol.AADSize {
		t.Fatalf("expected AAD length %d, got %d", protocol.AADSize, len(aad))
	}

	encoded := hdr.Encode()
	if !bytes.Equal(aad, encoded[:protocol.AADSize]) {
		t.Fatalf("expected AAD to exactly match first %d bytes of encoded header", protocol.AADSize)
	}

	if !bytes.Equal(aad, hdr.SerializeAAD()) {
		t.Fatalf("expected method SerializeAAD() to match function SerializeFrameHeaderAAD()")
	}

	if protocol.SerializeFrameHeaderAAD(nil) != nil {
		t.Fatal("expected nil for nil header AAD serialization")
	}
}

// TestHeader_ValidationErrors, bozuk sihirli sayı, geçersiz sürüm veya
// yetersiz bayt içeren paketlerin fail-closed prensibiyle reddedildiğini doğrular.
func TestHeader_ValidationErrors(t *testing.T) {
	// 1. Çok kısa tampon denetimi
	shortBuf := make([]byte, 16)
	if _, err := protocol.DecodeHeader(shortBuf); err != protocol.ErrBufferTooSmall {
		t.Errorf("Expected ErrBufferTooSmall, got %v", err)
	}

	// 2. Bozuk sihirli sayı (Magic) denetimi
	badMagicBuf := (&protocol.Header{
		Magic:   0xDEADBEEF,
		Version: protocol.Version,
	}).Encode()
	badMagicBuf[0] = 0xDE // Magic tahrif edildi
	if _, err := protocol.DecodeHeader(badMagicBuf); err == nil {
		t.Errorf("Expected error for corrupt magic, got nil")
	}

	// 3. Desteklenmeyen sürüm (Version != 3) denetimi
	badVerBuf := (&protocol.Header{
		Magic:   protocol.Magic,
		Version: 99,
	}).Encode()
	badVerBuf[4] = 99
	if _, err := protocol.DecodeHeader(badVerBuf); err == nil {
		t.Errorf("Expected error for bad version, got nil")
	}
}

// TestConstructRFC8439Nonce, Control Plane ve Runner için üretilen AEAD nonce değerlerinin
// rol biti sayesinde hiçbir koşulda çakışmayacağını (zero collision) matematiksel olarak doğrular.
func TestConstructRFC8439Nonce(t *testing.T) {
	nonceCP := protocol.ConstructRFC8439Nonce(1, false, 42)
	nonceRunner := protocol.ConstructRFC8439Nonce(1, true, 42)

	// Control Plane rolünde en yüksek anlamlı bit (MSB) 0 olmalıdır
	if (nonceCP[0] & 0x80) != 0 {
		t.Errorf("Control plane nonce MSB should be 0")
	}

	// Runner rolünde en yüksek anlamlı bit (MSB) 1 olmalıdır
	if (nonceRunner[0] & 0x80) == 0 {
		t.Errorf("Runner nonce MSB should be 1")
	}

	// Aynı stream ID ve counter'da dahi CP ve Runner nonceları farklı olmalıdır
	if bytes.Equal(nonceCP[:], nonceRunner[:]) {
		t.Errorf("CP and Runner nonces must never collide")
	}
}

// TestReplayWindow, 64-paketlik kayar pencereli anti-replay koruyucusunun:
// - Sıralı paketleri kabul ettiğini,
// - Birebir aynı paket tekrarını (replay attack) reddettiğini,
// - Pencere sınırları içindeki gecikmeli paketleri kabul ettiğini,
// - Pencere dışına düşmüş çok eski paketleri reddettiğini doğrular.
func TestReplayWindow(t *testing.T) {
	w := protocol.NewReplayWindow()

	// 1. Sıralı meşru paketler
	if !w.CheckAndUpdate(10) {
		t.Errorf("Seq 10 should be accepted")
	}
	if !w.CheckAndUpdate(11) {
		t.Errorf("Seq 11 should be accepted")
	}
	if !w.CheckAndUpdate(12) {
		t.Errorf("Seq 12 should be accepted")
	}

	// 2. Paket 11 tekrar gönderildi (Replay Saldırısı) -> REDDEDİLMELİ
	if w.CheckAndUpdate(11) {
		t.Errorf("Replayed seq 11 should be rejected")
	}

	// 3. Pencere içi gecikmiş paket: sıra 9 (Kabul edilmeli)
	if !w.CheckAndUpdate(9) {
		t.Errorf("Seq 9 within window should be accepted")
	}
	// Sıra 9 tekrar denendiğinde -> REDDEDİLMELİ
	if w.CheckAndUpdate(9) {
		t.Errorf("Replayed seq 9 should be rejected")
	}

	// 4. Büyük sıçrama ve çok eski paket reddi
	// Sıra 100 kabul edilmeli, ardından gelen sıra 10 (fark 90 >= 64) çok eski olduğundan REDDEDİLMELİ
	if !w.CheckAndUpdate(100) {
		t.Errorf("Seq 100 should be accepted")
	}
	if w.CheckAndUpdate(10) {
		t.Errorf("Ancient seq 10 (diff 90 >= 64) should be rejected")
	}
}
