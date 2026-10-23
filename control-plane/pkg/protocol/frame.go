package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

/* ============================================================================
 * WIRE PROTOCOL v3 SABİTLERİ (CONSTANTS)
 * ============================================================================ */

const (
	// Magic: Protokolün 4 baytlık imza değeridir (ASCII "RICO" -> 0x5249434F).
	// Ağ akışında çerçeve başlangıcını doğrulamak ve senkronizasyon için kullanılır.
	Magic uint32 = 0x5249434F

	// Version: Aktif ikili protokol sürüm numarasıdır (v3).
	Version uint8 = 3

	// HeaderSize: C struct frame_header_t yapısıyla bayt-bayt eşleşen kesin 32 baytlık başlık boyutu.
	HeaderSize = 32

	// NonceSize: RFC 8439 ChaCha20-Poly1305 AEAD şifrelemesi için 12 baytlık (96-bit) nonce uzunluğu.
	NonceSize = 12

	// TagSize: Poly1305 mesaj doğrulama kodu (MAC tag) için 16 baytlık (128-bit) etiket uzunluğu.
	TagSize = 16

	// MaxPayloadLength: Bellek taşmalarını önlemek için çerçeve başına izin verilen azami yük boyutu (16 MB).
	MaxPayloadLength uint32 = 16 * 1024 * 1024
)

/* ============================================================================
 * BAYRAKLAR (FLAGS)
 * ============================================================================ */

const (
	// FlagCompressed: Çerçeve yükünün sıkıştırılmış olduğunu belirtir (Bit 0).
	FlagCompressed uint8 = 0x01

	// FlagEncrypted: Çerçeve yükünün ChaCha20 ile şifrelenmiş olduğunu belirtir (Bit 1).
	FlagEncrypted uint8 = 0x02

	// FlagLastChunk: Çok parçalı kanıt/veri aktarımının son paketi olduğunu belirtir (Bit 2).
	FlagLastChunk uint8 = 0x04

	// FlagEmergencyAbort: Acil durum iptali ve derhal bellek sıfırlama emri bayrağıdır (Bit 3).
	FlagEmergencyAbort uint8 = 0x08
)

/* ============================================================================
 * ÇERÇEVE TİPLERİ (FRAME TYPES)
 * ============================================================================ */

// FrameType, çerçevenin icra edeceği operasyon kodunu (Opcode) temsil eder.
type FrameType uint8

const (
	// El Sıkışma & Oturum Başlatma
	FrameHandshakeInit      FrameType = 0x01 // Runner -> CP: Geçici açık anahtar gönderimi
	FrameHandshakeResp      FrameType = 0x02 // CP -> Runner: Sunucu açık anahtarı ve imza
	FrameSessionEstablished FrameType = 0x03 // Simetrik oturum anahtarı türetildi

	// Görev Dağıtımı & ACK
	FrameTaskAssign FrameType = 0x10 // CP -> Runner: İmzalı görev atama yükü
	FrameTaskAck    FrameType = 0x11 // Runner -> CP: Görev alındı ve kapsam onaylandı

	// Kapsam İptali (Scope Revocation)
	FrameScopeRevokeAck FrameType = 0x1E // Runner -> CP: Kapsam iptali onaylandı, süreç durduruldu
	FrameScopeRevoke    FrameType = 0x1F // CP -> Runner: Acil görev/kapsam iptal emri (In-Band Killswitch)

	// Kanıt & Telemetri Akışı
	FrameEvidenceStream FrameType = 0x20 // Runner -> CP: Toplanan kanıt akış parçası
	FrameEvidenceAck    FrameType = 0x21 // CP -> Runner: Kanıt parçası SHA-256 doğrulandı

	// Temizlik & Yok Olma Emri
	FrameCleanupOrder FrameType = 0x30 // CP -> Runner: Geri alma ve temizlik emri
	FrameCleanupAck   FrameType = 0x31 // Runner -> CP: Temizlik başarıyla tamamlandı

	// Canlılık & Güvenlik
	FrameHeartbeat      FrameType = 0x40 // Canlılık yoklaması
	FrameHeartbeatAck   FrameType = 0x41 // Canlılık yanıtı
	FrameAbortEmergency FrameType = 0xFE // Acil sonlandırma (Killswitch)
	FrameTerminate      FrameType = 0xFF // Bağlantıyı kapat ve süreci sonlandır
)

/* ============================================================================
 * BAŞLIK MODELİ (HEADER MODEL)
 * ============================================================================ */

// Header, Wire Protocol v3 paketinin 32-baytlık ikili başlık yapısını modeller.
// Bellek düzeni:
// [0..3]: Magic (4 bayt)
// [4]:    Version (1 bayt)
// [5]:    FrameType (1 bayt)
// [6]:    Flags (1 bayt)
// [7]:    Reserved (1 bayt)
// [8..9]: StreamID (2 bayt)
// [10..11]: Padding (2 bayt)
// [12..15]: SequenceNumber (4 bayt)
// [16..19]: PayloadLength (4 bayt)
// [20..31]: Nonce (12 bayt)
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
	ErrBufferTooSmall     = errors.New("buffer is smaller than 32-byte protocol header")
	ErrInvalidMagic       = errors.New("invalid protocol magic (expected 'RICO')")
	ErrUnsupportedVersion = errors.New("unsupported protocol version (expected v3)")
	ErrPayloadTooLarge    = errors.New("payload length exceeds maximum allowed limit (16 MB)")
)

// Encode, Header nesnesini ağ üzerinden iletilmek üzere 32-baytlık Big-Endian ikili diziye dönüştürür.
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

// AADSize: RFC 8439 ChaCha20-Poly1305 AEAD için 20-baytlık ikili başlık AAD uzunluğu.
const AADSize = 20

// SerializeFrameHeaderAAD, Header nesnesinin 20-baytlık ikili AAD (Additional Authenticated Data) tamponunu üretir.
//
// Düzen (20 Bayt):
// [0..3]:   Magic (4 bayt)
// [4]:      Version (1 bayt)
// [5]:      FrameType (1 bayt)
// [6]:      Flags (1 bayt)
// [7]:      Reserved (1 bayt)
// [8..9]:   StreamID (2 bayt)
// [10..11]: Padding (2 bayt)
// [12..15]: SequenceNumber (4 bayt)
// [16..19]: PayloadLength (4 bayt)
func SerializeFrameHeaderAAD(h *Header) []byte {
	if h == nil {
		return nil
	}
	buf := make([]byte, AADSize)
	binary.BigEndian.PutUint32(buf[0:4], h.Magic)
	buf[4] = h.Version
	buf[5] = byte(h.FrameType)
	buf[6] = h.Flags
	buf[7] = h.Reserved
	binary.BigEndian.PutUint16(buf[8:10], h.StreamID)
	binary.BigEndian.PutUint16(buf[10:12], h.Padding)
	binary.BigEndian.PutUint32(buf[12:16], h.SequenceNumber)
	binary.BigEndian.PutUint32(buf[16:20], h.PayloadLength)
	return buf
}

// SerializeAAD, Header nesnesinin 20-baytlık AAD tamponunu döndürür.
func (h *Header) SerializeAAD() []byte {
	return SerializeFrameHeaderAAD(h)
}

// DecodeHeader, ağdan okunan 32 baytlık ham veriyi Header yapısına ayrıştırır ve protokol kurallarını denetler.
func DecodeHeader(data []byte) (*Header, error) {
	if len(data) < HeaderSize {
		return nil, ErrBufferTooSmall
	}

	// 1. Sihirli Sayı (Magic) Doğrulaması
	magic := binary.BigEndian.Uint32(data[0:4])
	if magic != Magic {
		return nil, fmt.Errorf("%w: got 0x%08X", ErrInvalidMagic, magic)
	}

	// 2. Versiyon Doğrulaması
	version := data[4]
	if version != Version {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, version)
	}

	// 3. Yük Uzunluğu Sınır Denetimi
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

// ConstructRFC8439Nonce, RFC 8439 standardına uygun deterministik ve çakışmasız 12-baytlık AEAD nonce üretir.
//
// Matematiksel Güvenlik Garantisi:
// Bayt [0..3]: StreamID (alt 31-bit) + Gönderici Rol Biti (MSB: 0 = Control Plane, 1 = Runner).
// Bayt [4..11]: 64-bit monotonik artan sayaç (Big-Endian).
// Bu sayede aynı stream ID ve aynı sayaç değerinde dahi Control Plane ve Runner ASLA aynı nonce değerini üretemez.
func ConstructRFC8439Nonce(streamID uint32, isRunner bool, packetCounter uint64) [NonceSize]byte {
	var nonce [NonceSize]byte

	streamField := streamID & 0x7FFFFFFF
	if isRunner {
		streamField |= 0x80000000 // Runner rolü için MSB'yi 1 yap
	}
	binary.BigEndian.PutUint32(nonce[0:4], streamField)
	binary.BigEndian.PutUint64(nonce[4:12], packetCounter)

	return nonce
}

// ReplayWindow, RFC 6479 standardına dayalı 64-paketlik kayar pencereli tekrar saldırısı (anti-replay) koruyucusudur.
// Ağda geciken meşru paketlerin kabul edilmesini sağlarken, daha önce işlenmiş paketleri kesin olarak reddeder.
type ReplayWindow struct {
	lastSeq      uint32
	windowBitmap uint64
	initialized  bool
}

// NewReplayWindow, sıfırlanmış bir kayar pencere örneği oluşturur.
func NewReplayWindow() *ReplayWindow {
	return &ReplayWindow{}
}

// CheckAndUpdate, gelen sıra numarasının (seq) geçerli olup olmadığını doğrular ve pencereyi günceller.
func (w *ReplayWindow) CheckAndUpdate(seq uint32) bool {
	// İlk paket kabul edilir ve pencere başlatılır
	if !w.initialized {
		w.lastSeq = seq
		w.windowBitmap = 1
		w.initialized = true
		return true
	}

	// Modülo 2^32 kayar pencere mantığı (RFC 1982 / RFC 4303)
	// seq - w.lastSeq sıfır değilse ve 0x80000000'den küçükse, ileri yönde yeni bir pakettir.
	diff := seq - w.lastSeq
	if diff != 0 && diff < 0x80000000 {
		if diff < 64 {
			w.windowBitmap = (w.windowBitmap << diff) | 1
		} else {
			w.windowBitmap = 1
		}
		w.lastSeq = seq
		return true
	}

	// Paket mevcut en yüksek sıradan daha eski veya eşit (w.lastSeq - seq)
	behindDiff := w.lastSeq - seq
	if behindDiff >= 64 {
		return false // 64 paket gerisinde kalmış çok eski paket -> REDDET
	}

	// Paket daha önce işlenmiş mi bit haritasından kontrol et
	if (w.windowBitmap & (uint64(1) << behindDiff)) != 0 {
		return false // Tekrar saldırısı (Replay Attack) -> REDDET
	}

	// Pencere sınırları içinde gecikmeli gelen meşru paket -> Biti işaretle ve KABUL ET
	w.windowBitmap |= (uint64(1) << behindDiff)
	return true
}
