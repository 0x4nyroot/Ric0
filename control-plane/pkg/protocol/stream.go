package protocol

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

/* ============================================================================
 * AKIŞ ÇERÇEVELEME HATALARI (STREAMING ERRORS)
 * ============================================================================ */

var (
	// ErrNilFrame, nil referanslı çerçeve yazılmaya çalışıldığında döndürülür.
	ErrNilFrame = errors.New("stream: frame cannot be nil")

	// ErrPayloadMismatch, Header.PayloadLength ile gerçek yük uzunluğu uyuşmadığında döndürülür.
	ErrPayloadMismatch = errors.New("stream: header payload length does not match actual payload byte count")

	// ErrTagRequired, FlagEncrypted bayrağı set edilmişken 16-baytlık Poly1305 etiketi eksikse döndürülür.
	ErrTagRequired = errors.New("stream: encrypted frame requires a valid 16-byte AEAD tag")

	// ErrTagUnexpected, FlagEncrypted bayrağı yokken etiket sağlandığında döndürülür.
	ErrTagUnexpected = errors.New("stream: unexpected AEAD tag present on unencrypted frame")
)

/* ============================================================================
 * ÇERÇEVE VERİ YAPISI (FRAME DATA STRUCTURE)
 * ============================================================================ */

// Frame, ikili protokolün ağ üzerindeki tam paketini (Header + Payload + Opsiyonel AEAD Tag) modeller.
type Frame struct {
	Header  *Header
	Payload []byte // Şifreli (veya düz) yük verisi
	Tag     []byte // Poly1305 MAC etiketi (Yalnızca FlagEncrypted durumunda 16 bayt)
}

// NewPlainFrame, şifresiz ham çerçeve nesnesi oluşturur.
func NewPlainFrame(frameType FrameType, streamID uint16, seq uint32, payload []byte, flags uint8) *Frame {
	flags &^= FlagEncrypted // Şifreli bayrağını temizle
	// #nosec G115 - bounded payload length
	payloadLen := uint32(len(payload))
	return &Frame{
		Header: &Header{
			Magic:          Magic,
			Version:        Version,
			FrameType:      frameType,
			Flags:          flags,
			Reserved:       0,
			StreamID:       streamID,
			Padding:        0,
			SequenceNumber: seq,
			PayloadLength:  payloadLen,
			Nonce:          [NonceSize]byte{},
		},
		Payload: payload,
		Tag:     nil,
	}
}

// NewEncryptedFrame, ChaCha20-Poly1305 ile zırhlanmış şifreli çerçeve nesnesi oluşturur.
func NewEncryptedFrame(frameType FrameType, streamID uint16, seq uint32, nonce [NonceSize]byte, ciphertext, tag []byte, flags uint8) *Frame {
	flags |= FlagEncrypted // Şifreli bayrağını zorunlu kıl
	// #nosec G115 - bounded ciphertext length
	cLen := uint32(len(ciphertext))
	return &Frame{
		Header: &Header{
			Magic:          Magic,
			Version:        Version,
			FrameType:      frameType,
			Flags:          flags,
			Reserved:       0,
			StreamID:       streamID,
			Padding:        0,
			SequenceNumber: seq,
			PayloadLength:  cLen,
			Nonce:          nonce,
		},
		Payload: ciphertext,
		Tag:     tag,
	}
}

// Validate, çerçevenin protokol kurallarına ve bayrak tutarlılığına uygunluğunu denetler.
func (f *Frame) Validate() error {
	if f == nil || f.Header == nil {
		return ErrNilFrame
	}

	// 1. Magic ve Versiyon denetimi
	if f.Header.Magic != Magic {
		return fmt.Errorf("%w: got 0x%08X", ErrInvalidMagic, f.Header.Magic)
	}
	if f.Header.Version != Version {
		return fmt.Errorf("%w: got %d", ErrUnsupportedVersion, f.Header.Version)
	}

	// 2. Yük boyutu tutarlılığı
	if f.Header.PayloadLength > MaxPayloadLength {
		return fmt.Errorf("%w: %d bytes exceeds 16 MB limit", ErrPayloadTooLarge, f.Header.PayloadLength)
	}
	if len(f.Payload) != int(f.Header.PayloadLength) {
		return fmt.Errorf("%w: header says %d bytes, buffer has %d bytes",
			ErrPayloadMismatch, f.Header.PayloadLength, len(f.Payload))
	}

	// 3. AEAD Etiket tutarlılığı
	isEncrypted := (f.Header.Flags & FlagEncrypted) != 0
	if isEncrypted {
		if len(f.Tag) != AEADTagSize {
			return fmt.Errorf("%w: got %d bytes", ErrTagRequired, len(f.Tag))
		}
	} else {
		if len(f.Tag) != 0 {
			return fmt.Errorf("%w: unencrypted frame has %d bytes tag", ErrTagUnexpected, len(f.Tag))
		}
	}

	return nil
}

/* ============================================================================
 * AKIŞ KODLAYICI VE ÇÖZÜCÜ (STREAM CODEC)
 * ============================================================================ */

// StreamCodec, TCP veya herhangi bir io.ReadWriter akışı üzerinde ikili çerçeve
// yazma ve okuma işlemlerini tamponlu ve parçalanmaya (fragmentation) dayanıklı yönetir.
type StreamCodec struct {
	rw io.ReadWriter
}

// NewStreamCodec, verilen akış üzerinde yeni bir StreamCodec örneği döndürür.
func NewStreamCodec(rw io.ReadWriter) *StreamCodec {
	return &StreamCodec{rw: rw}
}

// WriteFrame, çerçevenin tamamını (Başlık + Yük + Etiket) tek bir atomik bayt dizisi
// halinde hedef akışa yazar. Ağda küçük paket gecikmesini (Nagle's delay) önlemek için
// tüm bileşenler tek bir tamponda birleştirilerek gönderilir.
func (s *StreamCodec) WriteFrame(f *Frame) error {
	return WriteFrame(s.rw, f)
}

// ReadFrame, hedef akıştan bir sonraki geçerli çerçeveyi tam olarak ayrıştırır.
// TCP akışındaki parça parça bayt gelişlerini io.ReadFull ile güvenle bekler.
func (s *StreamCodec) ReadFrame() (*Frame, error) {
	return ReadFrame(s.rw)
}

// WriteFrame, doğrudan bir io.Writer nesnesine Frame yazar.
func WriteFrame(w io.Writer, f *Frame) error {
	if err := f.Validate(); err != nil {
		return err
	}

	// Başlık (32B) + Yük (NB) + Etiket (16B veya 0B)
	totalSize := HeaderSize + len(f.Payload) + len(f.Tag)
	buf := make([]byte, totalSize)

	// 1. Başlığı yaz
	copy(buf[0:HeaderSize], f.Header.Encode())

	// 2. Yükü yaz
	offset := HeaderSize
	if len(f.Payload) > 0 {
		copy(buf[offset:offset+len(f.Payload)], f.Payload)
		offset += len(f.Payload)
	}

	// 3. Etiketi yaz (varsa)
	if len(f.Tag) > 0 {
		copy(buf[offset:offset+len(f.Tag)], f.Tag)
	}

	// Atomik tek yazım
	n, err := w.Write(buf)
	if err != nil {
		return fmt.Errorf("stream write failed: %w", err)
	}
	if n != totalSize {
		return fmt.Errorf("stream short write: wrote %d of %d bytes", n, totalSize)
	}

	return nil
}

// ReadFrame, doğrudan bir io.Reader nesnesinden bir sonraki Frame'i okur.
//
// Güvenlik ve Hata Yönetimi:
// - Akış başlangıcında temiz bir kapanış varsa io.EOF döner.
// - Başlık veya yük ortasında bağlantı koparsa io.ErrUnexpectedEOF döner.
// - 16 MB'tan büyük sahte paket uzunlukları belleğe ayrılmadan derhal reddedilir.
func ReadFrame(r io.Reader) (*Frame, error) {
	headerBuf := make([]byte, HeaderSize)

	// 1. 32-baytlık başlığı oku
	_, err := io.ReadFull(r, headerBuf)
	if err != nil {
		// Akış başında temiz EOF gelmesi normaldir
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		// Başlık ortasında gelen EOF veya diğer okuma hataları
		return nil, fmt.Errorf("failed to read frame header: %w", err)
	}

	// 2. Başlığı ayrıştır ve doğrula
	hdr, err := DecodeHeader(headerBuf)
	if err != nil {
		return nil, fmt.Errorf("header decode error: %w", err)
	}

	// 3. Yükü oku (PayloadLength kadar)
	var payload []byte
	if hdr.PayloadLength > 0 {
		payload = make([]byte, hdr.PayloadLength)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("failed to read frame payload: %w", err)
		}
	}

	// 4. Şifreli bayrağı varsa 16-baytlık Poly1305 etiketini oku
	var tag []byte
	if (hdr.Flags & FlagEncrypted) != 0 {
		tag = make([]byte, AEADTagSize)
		if _, err := io.ReadFull(r, tag); err != nil {
			return nil, fmt.Errorf("failed to read frame AEAD tag: %w", err)
		}
	}

	frame := &Frame{
		Header:  hdr,
		Payload: payload,
		Tag:     tag,
	}

	if err := frame.Validate(); err != nil {
		return nil, fmt.Errorf("frame validation error: %w", err)
	}

	return frame, nil
}

/* ============================================================================
 * ÇOK PARÇALI KANIT VE VERİ BÖLÜCÜ (PAYLOAD CHUNKER)
 * ============================================================================ */

// SplitPayloadIntoChunks, büyük verileri (örn: kanıt logları, bellek dökümleri)
// belirlenen maksimum parça boyutuna (chunkSize) göre dilimler.
func SplitPayloadIntoChunks(data []byte, chunkSize int) [][]byte {
	if chunkSize <= 0 {
		chunkSize = 64 * 1024 // Varsayılan 64 KB
	}
	if len(data) == 0 {
		return [][]byte{nil}
	}

	var chunks [][]byte
	for len(data) > 0 {
		size := chunkSize
		if size > len(data) {
			size = len(data)
		}
		chunks = append(chunks, data[:size])
		data = data[size:]
	}
	return chunks
}

// AssembleChunks, birden fazla parçadan oluşan veriyi tek bir birleşik bayt dizisinde toplar.
func AssembleChunks(chunks [][]byte) []byte {
	var totalLen int
	for _, c := range chunks {
		totalLen += len(c)
	}
	buf := bytes.NewBuffer(make([]byte, 0, totalLen))
	for _, c := range chunks {
		buf.Write(c)
	}
	return buf.Bytes()
}
