# 🔐 Rric00 (Rico) — Uçtan Uca Şifreleme (E2EE), AAD Çerçeve Bütünlüğü ve Kriptografik Kanıt İnkâr Edilemezliği Şartnamesi (End-to-End Encryption & Frame Integrity)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Kapsam:** Wire Protocol v3 Şifreleme Katmanı, Oturum El Sıkışması, AAD Çerçeve Doğrulaması, Ephemeral Ed25519 Kanıt İmzalaması  
> **Kriptografik Algoritmalar:** X25519 (ECDH), Ed25519 (Dijital İmza), RFC 8439 ChaCha20-Poly1305 (AEAD), HKDF-SHA256 (Anahtar Türetimi)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Mühendislik Dürüstlüğü, Kanıt Bütünlüğü, Sıfır Kalıntı)

---

## 1. Mimari Problem: AAD (Ek Kimlik Doğrulama Verisi) Boşluğu ve Risk Analizi

Rric00 platformunun kod tabanında (`runner/src/session.c#L426` ve `control-plane/pkg/protocol/events.go#L140`) yapılan mimari denetimde kritik bir kriptografik tasarım eksiği tespit edilmiştir:

```c
// ❌ MEVCUT HATALI KULLANIM (runner/src/session.c#L426)
if (crypto_aead_decrypt(decrypted, rx_frame.payload, rx_frame.payload_len,
                        rx_frame.tag, hs_ctx.session_key, rx_frame.header.nonce, 
                        NULL, 0) != 0) { ... }
```
```go
// ❌ MEVCUT HATALI KULLANIM (control-plane/pkg/protocol/events.go#L140)
ciphertext, tag, err := EncryptPayload(sessionKey, nonce[:], payloadBytes, nil)
```

### AAD'nin `NULL / nil` Bırakılmasının Doğurduğu Güvenlik Zafiyeti:
RFC 8439 AEAD (Authenticated Encryption with Associated Data) mimarisinde, şifrelenmemiş başlık verisi (Header) AAD olarak şifreleme ve MAC motoruna verilmediğinde:
1. **Başlık Değiştirme (Header Bit-Flipping):** Ağ hattındaki yetkisiz bir aktör (man-in-the-middle / on-path attacker), şifreli payload'a dokunmadan 20 baytlık ikili başlığı manipüle edebilir.
2. **Çerçeve Tipi Sahteciliği (Frame Type Spoofing):** Saldırgan `FrameType` alanını `FRAME_TASK_ASSIGN` yerine yetkisiz bir iptal veya durum koduna çevirebilir; Poly1305 etiketi yalnızca payload'u kapsadığı için bu manipülasyon fark edilemez!
3. **Akış ve Sıra Manipülasyonu:** `StreamID` veya `Sequence` baytları değiştirilerek paketlerin başka bir iş parçacığına yönlendirilmesi veya sıralamanın bozulması mümkün hale gelir.

---

## 2. Düzeltilmiş AAD Mimarisi (20-Baytlık İkili Başlık Doğrulaması)

Wire Protocol v3 ikili çerçevesinin ilk 20 baytı (Magic, Version, Frame Type, Flags, Reserved, Stream ID, Sequence Number, Payload Length), AEAD şifreleme ve çözme işleminde **Additional Authenticated Data (AAD)** olarak Poly1305 MAC etiketine zorunlu olarak dahil edilir:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  ^
|                       Magic (0x5249434F)                      |  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |
|  Version (3)  |   Frame Type  |     Flags     |   Reserved    |  | 20 Bayt
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | ZORUNLU AAD
|          Stream ID            |        (Padding / Align)      |  | (Poly1305
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | MAC Doğrulaması)
|                        Sequence Number                        |  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |
|                         Payload Length                        |  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  v
|                          Nonce (12B)                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Payload (Şifreli N Bayt)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      AEAD Tag (16B Poly1305)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### C Runner AAD Düzeltmesi (`runner/src/session.c`)
```c
// 20 Baytlık İkili Başlık Serileştirme (AAD)
uint8_t aad_header[20];
aad_header[0]  = (uint8_t)(rx_frame.header.magic >> 24);
aad_header[1]  = (uint8_t)(rx_frame.header.magic >> 16);
aad_header[2]  = (uint8_t)(rx_frame.header.magic >> 8);
aad_header[3]  = (uint8_t)(rx_frame.header.magic);
aad_header[4]  = rx_frame.header.version;
aad_header[5]  = rx_frame.header.frame_type;
aad_header[6]  = rx_frame.header.flags;
aad_header[7]  = rx_frame.header.reserved;
aad_header[8]  = (uint8_t)(rx_frame.header.stream_id >> 8);
aad_header[9]  = (uint8_t)(rx_frame.header.stream_id);
aad_header[10] = 0; aad_header[11] = 0; // Padding
aad_header[12] = (uint8_t)(rx_frame.header.sequence_number >> 24);
aad_header[13] = (uint8_t)(rx_frame.header.sequence_number >> 16);
aad_header[14] = (uint8_t)(rx_frame.header.sequence_number >> 8);
aad_header[15] = (uint8_t)(rx_frame.header.sequence_number);
aad_header[16] = (uint8_t)(rx_frame.header.payload_length >> 24);
aad_header[17] = (uint8_t)(rx_frame.header.payload_length >> 16);
aad_header[18] = (uint8_t)(rx_frame.header.payload_length >> 8);
aad_header[19] = (uint8_t)(rx_frame.header.payload_length);

// ✅ DOĞRU: Başlık AAD Olarak Poly1305 MAC Doğrulamasına Verilir
if (crypto_aead_decrypt(decrypted, rx_frame.payload, rx_frame.payload_len,
                        rx_frame.tag, hs_ctx.session_key, rx_frame.header.nonce,
                        aad_header, sizeof(aad_header)) != 0) {
    fprintf(stderr, "[SECURITY ERROR] Poly1305 MAC tag or frame header AAD failed!\n");
    continue;
}
```

### Go Control Plane AAD Düzeltmesi (`control-plane/pkg/protocol/events.go`)
```go
// ConstructHeaderAAD, 20 baytlık ikili başlık tamponunu AAD olarak hazırlar
func ConstructHeaderAAD(magic uint32, version, frameType, flags, reserved uint8, streamID uint16, seq, payloadLen uint32) [20]byte {
	var aad [20]byte
	binary.BigEndian.PutUint32(aad[0:4], magic)
	aad[4] = version
	aad[5] = frameType
	aad[6] = flags
	aad[7] = reserved
	binary.BigEndian.PutUint16(aad[8:10], streamID)
	aad[10] = 0
	aad[11] = 0
	binary.BigEndian.PutUint32(aad[12:16], seq)
	binary.BigEndian.PutUint32(aad[16:20], payloadLen)
	return aad
}

// BuildTaskAssignFrame, AAD doğrulamalı ChaCha20-Poly1305 çerçevesi üretir
func BuildTaskAssignFrame(streamID uint16, seq uint32, task *TaskAssignPayload, sessionKey []byte) (*Frame, error) {
	payloadBytes, err := EncodeJSON(task)
	if err != nil {
		return nil, err
	}

	nonce := ConstructRFC8439Nonce(uint32(streamID), false, uint64(seq))
	aad := ConstructHeaderAAD(MagicBytes, ProtocolVersion3, uint8(FrameTaskAssign), FlagEncrypted, 0, streamID, seq, uint32(len(payloadBytes)))

	// ✅ DOĞRU: aad[:] parametresi EncryptPayload'a verilir
	ciphertext, tag, err := EncryptPayload(sessionKey, nonce[:], payloadBytes, aad[:])
	if err != nil {
		return nil, fmt.Errorf("task encryption failed: %w", err)
	}

	return NewEncryptedFrame(FrameTaskAssign, streamID, seq, nonce, ciphertext, tag, 0), nil
}
```

---

## 3. Karşılıklı Kimlik Doğrulamalı El Sıkışma ve Anahtar Türetimi (Mutual Handshake & HKDF)

Bağlantı kurulurken geleceğe dönük tam gizlilik (Perfect Forward Secrecy - PFS) ve iki yönlü kimlik teyidi garanti edilir:

```mermaid
sequenceDiagram
    autonumber
    participant Runner as C Ephemeral Runner
    participant CP as Go Control Plane (Port: TCP)

    Note over Runner: Başlatma Anı (In-Memory)
    Runner->>Runner: X25519 Geçici Çifti Üret (client_x_priv, client_x_pub)
    Runner->>Runner: Ed25519 Kanıt İmza Çifti Üret (attest_priv, attest_pub)
    Runner->>Runner: 32-Bayt client_nonce Üret (OS CryptGenRandom / getrandom)

    Runner->>CP: FRAME_HANDSHAKE_INIT (client_x_pub, client_nonce, attest_pub)

    Note over CP: Sunucu Doğrulama & El Sıkışma
    CP->>CP: X25519 Geçici Çifti Üret (server_x_priv, server_x_pub)
    CP->>CP: 32-Bayt server_nonce Üret (crypto/rand)
    CP->>CP: Shared_Secret = X25519(server_x_priv, client_x_pub)
    CP->>CP: Handshake_Digest = SHA256(client_x_pub || server_x_pub || client_nonce || server_nonce || attest_pub)
    CP->>CP: Master_Sig = Ed25519_Sign(CP_Master_PrivKey, Handshake_Digest)

    CP->>Runner: FRAME_HANDSHAKE_RESP (server_x_pub, server_nonce, Master_Sig)

    Note over Runner: İstemci Doğrulama & Türetim
    Runner->>Runner: Ed25519_Verify(CP_Master_PubKey, Handshake_Digest, Master_Sig)
    Runner->>Runner: Shared_Secret = X25519(client_x_priv, server_x_pub)

    Note over Runner, CP: Bağımsız Simetrik Yön Anahtarları Türetimi (HKDF-SHA256)
    Runner->>Runner: PRK = HKDF-Extract(salt = client_nonce || server_nonce, IKM = Shared_Secret)
    CP->>CP: PRK = HKDF-Extract(salt = client_nonce || server_nonce, IKM = Shared_Secret)
    
    Runner->>Runner: Key_C2S = HKDF-Expand(PRK, "rric00-v3-c2s-cipher", 32)
    Runner->>Runner: Key_S2C = HKDF-Expand(PRK, "rric00-v3-s2c-cipher", 32)
    CP->>CP: Key_C2S = HKDF-Expand(PRK, "rric00-v3-c2s-cipher", 32)
    CP->>CP: Key_S2C = HKDF-Expand(PRK, "rric00-v3-s2c-cipher", 32)

    Runner->>CP: FRAME_SESSION_ESTABLISHED (Şifreli Ping + AAD)
    CP-->>Runner: FRAME_SESSION_ESTABLISHED (ACK)
```

### HKDF Anahtar Ayrıştırma Prensibi
İki yönlü iletişimde asla aynı simetrik anahtar çift yönlü kullanılmaz:
- `Key_C2S` (Client-to-Server): Yalnızca Runner'ın Control Plane'e gönderdiği paketlerin şifrelenmesinde kullanılır.
- `Key_S2C` (Server-to-Client): Yalnızca Control Plane'in Runner'a gönderdiği paketlerin şifrelenmesinde kullanılır.
Bu sayede yansıtma (reflection) saldırıları fiziksel olarak imkansız kılınır.

---

## 4. Deterministik 96-Bit Nonce Düzeni (RFC 8439 Nonce Reuse Önleme)

ChaCha20-Poly1305 algoritmasında aynı anahtarla aynı nonce değerinin iki kez kullanılması şifreleme güvenliğini tamamen yok eder. Bu riski matematiksel olarak sıfırlamak için deterministik nonce üretilir:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Role (0/1)   |                 Stream ID (24-bit)            | -> 4 Bayt
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+               Monotonic Sequence Counter (64-bit)             + -> 8 Bayt
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

1. **Role Baytı:** `0x00` = Control Plane, `0x01` = Runner. İki tarafın aynı stream ve sequence numarasına sahip paketleri dahi farklı nonce üretir.
2. **Stream ID:** Çoklu eşzamanlı kanıt akışlarını izole eder.
3. **Monotonic Counter (64-bit Big-Endian):** Her paket gönderiminde kesinlikle 1 artırılır; asla geriye sarmaz.

---

## 5. Ephemeral Ed25519 Kanıt İmzalaması ve İnkâr Edilemezlik (Attestation)

Kanıtların adli değerini (forensic validity) en üst düzeye çıkarmak için toplanan her kanıt parçası Runner'ın geçici anahtarı ile imzalanır:

1. Runner başlangıçta ürettiği `attest_pub` anahtarını el sıkışması sırasında Control Plane'e bildirir.
2. Görev çıktısı (`stdout`, `stderr`, pcap) toplandığında:
   $$\text{AttestDigest} = \text{SHA256}(\text{RunID} \parallel \text{TaskID} \parallel \text{ChunkSeq} \parallel \text{ArtifactSHA256})$$
   $$\text{Signature} = \text{Ed25519\_Sign}(\text{attest\_priv}, \text{AttestDigest})$$
3. Kanıt paketi (`FRAME_EVIDENCE_STREAM`) hem SHA-256 özetini hem de bu imzayı taşır.
4. Control Plane, imzayı doğrulamadan kanıtı WORM depolamaya veya PostgreSQL 5099 `evidence_artifacts` tablosuna kabul etmez.

---

## 6. RFC 6479 Kayar Pencereli Replay Savunması (Anti-Replay Window)

Ağ hattından kaydedilmiş geçerli paketlerin sonradan tekrar enjekte edilmesini engellemek için 64-bit kayar pencere kontrolü işletilir:

```c
#define RICO_REPLAY_WINDOW_SIZE 64

typedef struct {
    uint64_t last_seq;
    uint64_t bitmap;
    bool initialized;
} rico_anti_replay_t;

bool rico_replay_validate_seq(rico_anti_replay_t *w, uint64_t seq) {
    if (!w->initialized) {
        w->last_seq = seq;
        w->bitmap = 1ULL;
        w->initialized = true;
        return true;
    }

    if (seq > w->last_seq) {
        uint64_t diff = seq - w->last_seq;
        if (diff < RICO_REPLAY_WINDOW_SIZE) {
            w->bitmap = (w->bitmap << diff) | 1ULL;
        } else {
            w->bitmap = 1ULL;
        }
        w->last_seq = seq;
        return true;
    }

    uint64_t diff = w->last_seq - seq;
    if (diff >= RICO_REPLAY_WINDOW_SIZE) {
        return false; // Çok eski paket (Drop)
    }

    if (w->bitmap & (1ULL << diff)) {
        return false; // Tekrarlanan paket (Replay Attack - Drop)
    }

    w->bitmap |= (1ULL << diff);
    return true; // Pencere içi meşru gecikmeli paket
}
```
