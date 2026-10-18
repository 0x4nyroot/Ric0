# 📡 Rric00 (Rico) — Wire Protocol v3 Şartnamesi (Binary Protocol Specification)

> **Protokol:** Rric00 Wire Protocol v3  
> **Taşıma:** TCP + TLS 1.3 veya TCP + ChaCha20-Poly1305 / Ed25519 (Entegre Kriptografik Zırh)  
> **Karakteristik:** İkili (Binary), akış tabanlı (Streaming), Replay Korumalı, Düşük Gecikmeli  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. İkili Çerçeve Yapısı (Binary Frame Layout)

Wire Protocol v3, metin veya JSON tabanlı ağ protokollerinin yarattığı ayrıştırma (parsing) ek yükünü ve güvenlik zafiyetlerini önlemek amacıyla kesin bayt hizalamalı ikili çerçeveleme (binary framing) kullanır:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Magic (0x5249434F)                      | -> "RICO"
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (3)  |   Frame Type  |     Flags     |   Reserved    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Stream ID            |        (Padding / Align)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Payload Length                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                       AEAD Nonce / IV                         + -> 12 Bayt
|                          (96 bits)                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                     Payload (N Bayt) ...                      + -> Şifreli Veri
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                     AEAD Tag (16 Bayt)                        + -> Poly1305 Doğrulama
|                          (128 bits)                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Alan Tanımları (Field Specifications)
- **Magic (4 Bayt - `uint32_t`):** Sabit değer `0x5249434F` (ASCII "RICO"). Protokol tanımlama ve senkronizasyon için kullanılır.
- **Version (1 Bayt - `uint8_t`):** Protokol versiyonu; v3 için sabit `0x03`.
- **Frame Type (1 Bayt - `uint8_t`):** Çerçevenin işlevini belirleyen operasyon kodu (Opcode).
- **Flags (1 Bayt - `uint8_t`):**
  - `Bit 0 (0x01)`: `FLAG_COMPRESSED` (Zstandard / Snappy sıkıştırma aktif).
  - `Bit 1 (0x02)`: `FLAG_ENCRYPTED` (Payload ChaCha20 ile şifreli).
  - `Bit 2 (0x04)`: `FLAG_LAST_CHUNK` (Çok parçalı kanıt aktarımının son paketi).
  - `Bit 3 (0x08)`: `FLAG_EMERGENCY_ABORT` (Anında test iptali ve bellek temizliği).
- **Stream ID (2 Bayt - `uint16_t`):** Aynı TCP soketi üzerinden paralel kanıt veya telemetri akışlarını ayıran kanal numarası.
- **Sequence Number (4 Bayt - `uint32_t`):** Sıralı ve monotonik artan sayaç. Replay saldırılarını önler.
- **Payload Length (4 Bayt - `uint32_t`):** Takip eden şifreli verinin net bayt uzunluğu (Maksimum: 16 MB).
- **Nonce / IV (12 Bayt):** AEAD ChaCha20-Poly1305 için deterministik, RFC 8439 / TLS 1.3 uyumlu yapı:
  - `Bayt 0..3 (4 Bayt)`: `Sender_Role_And_Stream_ID` (MSB: 0 = Control Plane, 1 = Runner; alt 31 bit = Stream ID).
  - `Bayt 4..11 (8 Bayt)`: `Monotonic_Packet_Counter` (Big-Endian; her gönderilen çerçevede kesinlikle 1 artırılır).
  - *Matematiksel Güvence:* Farklı akışlar veya göndericiler asla aynı nonce değerini üretemez ($P(\text{collision}) = 0$). Monotonik 64-bit sayaç ömrü boyunca nonce-reuse zafiyeti imkansızdır.
- **Payload ($N$ Bayt):** Görev komutu, eklenti parametreleri veya toplanan JSON kanıt verisi.
- **AEAD Tag (16 Bayt):** Şifreli verinin ve başlığın bütünlüğünü garanti eden Poly1305 kimlik doğrulama etiketi.

---

## 2. Çerçeve Tipleri (Frame Types Enum)

```c
typedef enum {
    /* El Sıkışma & Kimlik Doğrulama */
    FRAME_HANDSHAKE_INIT       = 0x01, // Runner -> Control Plane (Ephemeral Public Key)
    FRAME_HANDSHAKE_RESP       = 0x02, // Control Plane -> Runner (Server Public Key + Signature)
    FRAME_SESSION_ESTABLISHED  = 0x03, // İki taraflı simetrik anahtar türetildi

    /* Görev Dağıtımı & ACK */
    FRAME_TASK_ASSIGN          = 0x10, // Control Plane -> Runner (Signed Task Payload)
    FRAME_TASK_ACK             = 0x11, // Runner -> Control Plane (Task Received & Validated)

    /* Kanıt & Telemetri Akışı */
    FRAME_EVIDENCE_STREAM      = 0x20, // Runner -> Control Plane (Evidence Data Chunk)
    FRAME_EVIDENCE_ACK         = 0x21, // Control Plane -> Runner (Chunk SHA-256 Verified)

    /* Temizlik & Yok Olma Emri */
    FRAME_CLEANUP_ORDER        = 0x30, // Control Plane -> Runner (Force Rollback)
    FRAME_CLEANUP_ACK          = 0x31, // Runner -> Control Plane (Cleanup Successful)

    /* Canlılık & Hata */
    FRAME_HEARTBEAT            = 0x40, // Canlılık denetimi
    FRAME_HEARTBEAT_ACK        = 0x41, // Canlılık yanıtı
    FRAME_ABORT_EMERGENCY      = 0xFE, // Acil iptal sinyali (Killswitch)
    FRAME_TERMINATE            = 0xFF  // Bağlantı kapatma ve Runner kendi kendini imha
} frame_type_t;
```

---

## 3. Kriptografik El Sıkışma ve Anahtar Türetimi (ECDH + AEAD)

Protokol, geleceğe dönük gizlilik (Perfect Forward Secrecy - PFS) ve karşılıklı kimlik doğrulama (Mutual Authentication) sağlar:

```mermaid
sequenceDiagram
    autonumber
    participant Runner as C Ephemeral Runner
    participant CP as Go Control Plane

    Note over Runner, CP: Aşama 1: X25519 Anahtar Değişimi & Ed25519 İmza
    Runner->>Runner: X25519 Geçici Çift Üret (client_priv, client_pub)
    Runner->>CP: FRAME_HANDSHAKE_INIT (client_pub, client_nonce)
    
    CP->>CP: X25519 Geçici Çift Üret (server_priv, server_pub)
    CP->>CP: Shared Secret = X25519(server_priv, client_pub)
    CP->>CP: Hash = SHA256(client_pub || server_pub || nonce)
    CP->>CP: Server Signature = Ed25519_Sign(CP_Master_Key, Hash)
    CP->>Runner: FRAME_HANDSHAKE_RESP (server_pub, Signature)
    
    Runner->>Runner: Ed25519_Verify(CP_Embedded_Pubkey, Hash, Signature)
    Runner->>Runner: Shared Secret = X25519(client_priv, server_pub)
    Note over Runner, CP: Aşama 2: HKDF ile Oturum Anahtarları Türetimi
    Runner->>Runner: SessionKey = HKDF(SharedSecret, "rico-v3-wire-key")
    CP->>CP: SessionKey = HKDF(SharedSecret, "rico-v3-wire-key")
    
    Runner->>CP: FRAME_SESSION_ESTABLISHED (Encrypted with SessionKey)
    Note over Runner, CP: Tüm İletişim Artık ChaCha20-Poly1305 ile Zırhlıdır
```

---

## 4. Replay Koruması (Anti-Replay Sliding Window - RFC 6479)

Ağ üzerinde paketleri yakalayıp sonradan tekrar enjekte eden (replay attack) aktörleri engellemek için kayar pencereli sıra kontrolü uygulanır. İşaretli tamsayı farkı (`int32_t`) ile sıra sayacı taşmaları (32-bit wrap-around) güvenle yönetilir:

```c
#include <stdint.h>
#include <stdbool.h>

#define REPLAY_WINDOW_SIZE 64

typedef struct {
    uint32_t last_seq;
    uint64_t window_bitmap;
    bool initialized;
} replay_window_t;

void replay_window_init(replay_window_t *w) {
    w->last_seq = 0;
    w->window_bitmap = 0;
    w->initialized = false;
}

bool replay_check_and_update(replay_window_t *w, uint32_t seq) {
    if (!w->initialized) {
        w->last_seq = seq;
        w->window_bitmap = 1ULL;
        w->initialized = true;
        return true;
    }

    int32_t diff = (int32_t)(seq - w->last_seq);

    if (diff > 0) { // Yeni ve daha ileri sıra numarası
        if (diff < REPLAY_WINDOW_SIZE) {
            w->window_bitmap = (w->window_bitmap << diff) | 1ULL;
        } else {
            w->window_bitmap = 1ULL; // Büyük sıçrama, pencere sıfırlanır
        }
        w->last_seq = seq;
        return true;
    }

    // Paket eski veya pencere gerisinde
    uint32_t abs_diff = (uint32_t)(-diff);
    if (abs_diff >= REPLAY_WINDOW_SIZE) {
        return false; // Çok eski paket (Drop)
    }

    if (w->window_bitmap & (1ULL << abs_diff)) {
        return false; // Zaten işlenmiş paket (Replay Attack - Drop)
    }

    w->window_bitmap |= (1ULL << abs_diff);
    return true; // Pencere içinde gecikmeli gelen meşru paket
}
```

---

## 5. Hata Yönetimi ve Acil Sonlandırma (`FRAME_ABORT_EMERGENCY`)

1. **Acil Killswitch:** Herhangi bir anda Control Plane veya güvenlik operatörü acil iptal butonuna bastığında ağa öncelikli `FRAME_ABORT_EMERGENCY` çerçevesi basılır.
2. **Runner Davranışı:** Runner bu çerçeveyi aldığında mevcut alt süreci derhal `SIGKILL` ile vurur, geçici bellek tamponlarını sıfırlar ve sessizce `exit(0)` ile sonlanır.
