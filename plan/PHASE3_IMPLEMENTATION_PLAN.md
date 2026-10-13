# 📡 Rric00 (Rico) — Faz 3: Wire Protocol v3 ve Güvenli Taşıma Katmanı

## Detaylı Mühendislik Uygulama ve Eşit Görev Paylaşım Planı

> **Tarih:** 2026-10-13  
> **Branch:** `refactor/production-readiness`  
> **Aşama:** Faz 3 — Wire Protocol v3, ECDH (X25519) + Ed25519 Handshake, ChaCha20-Poly1305 AEAD ve Çapraz Dil Taşıma Entegrasyonu  
> **Geliştirici Ekip:** Mehmet (Control Plane & Go Mimarisi) & 0x4nyroot (Ephemeral Runner & C Çekirdeği)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)  
> **Referans Şartnameler:**  
> - [`plan/WIRE_PROTOCOL.md`](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md)  
> - [`plan/ARCHITECTURE.md`](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md)  
> - [`plan/EPHEMERAL_RUNNER.md`](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md)  
> - [`plan/CONTROL_PLANE.md`](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md)  
> - [`plan/THREAT_MODEL.md`](file:///home/mehmet/Rric00/plan/THREAT_MODEL.md)  
> - [`plan/TESTING_AND_VERIFICATION.md`](file:///home/mehmet/Rric00/plan/TESTING_AND_VERIFICATION.md)

---

## 1. Hedef ve Kapsam Açıklaması

Faz 1'de C Ephemeral Runner çekirdeği (arena, executor, memfd, watchdog) ve Faz 2'de PostgreSQL 5099 tabanlı WORM kanıt defteri başarıyla tamamlandı. Ancak şu an Control Plane ile Runner arasındaki ağ iletişimi yalnızca soyut protokol başlık serileştirmesi (`pkg/protocol/frame.go` ve `runner/src/protocol.c`) seviyesindedir. İki uç arasında canlı ağ soketi üzerinden uçtan uca şifreli, karşılıklı kimlik doğrulamalı (mutual authentication), PFS (Perfect Forward Secrecy) destekli bir veri tüneli henüz kurulmamıştır.

Faz 3'ün temel amacı:
1. **İkili Çerçeve Akış Motoru (Streaming Binary Framing):** TCP akışı üzerinde 32-baytlık başlık, değişken boyutlu şifreli yük ve 16-baytlık Poly1305 etiketini güvenle çerçeveleyen ve 16 MB yük sınırını enforce eden akış kodlayıcı/çözücüleri yazmak.
2. **Kriptografik El Sıkışma (X25519 + Ed25519 Handshake):** Geçici X25519 anahtar değişimiyle Perfect Forward Secrecy (PFS) sağlamak; Control Plane anahtarını Ed25519 imzası ile doğrulamak (`FRAME_HANDSHAKE_INIT` -> `FRAME_HANDSHAKE_RESP` -> `FRAME_SESSION_ESTABLISHED`).
3. **Simetrik Zırh (RFC 8439 ChaCha20-Poly1305 AEAD):** HKDF-SHA256 ile türetilen 32-baytlık oturum anahtarı ve deterministik çakışmasız 12-baytlık nonce yapısıyla çift yönlü şifreli iletişim kurmak.
4. **Çapraz Dil Doğrulaması (Go ↔ C Interoperability):** Go Control Plane ve Musl-static C Runner'ın canlı TCP soketleri üzerinden birbirleriyle sıfır bellek kaçağı ve sıfır çakışmayla haberleştiğini ampirik testlerle kanıtlamak.

---

## 2. Kullanıcı Onayı Gerektiren Tasarım Kararları (User Review Required)

> [!IMPORTANT]
> **1. C Runner İçin Kriptografi Kütüphanesi Tercihi (Sıfır Harici Bağımlılık):**
> Runner'ın hedef sistemlerde `glibc` veya dinamik `libssl.so` aramadan (`musl-gcc -static`) bağımsız çalışabilmesi için C tarafında minimal, denetlenmiş ve constant-time (zamanlama saldırılarına dirençli) bir kriptografi modülü gereklidir.
> **Önerilen Tasarım:** 2 dosyadan oluşan, MIT/BSD lisanslı, hiçbir harici kütüphane gerektirmeyen ve RFC 8439 / X25519 / Ed25519 standartlarını destekleyen **Monocypher** (veya eşdeğer bağımsız kompakt C modülü) `runner/src/crypto/` içine dahil edilecektir.
>
> **2. Port ve Taşıma Protokolü Ayrımı:**
> Control Plane veritabanı kesinlikle Port `5099` kullanmaya devam eder. Wire Protocol v3 taşıma dinleyicisi için varsayılan port **`8443`** (veya konfigüre edilebilir `RICO_RUNNER_PORT`, örn. `5098`) olarak belirlenecektir. Veritabanı portu ile protokol portu asla karıştırılmayacaktır.
>
> **3. Acil Durum Killswitch Protokolü (`FRAME_ABORT_EMERGENCY`):**
> Runner, bu çerçeveyi aldığında bekleme yapmaksızın alt süreci `SIGKILL` ile sonlandıracak, arenayı `secure_wipe` ile sıfırlayacak ve `_exit(0)` ile kalıntısız kapanacaktır.

---

## 3. Açık Sorular (Open Questions)

> [!NOTE]
> 1. **Runner Egress vs Ingress Bağlantı Modeli:** Şartnameye göre Runner dışarıya port açmaz (`listen` yapmaz); yalnızca Control Plane'in TCP portuna giden (egress) bağlantı başlatır. Bu model onaylanıyor mu? (Varsayılan: Evet, kurumsal güvenlik duvarı dostu Egress TCP).
> 2. **Master İmza Anahtar Dağıtımı:** Runner derlenirken Control Plane'in 32-baytlık Ed25519 Master Public Key'i ikili dosyaya derleme bayrağı (`-DCP_MASTER_PUBKEY=...`) veya `include/config.h` olarak gömülecektir.

---

## 4. Mimari Akış ve Protokol Durum Diyagramı

```mermaid
sequenceDiagram
    autonumber
    participant C as ⚡ C Ephemeral Runner (0x4nyroot)
    participant GO as ⚙️ Go Control Plane (Mehmet)

    Note over C, GO: Aşama 1: Ağ Bağlantısı & X25519 / Ed25519 El Sıkışması
    C->>C: Ephemeral X25519 çifti üret (c_priv, c_pub) + 12-bayt random nonce
    C->>GO: TCP Connect + FRAME_HANDSHAKE_INIT (client_pub, client_nonce)
    
    GO->>GO: Ephemeral X25519 çifti üret (s_priv, s_pub)
    GO->>GO: SharedSecret = X25519(s_priv, c_pub)
    GO->>GO: HandshakeHash = SHA256(c_pub || s_pub || client_nonce)
    GO->>GO: Signature = Ed25519_Sign(CP_Master_Key, HandshakeHash)
    GO->>C: FRAME_HANDSHAKE_RESP (server_pub, Signature)

    Note over C, GO: Aşama 2: Karşılıklı Doğrulama & Oturum Anahtarı Türetimi (HKDF)
    C->>C: Ed25519_Verify(CP_Embedded_Pubkey, HandshakeHash, Signature)
    alt İmza Geçersiz (Fail-Closed)
        C->>C: secure_wipe() & exit(1) [MITM Koruması]
    end
    C->>C: SharedSecret = X25519(c_priv, s_pub)
    C->>C: SessionKey (32B) = HKDF_SHA256(SharedSecret, "rico-v3-wire-key")
    GO->>GO: SessionKey (32B) = HKDF_SHA256(SharedSecret, "rico-v3-wire-key")

    C->>GO: FRAME_SESSION_ESTABLISHED (Encrypted with SessionKey)

    Note over C, GO: Aşama 3: Zırhlı Görev Dağıtımı & Kanıt Akışı (ChaCha20-Poly1305)
    GO->>C: FRAME_TASK_ASSIGN (Encrypted payload, Seq=1)
    C->>GO: FRAME_TASK_ACK (Seq=1)
    C->>GO: FRAME_EVIDENCE_STREAM (Encrypted JSON chunk, Seq=2)
    GO->>C: FRAME_EVIDENCE_ACK (Seq=2)

    Note over C, GO: Aşama 4: Temizlik & Güvenli Kapanış
    GO->>C: FRAME_CLEANUP_ORDER (Seq=3)
    C->>GO: FRAME_CLEANUP_ACK (Seq=3)
    GO->>C: FRAME_TERMINATE (Seq=4)
    C->>C: secure_wipe() & close socket & exit(0)
```

---

## 5. Mühendisler Arası Eşit Görev Dağılım Matrisi (50% / 50%)

Faz 3, mantıksal bağımlılık sırasına göre **6 ardışık aşamaya** ayrılmıştır. Her aşamada her iki mühendis birbirini tamamlayan karşılıklı bileşenleri eşzamanlı geliştirir:

| Aşama | Mehmet (Go Control Plane) | 0x4nyroot (C Ephemeral Runner) | Eşitlik / Dengelenme |
|:---|:---|:---|:---|
| **Aşama 3.1**<br>Kriptografik Çekirdek | `pkg/protocol/crypto.go`:<br>Go X25519, Ed25519, HKDF, ChaCha20-Poly1305 AEAD motoru ve RFC 8439 test vektörleri. | `runner/src/crypto.c`, `include/crypto.h`:<br>C Musl-static X25519, Ed25519 verify, HKDF, ChaCha20-Poly1305 motoru ve ASan testleri. | Kripto motoru eşleştirmesi (Go vs C) |
| **Aşama 3.2**<br>Akış Çerçeveleme (Streaming Framing) | `pkg/protocol/stream.go`:<br>Go `io.Reader`/`io.Writer` akış kodlayıcı, 16MB sınır denetimi, stream chunker. | `runner/src/protocol.c` genişletmesi:<br>C socket frame buffering, arena bellekten tahsis, zero-copy header parser. | Ağ akış ayrıştırması (Go vs C) |
| **Aşama 3.3**<br>El Sıkışma & Karşılıklı Kimlik | `pkg/protocol/handshake.go`:<br>Control Plane el sıkışma FSM'si, Ed25519 master imzalayıcı, server ephemeral değişimi. | `runner/src/handshake.c`:<br>Runner el sıkışma durumu, Ed25519 doğrulayıcı, fail-closed iptal mantığı. | El sıkışma tarafları (Sunucu vs İstemci) |
| **Aşama 3.4**<br>Taşıma Katmanı & Soket Döngüsü | `internal/orchestrator/dispatcher.go`:<br>Go TCP Server listener, multi-runner bağlantı havuzu, thread-safe session döngüsü. | `runner/src/network.c`, `include/network.h`:<br>C TCP Socket istemcisi, timeout'lu non-blocking bağlantı, select/poll I/O döngüsü. | Taşıma katmanı (TCP Sunucu vs TCP İstemci) |
| **Aşama 3.5**<br>Protokol Olayları & Killswitch | `pkg/protocol/events.go`:<br>Task dispatch, Evidence ACK, Terminate ve öncelikli Emergency Abort çerçeve basımı. | `runner/src/main.c` & `executor.c` entegrasyonu:<br>Acil durumda (`FRAME_ABORT_EMERGENCY`) alt süreci öldürme, bellek silme, temiz çıkış. | Görev yönetimi ve Killswitch uygulaması |
| **Aşama 3.6**<br>Çapraz Test & Doğrulama | `control-plane/pkg/protocol/interop_test.go`:<br>Canlı TCP entegrasyon testleri, Go race detector (-race), fuzzing testleri. | `runner/tests/test_network.c` & Makefile:<br>Valgrind sıfır sızıntı denetimi, ASan bellek güvenliği, socket hata enjeksiyonu. | Kalite güvencesi (Go Race vs C Valgrind/ASan) |

---

## 6. Önerilen Değişiklikler ve Dosya Hiyerarşisi

### A. Go Control Plane Bileşenleri (Mehmet)

#### [NEW] `control-plane/pkg/protocol/crypto.go`
- Standart Go `crypto/ecdh` (X25519), `crypto/ed25519`, `golang.org/x/crypto/chacha20poly1305` ve `crypto/hkdf` kullanarak:
  - `GenerateX25519KeyPair() (*ecdh.PrivateKey, []byte, error)`
  - `DeriveSharedSecret(priv *ecdh.PrivateKey, peerPub []byte) ([]byte, error)`
  - `DeriveSessionKey(sharedSecret, salt, info []byte) ([]byte, error)`
  - `EncryptPayload(sessionKey, nonce, plaintext, additionalData []byte) ([]byte, []byte, error)`
  - `DecryptPayload(sessionKey, nonce, ciphertext, tag, additionalData []byte) ([]byte, error)`

#### [NEW] `control-plane/pkg/protocol/stream.go`
- `StreamCodec` yapısı:
  - `WriteFrame(w io.Writer, h *Header, payload []byte, tag []byte) error`
  - `ReadFrame(r io.Reader) (*Header, []byte, []byte, error)`
  - Big-endian 32-byte header parsing, payload validation, non-blocking / context timeout uyumluluğu.

#### [NEW] `control-plane/pkg/protocol/handshake.go`
- `ServerHandshakeSession` yapısı:
  - `HandleInit(initPayload []byte) (*Header, []byte, error)`
  - `VerifyEstablished(estabPayload []byte) error`

#### [NEW] `control-plane/internal/orchestrator/dispatcher.go`
- `WireDispatcher` yapısı:
  - TCP Dinleyici (`:8443` veya yapılandırılabilir port).
  - Her aktif Runner için bağımsız goroutine ve oturum nesnesi (`WireSession`).
  - Görev atama, kanıt alma ve WORM kanıt defteri kuyruğuna aktarma köprüsü.

---

### B. C Ephemeral Runner Bileşenleri (0x4nyroot)

#### [NEW] `runner/include/crypto.h` & `runner/src/crypto.c`
- Saf C11, musl-static uyumlu, arena bellek yöneticisiyle entegre kripto fonksiyonları:
  - `int crypto_generate_x25519_keypair(uint8_t pub[32], uint8_t priv[32]);`
  - `int crypto_derive_x25519_shared(uint8_t shared[32], const uint8_t priv[32], const uint8_t peer_pub[32]);`
  - `int crypto_derive_hkdf_session_key(uint8_t key_out[32], const uint8_t shared[32], const uint8_t *info, size_t info_len);`
  - `int crypto_verify_ed25519(const uint8_t pub[32], const uint8_t msg_hash[32], const uint8_t sig[64]);`
  - `int crypto_aead_encrypt(uint8_t *ciphertext, uint8_t tag[16], const uint8_t *plaintext, size_t len, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, size_t ad_len);`
  - `int crypto_aead_decrypt(uint8_t *plaintext, const uint8_t *ciphertext, size_t len, const uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, size_t ad_len);`

#### [NEW] `runner/include/network.h` & `runner/src/network.c`
- C Soket Yönetimi:
  - `int runner_socket_connect(const char *host, uint16_t port, int timeout_ms);`
  - `int runner_socket_send_frame(int fd, const frame_header_t *hdr, const uint8_t *payload, const uint8_t *tag);`
  - `int runner_socket_recv_frame(int fd, frame_header_t *hdr, uint8_t *payload_buf, size_t max_payload, uint8_t *tag_buf, int timeout_ms);`
  - `void runner_socket_close(int fd);`

#### [NEW] `runner/src/handshake.c`
- İstemci el sıkışma orkestratörü:
  - Ephemeral anahtar üretimi -> `FRAME_HANDSHAKE_INIT` gönderimi.
  - `FRAME_HANDSHAKE_RESP` bekleme, Ed25519 imza doğrulama (hatada `secure_wipe` + abort).
  - Simetrik oturum anahtarı türetimi ve `FRAME_SESSION_ESTABLISHED` onayı.

#### [MODIFY] `runner/src/main.c` & `runner/src/executor.c`
- Runner CLI parametrelerine `--server <host> --port <port>` eklenmesi.
- Ağ üzerinden alınan görevin bellek arenasında `executor_run_payload` ile çalıştırılması.
- Toplanan stdout/stderr kanıtlarının `FRAME_EVIDENCE_STREAM` ile Control Plane'e iletilmesi.
- `FRAME_ABORT_EMERGENCY` dinleyicisi ve acil imha prosedürü.

---

## 7. Doğrulama ve Test Planı (Verification Plan)

### A. Otomatik Birim ve Kripto Vektör Testleri
1. **RFC 8439 Test Vektörleri:**
   - Go: `go test -v ./pkg/protocol -run TestRFC8439Vectors`
   - C: `./bin/test_crypto` (Bilinen test vektörleriyle şifreleme ve MAC etiket doğrulaması).
2. **Çapraz Şifreleme/Çözme Doğrulaması (Cross-Crypto):**
   - Go tarafında üretilen anahtar, nonce ve yükün C tarafında çözülmesi; C tarafında şifrelenen verinin Go tarafında Poly1305 doğrulamasıyla açılması.

### B. Canlı TCP Soket ve Entegrasyon Testleri
```bash
# 1. C Runner Birim ve ASan Testleri
make -C runner test_asan

# 2. C Runner Valgrind Kaçak Testi (Sıfır sızıntı zorunlu)
valgrind --leak-check=full --error-exitcode=1 ./runner/bin/test_crypto
valgrind --leak-check=full --error-exitcode=1 ./runner/bin/test_network

# 3. Go Control Plane Race Detector
cd control-plane && go test -race -v ./pkg/protocol/...

# 4. Canlı Ağ Soketi Entegrasyon Testi (Go Server <-> C Runner)
go test -v -tags=network_integration ./pkg/protocol -run TestEndToEndWireSession
```

### C. Hata Enjeksiyonu ve Güvenlik Sınır Testleri
1. **MITM / Sahte İmza Testi:** El sıkışma sırasında tahrif edilmiş sunucu public key veya geçersiz Ed25519 imzası gönderildiğinde Runner'ın tek bir bayt dahi işlem yapmadan derhal `exit(1)` ile kapandığı (`Fail-Closed`).
2. **Tekrar Saldırısı (Replay Attack):** Yakalanan meşru şifreli çerçevenin tekrar enjekte edilmesi durumunda `ReplayWindow` tarafından sessizce düşürüldüğü.
3. **Acil Killswitch Testi:** `FRAME_ABORT_EMERGENCY` gönderildiği anda alt sürecin < 5 ms içinde yok edildiği ve RAM'in sıfırlandığı.

---

## 8. Commit ve İş Akış Stratejisi

Tüm aşamalarda her iki mühendis kendi geliştirmelerini atomik commit'ler olarak sunacaktır. Yapılan her commite ortak çalışma göstergesi olarak zorunlu co-author trailer eklenecektir:
```text
Co-authored-by: 0x4nyroot <0x4nyroot@users.noreply.github.com>
```

Önerilen Commit Planı (Toplam 12-14 atomik commit, eşit dağılımlı):
1. `feat(crypto): implement Go X25519, Ed25519, HKDF, and ChaCha20-Poly1305 primitives` (Mehmet)
2. `feat(runner/crypto): implement musl-static standalone C crypto primitives and test harness` (0x4nyroot)
3. `test(crypto): add cross-language crypto test vectors and round-trip verification` (Ortak)
4. `feat(protocol): implement Go streaming frame codec with 16MB boundary enforcement` (Mehmet)
5. `feat(runner/protocol): extend C binary frame streaming parser with arena allocation` (0x4nyroot)
6. `feat(handshake): implement Control Plane mutual handshake state machine` (Mehmet)
7. `feat(runner/handshake): implement C client mutual handshake and signature verification` (0x4nyroot)
8. `feat(orchestrator): implement Wire Protocol v3 TCP dispatcher and session loop` (Mehmet)
9. `feat(runner/network): implement non-blocking TCP socket manager and packet receiver` (0x4nyroot)
10. `feat(protocol): implement emergency killswitch and event frame dispatchers` (Mehmet)
11. `feat(runner): wire network events, emergency abort reaping, and evidence streaming` (0x4nyroot)
12. `test(integration): add end-to-end TCP wire protocol session verification suite` (Ortak)
13. `docs(changelog): update Phase 3 milestone records and lessons learned` (Ortak)
