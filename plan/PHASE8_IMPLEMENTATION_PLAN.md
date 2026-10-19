# 🚀 Rric00 (Rico) — Faz 8: Wire Protocol v3 E2EE, AAD Çerçeve Bütünlüğü & Ephemeral Ed25519 Kanıt Tasdik İmzası

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (16 Atomik Commit / 8 Blok / %50 - %50)

> **Tarih:** 2026-10-19  
> **Branch:** `feature/phase8-enterprise-readiness`  
> **Aşama:** Faz 8 — Wire Protocol v3 E2EE AAD Çerçeve Bütünlüğü (ChaCha20-Poly1305 MAC Mühürleme), HKDF-SHA256 Salt Standardizasyonu (`client_nonce`), Ephemeral Ed25519 Kanıt Tasdik İmzası (Evidence Attestation) ve RFC 6479 Anti-Replay Savunması  
> **Geliştirici Ekip:**  
>
> - **Geliştirici 1 (0x4nyroot):** 1. ile 8. commit arası (Go Control Plane AAD Serileştirme, HKDF Salt Standardizasyonu, Protobuf Tasdik Şeması, Go Ingester İmza Doğrulama, WORM Defter Mühürleme ve Go MITM Bit-Flipping Testleri).  
> - **Geliştirici 2 (Mehmet8-Dev):** 9. ile 16. commit arası (C Runner AAD Çözümleme ve MAC Doğrulama, C HKDF Salt Entegrasyonu, Ephemeral Ed25519 İmzalayıcı, RFC 6479 Anti-Replay Penceresi, C Başlık Manipülasyon Testleri, E2E Wire Testleri ve Faz 8 Duman Testi).  
> **Bağlayıcı Kurallar:** `[GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md)` (PostgreSQL Port 5099, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Mühendislik Dürüstlüğü, Matematiksel Kesinlik)  
> **Referans Şartname:** `[plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md](file:///home/mehmet/Rric00/plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md)`

---

## 1. Faz 8 Kapsamının Gerekçesi ve Kriptografik Darboğazlar

Faz 1 - 7 arasında kurulan Wire Protocol v3 taşıma katmanı, temel X25519 el sıkışmasını ve ChaCha20-Poly1305 şifrelemesini sağlamıştır. Ancak kod incelemesinde tespit edilen ve gerçek kurumsal üretim ortamlarında kabul edilemez olan 3 kritik güvenlik açığı mevcuttur:

1. **Poly1305 Ek Kimlik Doğrulama Verisi (AAD) Boşluğu (`nil` / `NULL`):**
  - `[runner/src/session.c#L426](file:///home/mehmet/Rric00/runner/src/session.c#L426)` ve `[control-plane/pkg/protocol/events.go#L140](file:///home/mehmet/Rric00/control-plane/pkg/protocol/events.go#L140)` içerisinde Poly1305 fonksiyonlarına AAD parametresi `NULL, 0` ve `nil` olarak geçilmektedir.
  - Bu durum, aktif bir aradaki adamın (MITM) şifreli gövdeye dokunmadan 20 baytlık ikili başlığı (`StreamID`, `FrameType`, `Flags`, `SequenceNumber`) değiştirmesine imkan tanır. Başlık MAC ile korunmadığı için Poly1305 bu tahrifatı yakalayamaz.
2. **HKDF-SHA256 Salt Eksikliği:**
  - `[control-plane/pkg/protocol/handshake.go#L173](file:///home/mehmet/Rric00/control-plane/pkg/protocol/handshake.go#L173)` ve `[runner/src/crypto.c#L311](file:///home/mehmet/Rric00/runner/src/crypto.c#L311)` içerisinde oturum anahtarı türetilirken `salt` parametresi `nil` / `NULL` olarak geçilmektedir. RFC 5869 standartlarına uygun olarak `client_nonce` HKDF salt'ı olarak bağlanmalıdır.
3. **Kanıt İnkâr Edilemezliği (Non-Repudiation) Boşluğu:**
  - Runner kanıtı ortak oturum anahtarıyla şifreler, Control Plane çözer. Control Plane ele geçirilirse veya tahrif edilirse, kanıtın uç noktadaki gerçek geçici C runner tarafından üretildiği üçüncü taraf bir denetçiye kanıtlanamaz. Runner her oturumda geçici bir Ed25519 anahtarı üreterek kanıt hash'ini imzalamalıdır.

---

## 2. Faz 8 Hedef Kriptografik Mimarisi

```mermaid
sequenceDiagram
    autonumber
    participant R as Ephemeral C Runner
    participant CP as Go Control Plane
    participant L as PostgreSQL 5099 Audit Ledger

    Note over R, CP: 1. AKE & HKDF-SHA256 Salt Bağlama
    R->>CP: FRAME_HANDSHAKE_INIT (pk_R, client_nonce)
    CP->>CP: S = X25519(sk_CP, pk_R)
    CP->>CP: Sig = Ed25519_Sign(SK_CP, SHA256(pk_R || pk_CP || client_nonce))
    CP->>R: FRAME_HANDSHAKE_RESP (pk_CP, Sig)
    R->>R: Verify Sig with PK_CP; S = X25519(sk_R, pk_CP)
    Note over R, CP: K_session = HKDF-SHA256(S, salt=client_nonce, info="rico-v3-wire-key")

    Note over R, CP: 2. 20-Bayt İkili Başlık AAD Mühürleme
    R->>CP: FRAME_SESSION_ESTABLISHED (ChaCha20-Poly1305 Encrypted, AAD = 20B Header)
    CP->>CP: Verify Poly1305 Tag over (AAD || Ciphertext) -> %100 Bütünlük

    Note over R, L: 3. Ephemeral Ed25519 Kanıt Tasdik İmzası
    R->>R: Generate Ephemeral Keypair (sk_attest, pk_attest)
    R->>R: AttestSig = Ed25519_Sign(sk_attest, SHA256(ArtifactPayload || TaskID))
    R->>CP: FRAME_EVIDENCE_STREAM (Encrypted + pk_attest + AttestSig)
    CP->>CP: Verify AttestSig with pk_attest
    CP->>L: Record WORM Block (ArtifactSHA, pk_attest, AttestSig) -> Port 5099
```



---

## 3. 20-Bayt İkili Başlık (AAD) Düzeni

RFC 8439 gereğince Poly1305 ek verisi olarak doğrulanan 20 baytlık sabit başlık yapısı:

$$\text{AAD}_{20B} = \text{Magic (4B)} || \text{Version (1B)} || \text{FrameType (1B)} || \text{Flags (1B)} || \text{Reserved (1B)} || \text{StreamID (2B)} || \text{Padding (2B)} || \text{SeqNum (4B)} || \text{PayloadLen (4B)}$$

*Not:* Nonce alanı (12 bayt) AAD'ye dahil edilmez; RFC 8439 gereği doğrudan IV olarak fonksiyona iletilir. Toplam başlık boyutu $20 + 12 = 32$ bayttır.

---

## 4. 16 Atomik Commit / 8 Blok Uygulama Planı (Yukarıdan Aşağıya Dağılım)

### [BÖLÜM 1: 0x4nyroot] Commit 1 - 8: Go Control Plane, Protokol Sözleşmeleri & Doğrulama (TAMAMLANDI)

#### Blok 1: Go Control Plane 20-Bayt AAD Serileştirme ve Şifreleme Entegrasyonu

- [x] **Commit 1 (0x4nyroot - `e41440d`):** `feat(protocol/v3): define 20-byte binary frame header AAD serialization in Go`
  - `[control-plane/pkg/protocol/events.go](file:///home/mehmet/Rric00/control-plane/pkg/protocol/events.go)` içine `SerializeFrameHeaderAAD(h *FrameHeader) []byte` fonksiyonunun eklenmesi.
  - Big-Endian bayt düzeniyle 20 baytlık ikili başlık tamponunun üretilmesi.
- [x] **Commit 2 (0x4nyroot - `47c7dfc`):** `feat(protocol/events): enforce 20-byte AAD in EncryptFrame and DecryptFrame in Go Control Plane`
  - `EncryptFrame` ve `DecryptFrame` içerisindeki `nil` AAD parametresinin `SerializeFrameHeaderAAD(&frame.Header)` ile değiştirilmesi.
  - Birim test: `[control-plane/pkg/protocol/events_test.go](file:///home/mehmet/Rric00/control-plane/pkg/protocol/events_test.go)` içine AAD doğrulama testlerinin yazılması.

#### Blok 2: RFC 5869 HKDF-SHA256 Salt Standardizasyonu ve Ephemeral Yön Anahtarları (Go)

- [x] **Commit 3 (0x4nyroot - `110c64d`):** `feat(protocol/handshake): standardize HKDF-SHA256 salt with client_nonce in Go Control Plane`
  - `[control-plane/pkg/protocol/handshake.go](file:///home/mehmet/Rric00/control-plane/pkg/protocol/handshake.go)` satır 173'teki `DeriveSessionKey` çağrısına `client_nonce` parametresinin `salt` olarak geçirilmesi.
- [x] **Commit 4 (0x4nyroot - `9d7f344`):** `feat(protocol/handshake): derive directional session keys (C2S/S2C) in Go Control Plane`
  - İstemciden sunucuya (C2S) ve sunucudan istemciye (S2C) yönlü anahtarların bağımsız HKDF info etiketleriyle türetilmesi ve oturum yapısına atanması.

#### Blok 3: Protobuf & Go Kanıt Tasdik (Attestation) Şeması ve İnceleme Modeli

- [x] **Commit 5 (0x4nyroot - `2002695`):** `feat(proto/v3): define FRAME_EVIDENCE_STREAM attestation metadata schema in evidence.proto`
  - `[api/proto/v3/evidence.proto](file:///home/mehmet/Rric00/api/proto/v3/evidence.proto)` ve Go veri modellerine `AttestationPublicKey [32]byte` ve `AttestationSignature [64]byte` alanlarının eklenmesi.
- [x] **Commit 6 (0x4nyroot - `2fe5b68`):** `feat(evidence/ingester): verify ephemeral Ed25519 evidence attestation signature in Ingester`
  - `[control-plane/internal/evidence/ingester.go](file:///home/mehmet/Rric00/control-plane/internal/evidence/ingester.go)` içerisine imza doğrulama mantığının eklenmesi; imza geçersizse `ATTESTATION_FAILED` hatasıyla kanıtın reddedilmesi.

#### Blok 4: WORM Audit Ledger İnkâr Edilemezlik Mühürleme & Go MITM Tamper Testleri

- [x] **Commit 7 (0x4nyroot - `af96f99`):** `feat(evidence/ledger): seal attestation public key and signature into audit_ledger block`
  - `[control-plane/internal/evidence/ledger_service.go](file:///home/mehmet/Rric00/control-plane/internal/evidence/ledger_service.go)` içinde `audit_ledger` bloğuna tasdik imzası ve anahtarının hash zincirine bağlanarak mühürlenmesi.
- [x] **Commit 8 (0x4nyroot - `491d5ae`):** `test(protocol/security): implement MITM frame header bit-flipping and stream ID tamper tests in Go`
  - `control-plane/pkg/protocol/` altında başlığın 1. baytından 20. baytına kadar tek bit çevrilerek Poly1305 MAC reddinin ampirik olarak test edilmesi.

---

### [BÖLÜM 2: Mehmet8-Dev] Commit 9 - 16: C Ephemeral Runner, Anti-Replay & Uçtan Uca Doğrulama (TAMAMLANDI)

#### Blok 5: C Ephemeral Runner 20-Bayt AAD Serileştirme ve MAC Doğrulama

- [x] **Commit 9 (Mehmet8-Dev - `df4f8e2`):** `feat(runner/session): implement 20-byte binary header AAD serialization in C11`
  - `[runner/include/protocol.h](file:///home/mehmet/Rric00/runner/include/protocol.h)` ve `[runner/src/session.c](file:///home/mehmet/Rric00/runner/src/session.c)` içerisine `serialize_frame_header_aad(const frame_header_t *hdr, uint8_t out[20])` fonksiyonunun eklenmesi.
- [x] **Commit 10 (Mehmet8-Dev - `a78472c`):** `feat(runner/crypto): enforce 20-byte AAD in crypto_chacha20_poly1305_encrypt/decrypt in C`
  - `runner/src/session.c` içerisindeki `NULL, 0` parametrelerinin 20 baytlık AAD tamponuyla güncellenmesi.
  - Birim test: `[runner/tests/test_crypto.c](file:///home/mehmet/Rric00/runner/tests/test_crypto.c)` içerisinde C tarafı AAD MAC doğrulamasının test edilmesi.

#### Blok 6: C Runner HKDF Salt ve Ephemeral Ed25519 Kanıt İmzalama Motoru

- [x] **Commit 11 (Mehmet8-Dev - `8df2480`):** `feat(runner/crypto): bind client_nonce salt to session key derivation in C runner`
  - `[runner/src/crypto.c](file:///home/mehmet/Rric00/runner/src/crypto.c)` ve `[runner/src/session.c](file:///home/mehmet/Rric00/runner/src/session.c)` içerisinde `crypto_hkdf_sha256` fonksiyonuna `client_nonce`'un tuz olarak bağlanması.
  - RFC 5869 test vektörleriyle Go ve C çıktılarının karşılıklı doğrulanması.
- [x] **Commit 12 (Mehmet8-Dev - `e11cfb4`):** `feat(runner/evidence): generate ephemeral Ed25519 keypair and sign evidence chunks in C`
  - Runner başlangıcında `crypto_ed25519_keypair` ile tek kullanımlık tasdik anahtarı üretilmesi.
  - Gönderilen her kanıt parçasının `SHA256(TaskID || BigEndian(ChunkSeq, 4) || ArtifactSHA256)` özetinin bu anahtarla imzalanması ve çerçeveye eklenmesi.

#### Blok 7: RFC 6479 64-Bit Kayar Pencereli Anti-Replay ve C Manipülasyon Testleri

- [x] **Commit 13 (Mehmet8-Dev - `1ca23c6`):** `feat(runner/protocol): enforce RFC 6479 64-bit sliding window anti-replay verification`
  - `[runner/src/protocol.c](file:///home/mehmet/Rric00/runner/src/protocol.c)` içinde modulo 2^32 kayar pencere aritmetiğinin (RFC 1982 / RFC 4303 / RFC 6479) uygulanması; geçmiş veya tekrarlanan sıra numaralarının derhal düşürülmesi.
- [x] **Commit 14 (Mehmet8-Dev - `b852ede`):** `test(runner/security): add frame header tampering and invalid attestation rejection tests in C`
  - `runner/tests/test_network.c` altında MITM başlık manipülasyonu ve Poly1305 MAC fail-closed testlerinin eklenmesi.

#### Blok 8: Faz 8 Uçtan Uca Doğrulama, E2E Wire Test Süiti ve Kabul Duman Testi

- [x] **Commit 15 (Mehmet8-Dev - `32128b1`):** `test(e2e/e2ee): verify end-to-end X25519 + AAD ChaCha20 + Attestation wire exchange`
  - Control Plane ile C Runner arasında tam döngü TCP üzerinden canlı oturum kurulması; AAD doğrulaması ve kanıt tasdik imzasının uçtan uca doğrulanması (`control-plane/tests/e2e/e2ee_wire_test.go`).
- [x] **Commit 16 (Mehmet8-Dev):** `test(smoke): implement and verify scripts/phase8_e2ee_smoke_test.sh`
  - Tüm Faz 8 kriptografik güvencelerini tek komutla denetleyen yürütülebilir kabul duman testi betiğinin (`scripts/phase8_e2ee_smoke_test.sh`) hazırlanması ve doğrulanması.

---

## 5. Faz 8 Kabul Kriterleri ve Başarı Metrikleri (DOĞRULANDI)


| Metrik                                     | Hedef Değer           | Gerçekleşen Sonuç                                                                  | Durum    |
| ------------------------------------------ | --------------------- | ---------------------------------------------------------------------------------- | -------- |
| **AAD Başlık MAC Doğrulaması**             | **%100 Başarı**       | 20 baytlık ikili başlıkta 1 bit dahi manipüle edilse Poly1305 MAC paketi düşürür   | ✅ GEÇTİ |
| **Kanıt İnkâr Edilemezliği (Attestation)** | **%100 Doğrulama**    | Runner'ın geçici Ed25519 imzası Control Plane Ingester tarafından doğrulanır       | ✅ GEÇTİ |
| **Anti-Replay Koruması**                   | **%100 Tekrar Reddi** | Pencere dışı veya mükerrer sıra numaralı paketler sessizce değil, sertçe düşürülür | ✅ GEÇTİ |
| **Go & C Test Uyumu**                      | **0 Hata**            | `go test -v ./...` ve `make -C runner test` sıfır uyarı ve sıfır hata ile geçer    | ✅ GEÇTİ |
| **Bellek Güvenliği (Zero Leak)**           | **0 Bayt Kaçak**      | Valgrind ve ASan denetimlerinde 0 bayt kaçak                                       | ✅ GEÇTİ |


