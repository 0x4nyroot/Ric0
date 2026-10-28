# 🛡️ Rric00 (Rico) — Faz 10: İki Aşamalı Fail-Closed Kapsam Motoru, Yerel NIC IP Eşleme & Kapsam İptali (CRL/SRL)

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (18 Atomik Commit / 9 Blok / %50 - %50)

> **Tarih:** 2026-10-21  
> **Branch:** `feature/phase8-enterprise-readiness` (Mevcut aktif kurumsal branch)  
> **Aşama:** Faz 10 — İki Aşamalı Fail-Closed Kapsam Doğrulama (Dual-Gate Scope Engine), Yerel Ağ Arayüzü (NIC) IP Eşleme (Linux `getifaddrs` / Win32 `GetAdaptersAddresses`), Saat Sapması (Clock Drift ±60s) Güvencesi, Ağ İçi (In-Band) ve Ağ Dışı (Out-of-Band) Kapsam İptali (`FRAME_SCOPE_REVOKE` 0x1F & `scope_revocations` Tablosu), PostgreSQL Port 5099 Mutlak Sanitizer'ı ve `rico scope` CLI Komutları.  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (0x4nyroot):** 1. ile 9. commit arası (Plan Dokümanı, Token Şeması `issued_at` & Hata Kodları, C Runner Linux/Windows Yerel NIC Eşleme Motoru, Saat Sapması Doğrulayıcısı, C Bellek İçi CRL/Bitmap Modülü, Go DSN Sanitizer & Katı Port 5099 Havuzu, PostgreSQL 5099 007 Migrasyonu, Go ScopeRevocationRepository & Modelleri, C Unit Testleri).  
> - **Geliştirici 2 (Mehmet8-Dev):** 10. ile 18. commit arası (Wire Protocol v3 `FRAME_SCOPE_REVOKE` (0x1F) & Ack Çerçeveleri, Go RevocationService & In-Band Dispatch, C Runner Çerçeve İptal Dinleyicisi & Acil Temizlik/İmha, `rico scope revoke` & `rico scope list-revocations` CLI Komutları, Go Port 5099 DSN Sanitizer Testleri, Go Revocation Repository & Service Testleri, E2E Host Uyuşmazlığı & In-Band İptal Testi, Faz 10 Kabul Duman Testi).  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099 Kesin Kuralı, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Mühendislik Dürüstlüğü, Matematiksel Kesinlik)  
> **Referans Şartname:** [`plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md) ve [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md)

---

## 1. Faz 10 Kapsamının Gerekçesi ve Çözülen Güvenlik Zaafiyetleri

Önceki fazlarda Ed25519 dijital imzasıyla yetkilendirilen görevlerin hedef ortamda icrasında tespit edilen kritik güvenlik riskleri bu faz ile kalıcı ve deterministik olarak çözülür:

1. **Ajanın Yanlış Makinede Çalıştırılması Riski (Local Interface Gap):**  
   İmzalı token içerisindeki `target_ip`'nin ajanın fiziksel/mantıksal ağ kartlarından birine ait olup olmadığı denetlenmiyordu. Faz 10 ile Linux (`getifaddrs`) ve Windows (`GetAdaptersAddresses`) üzerinde tüm aktif (`IFF_UP`) IP adresleri taranır; token hedefi yerel makineyle uyuşmuyorsa ajan anında `RICO_SCOPE_ERR_HOST_MISMATCH` (-6) ile fail-closed durur.
2. **Saat Sapması ve Süresi Dolmuş Token Replay Riski (Clock Drift):**  
   Sistem saatinin manipüle edilmesi veya token'ın ileri tarihli oluşturulması durumlarına karşı RFC 8785 kanonik token yüküne `issued_at` eklenir. `issued_at - 60s <= t_sys <= valid_until` kuralı ihlal edilirse ajan `RICO_SCOPE_ERR_TIME_DRIFT` (-5) veya `RICO_SCOPE_ERR_EXPIRED` (-4) ile yürütmeyi reddeder.
3. **Acil Durum Görev İptali Eksikliği (In-Flight Revocation Gap):**  
   Henüz süresi dolmamış bir görevin hedef sistemde acil olarak durdurulabilmesi için Wire Protocol v3'e `FRAME_SCOPE_REVOKE` (Opcode `0x1F`) eklenir. İptal emrini alan Runner, alt süreci derhal öldürür (`SIGKILL`), zorunlu temizliği yapar, onay (`FRAME_ABORT_EMERGENCY`) döner ve belleği sıfırlayıp (`explicit_bzero`) sonlanır.
4. **PostgreSQL Port 5432 Sessiz Geri Düşüşü (Silent Fallback) Riski:**  
   `DATABASE_URL` veya DSN yapılandırmalarında port girilmediğinde pgx varsayılan 5432'ye bağlanabilir. `db_sanitizer.go` ile DSN'de portun açıkça belirtilmesi ve kesinlikle `5099` olması zorunlu tutulur.

---

## 2. İki Aşamalı Fail-Closed Kapsam ve İptal Mimarisi

```mermaid
sequenceDiagram
    autonumber
    participant CLI as Operatör (rico CLI)
    participant CP as Control Plane (Gate 1 & Port 5099)
    participant DB as PostgreSQL (Port 5099)
    participant Wire as Wire v3 Session
    participant Runner as C Ephemeral Runner (Gate 2)

    Note over CLI, CP: 1. Görev Yetkilendirme & Token İmzalama
    CLI->>CP: Görev Talebi (Target IP, Plugin, Validity)
    CP->>CP: Gate 1: CIDR Eşleşmesi, Blacklist & Pencere Denetimi
    CP->>CP: Token Mint: issued_at, valid_until, Ed25519 İmzası
    CP->>Wire: FRAME_TASK_ASSIGN (Signed JSON + Ed25519)
    Wire->>Runner: FRAME_TASK_ASSIGN

    Note over Runner: 2. Gate 2: Yerinde Fail-Closed Denetim
    Runner->>Runner: 2a. Ed25519 İmzası Doğrula (Master PubKey)
    Runner->>Runner: 2b. Saat Sapması Denetimi (issued_at - 60s <= now <= valid_until)
    Runner->>Runner: 2c. Yerel NIC IP Eşleşmesi (getifaddrs / GetAdaptersAddresses)
    alt NIC Eşleşmezse (Host Mismatch)
        Runner-->>Wire: FRAME_ABORT_EMERGENCY (RICO_SCOPE_ERR_HOST_MISMATCH)
        Runner->>Runner: explicit_bzero & exit(-6)
    else NIC Doğrulandıysa
        Runner-->>Wire: FRAME_TASK_ACK (Kapsam Onaylandı)
        Runner->>Runner: Görev İcrasına Başla
    end

    Note over CLI, Runner: 3. Acil Durum Görev İptali (Scope Revocation)
    CLI->>CP: rico scope revoke --task-id <UUID>
    CP->>DB: INSERT INTO scope_revocations (task_id, reason, revoked_at)
    CP->>Wire: FRAME_SCOPE_REVOKE (task_id, Ed25519 Sig)
    Wire->>Runner: FRAME_SCOPE_REVOKE
    Note over Runner: 4. Onaylı İptal, Temizlik & Sıfır Kalıntı
    Runner->>Runner: İcra Eden Süreci Öldür (SIGKILL)
    Runner->>Runner: Zorunlu Cleanup Yürüt (Zero-Residue)
    Runner-->>Wire: FRAME_ABORT_EMERGENCY (RICO_SCOPE_ERR_REVOKED)
    Runner->>Runner: explicit_bzero(&session) & exit(-8)
```

---

## 3. PostgreSQL 5099 Şema Evrimi (Migrasyon 007)

```sql
-- deployments/migrations/007_scope_revocations.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Compliance)

BEGIN;

CREATE TABLE IF NOT EXISTS scope_revocations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id VARCHAR(128) NOT NULL,
    scope_id VARCHAR(128) NOT NULL,
    reason TEXT NOT NULL,
    revoked_by VARCHAR(128) NOT NULL DEFAULT 'operator',
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    signature BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX idx_scope_revocations_task ON scope_revocations(task_id);
CREATE INDEX idx_scope_revocations_scope ON scope_revocations(scope_id);
CREATE INDEX idx_scope_revocations_revoked_at ON scope_revocations(revoked_at);

COMMIT;
```

---

## 4. 18 Atomik Commit / 9 Blok Uygulama Planı (Yukarıdan Aşağıya Dağılım)

### [BÖLÜM 1: 0x4nyroot] Commit 1 - 9: Çekirdek Kapsam Şeması, C Yerel NIC Eşleme, Drift Denetimi, CRL Modülü & Port 5099 Havuzu

#### Blok 1: Planlama, Token Şeması ve Hata Kodları
- [x] **Commit 1:** `docs(plan): add Phase 10 Fail-Closed Scope, NIC Matching & Revocation implementation plan`
  - `plan/PHASE10_IMPLEMENTATION_PLAN.md` oluşturulması.
  - `plan/SCOPE.md` yol haritası ve metrik matrisinin güncellenmesi.
- [x] **Commit 2:** `feat(scope/schema): update ScopeTokenPayload with issued_at and add scope status codes in C/Go`
  - `runner/include/scope.h`: `RICO_SCOPE_ERR_TIME_DRIFT (-5)`, `RICO_SCOPE_ERR_HOST_MISMATCH (-6)`, `RICO_SCOPE_ERR_PORT_FORBIDDEN (-7)`, `RICO_SCOPE_ERR_REVOKED (-8)` hata sabitlerinin ve `issued_at` alanının eklenmesi.
  - `control-plane/internal/scope/token_signer.go`: `ScopeTokenPayload.IssuedAt` alanı, kanonik JSON serileştirme ve imzalama mantığı.

#### Blok 2: C Runner Yerel Ağ Arayüzü (NIC) Eşleme Motoru
- [x] **Commit 3:** `feat(runner/scope): implement runner_verify_local_interface_ip for Linux and Windows`
  - `runner/src/scope.c` ve `runner/include/scope.h`: `runner_verify_local_interface_ip(const char *target_ip)` fonksiyonu.
  - Linux: `getifaddrs()`, `freeifaddrs()`, AF_INET ve AF_INET6 desteği, aktif (`IFF_UP`) kontrolü, loopback ve harici IP'lerin eşit taranması.
  - Windows: `GetAdaptersAddresses()`, `GAA_FLAG_SKIP_ANYCAST`, Unicast IP listesi taraması.
- [x] **Commit 4:** `feat(runner/scope): enforce clock drift window and issued_at validation in runner_scope_verify_and_parse_at_time`
  - `runner/src/scope.c`: `issued_at` ayrıştırması, `issued_at - 60s <= current_time <= valid_until` denetimi.
  - Saat sapması 60 saniyeyi aştığında `RICO_SCOPE_ERR_TIME_DRIFT` (-5), süre bittiğinde `RICO_SCOPE_ERR_EXPIRED` (-4).
  - Yerel NIC IP eşleme entegrasyonu: `runner_verify_local_interface_ip` başarısız olursa `RICO_SCOPE_ERR_HOST_MISMATCH` (-6).

#### Blok 3: C Bellek İçi İptal Listesi (CRL) ve Go Veritabanı Port 5099 Sanitizer'ı
- [x] **Commit 5:** `feat(runner/scope): implement in-memory Scope Revocation List (CRL) bitmap and query in C`
  - `runner/include/scope.h` ve `runner/src/scope.c`: `runner_scope_crl_t` yapısı, `runner_scope_crl_add_revoked`, `runner_scope_crl_is_revoked`.
  - Görev kimliği (UUID/TaskID) karma eşleşmesiyle iptal edilen görevlerin yerel olarak anında tespiti.
- [x] **Commit 6:** `feat(store/sanitizer): implement ValidateDatabaseDSN and strict Port 5099 connection pool in Go`
  - `control-plane/internal/store/db_sanitizer.go`: `ValidateDatabaseDSN(dsn string) error`, URL ve key-value format ayrıştırma, `MandatoryDatabasePort = 5099` kontrolü.
  - `NewStrictConnectionPool(dsn string) (*pgxpool.Pool, error)` ile 5099 harici veya portsuz bağlantıların engellenmesi.
  - `control-plane/internal/store/postgres.go` entegrasyonu.

#### Blok 4: PostgreSQL 5099 Migrasyonu 007 ve Go Repository Katmanı
- [x] **Commit 7:** `feat(migrations): create 007_scope_revocations SQL migration for PostgreSQL Port 5099`
  - `deployments/migrations/007_scope_revocations.up.sql` ve `007_scope_revocations.down.sql`.
  - `task_id` tekillik (UNIQUE), indeksler, audit zaman damgaları.
- [x] **Commit 8:** `feat(store/repository): implement ScopeRevocationRepository and models in Go`
  - `control-plane/internal/store/models.go`: `ScopeRevocation` veri modeli.
  - `control-plane/internal/store/repository/scope_revocation.go`: `CreateRevocation`, `IsRevoked`, `ListRevocations` metotları.
  - `control-plane/internal/store/repository.go` arayüz tanımları ve `control-plane/internal/store/memory/store.go` dev-store adaptasyonu.

#### Blok 5: C Unit Testleri (Kapsam, NIC & Drift)
- [x] **Commit 9:** `test(runner/scope): add C unit tests for NIC matching, clock drift and local CRL revocation`
  - `tests/runner/test_scope_phase10.c`: Yerel loopback IP (`127.0.0.1`, `::1`) kabul testi, uyuşmayan sahte IP (`198.51.100.99`) reddi, saat sapması (ileri ve geri 61 saniye) reddi, geçerli aralık kabulü, CRL iptal sorgusu testi.
  - `Makefile` test hedefine ekleme ve ASan/UBSan altında çalıştırma.

---

### [BÖLÜM 2: 0x4nyroot] Commit 10 - 18: Wire Protocol v3 Çerçeveleri, In-Band İptal, Runner Killswitch, CLI & E2E Doğrulama [TAMAMLANDI]

#### Blok 6: Wire Protocol v3 FRAME_SCOPE_REVOKE Çerçeveleri ve Control Plane Servisi
- [x] **Commit 10:** `feat(protocol): define FrameScopeRevoke (0x1F) and FrameScopeRevokeAck wire frames in Go and C`
  - `control-plane/pkg/protocol/frame.go`: `FrameScopeRevoke FrameType = 0x1F`, `FrameScopeRevokeAck FrameType = 0x1E` sabitleri ve serileştirme fonksiyonları.
  - `runner/include/protocol.h`: `FRAME_SCOPE_REVOKE = 0x1F`, `FRAME_SCOPE_REVOKE_ACK = 0x1E` başlık sabitleri.
- [x] **Commit 11:** `feat(scope/revocation): implement RevocationService with in-band FRAME_SCOPE_REVOKE dispatch`
  - `control-plane/internal/scope/revocation_service.go`: Veritabanına iptal kaydı yazma, bağlı aktif oturumları tespit etme ve ilgili Runner'a `FRAME_SCOPE_REVOKE` çerçevesi basma motoru.

#### Blok 7: Runner Çerçeve Dinleyicisi, İki Yönlü Onaylı İptal ve CLI Komutları
- [x] **Commit 12:** `feat(runner/protocol): handle FRAME_SCOPE_REVOKE with immediate cleanup, abort frame and memory wipe`
  - `runner/src/session.c` ve `runner/src/main.c`: Çerçeve dinleme döngüsüne `FRAME_SCOPE_REVOKE` işleyicisinin eklenmesi.
  - İptal emri geldiğinde alt sürecin sonlandırılması (`SIGKILL`), eklenti cleanup rutinlerinin çalıştırılması, Control Plane'e onay olarak `FRAME_ABORT_EMERGENCY` (veya `FRAME_SCOPE_REVOKE_ACK`) iletilmesi ve `explicit_bzero` ile çıkış yapılması.
- [x] **Commit 13:** `feat(cli/scope): add 'rico scope revoke' and 'rico scope list-revocations' CLI commands`
  - `control-plane/cmd/rico/scope.go`: Operatörün CLI üzerinden görev iptali gerçekleştirmesi (`rico scope revoke --task-id <UUID> --reason <REASON>`) ve iptalleri listelemesi (`rico scope list-revocations`).
  - `control-plane/cmd/rico/root.go` komut ağacına entegrasyon.

#### Blok 8: Go Unit Testleri (Port 5099 DSN Sanitizer & Revocation Service)
- [x] **Commit 14:** `test(store/sanitizer): add comprehensive Go unit tests for Port 5099 DSN validation and fail-closed errors`
  - `control-plane/internal/store/db_sanitizer_test.go`: `ValidateDatabaseDSN` testleri (Port 5099 geçerli, Port 5432 ihlali, portsuz DSN reddi, key-value DSN testleri).
- [x] **Commit 15:** `test(scope/revocation): add unit tests for ScopeRevocationRepository and RevocationService`
  - `control-plane/internal/scope/revocation_service_test.go`: Veritabanı ve in-memory store üzerinde iptal kaydı oluşturma, sorgulama ve mükerrer iptal denetimleri.
  - `control-plane/cmd/rico/scope_test.go`: CLI komutlarının birim testleri.

#### Blok 9: Uçtan Uca (E2E) Güvenlik Doğrulaması ve Duman Testi
- [x] **Commit 16:** `test(runner/security): add tests for local interface mismatch and in-band revocation rejection`
  - `tests/runner/test_scope_security.c`: Kapsam manipülasyonu, token sahteciliği, arayüz eşleşmeme durumlarında bellek sızıntısız (`valgrind`/ASan) derhal kapanma testleri.
- [x] **Commit 17:** `test(e2e/scope): verify end-to-end host mismatch rejection and live in-band scope revocation`
  - `tests/e2e/phase10_scope_e2e_test.go`: Gerçek Wire v3 oturumu üzerinden token gönderimi, host IP uyuşmazlığında Runner'ın `RICO_SCOPE_ERR_HOST_MISMATCH` ile durması, aktif çalışan görevde `FRAME_SCOPE_REVOKE` ile killswitch'in devreye girmesi.
- [x] **Commit 18:** `test(smoke): implement and verify scripts/phase10_scope_smoke_test.sh`
  - `scripts/phase10_scope_smoke_test.sh`: PostgreSQL Port 5099 sanitization, C runner NIC eşleme, saat sapması toleransı, Wire v3 frame 0x1F iptal akışı ve CLI komutlarını uçtan uca çalıştırıp doğrulayan resmi duman testi betiği.

---

## 5. Doğrulama Ölçütleri ve Başarı Kriterleri (Strict KPIs)

| Metrik / Kontrol Noktası | Hedef Değer | Doğrulama Yöntemi |
| :--- | :--- | :--- |
| **Host NIC IP Uyuşmazlığı Reddi** | **%100 Başarı** | Token IP'si yerel arayüzlerle uyuşmadığında ajanın anında `RICO_SCOPE_ERR_HOST_MISMATCH` (-6) ile sonlanması. |
| **Saat Sapması (Clock Drift) Korunumu** | **±60 saniye sınırı** | Sistem saati ile `issued_at` farkı > 60s olduğunda `RICO_SCOPE_ERR_TIME_DRIFT` (-5) reddi. |
| **In-Band Görev İptali Reaksiyonu** | **< 5 ms (Anlık)** | `FRAME_SCOPE_REVOKE` alındığında sürecin sonlanması, temizliğin icrası ve soket kapanışı. |
| **PostgreSQL Port Doğrulaması** | **Kesinlikle 5099** | Portsuz veya 5099 harici DSN girildiğinde `ValidateDatabaseDSN`'nin fail-closed hata fırlatması. |
| **Bellek Sızıntısı (Zero Leak)** | **0 bayt sızıntı** | C unit ve güvenlik testlerinin ASan (`-fsanitize=address`) ve Valgrind altında 0 bayt ile geçmesi. |
| **Kalıntı Bırakmama (Zero Residue)** | **%100 Temizlik** | İptal edilen veya reddedilen görev sonrası geçici belleklerin `explicit_bzero` ile sıfırlanması. |
