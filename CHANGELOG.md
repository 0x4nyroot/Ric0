# 📋 Rric00 (Rico) — Değişiklik Günlüğü (Changelog)

> **Tarih:** 2026-10-13  
> **Dal (Branch):** `refactor/production-readiness`  
> **Aşama:** Faz 3 — Wire Protocol v3 ve Güvenli Taşıma Katmanı (Tamamlandı ✅)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)  
> **Ortak Geliştiriciler:** Mehmet (Go Control Plane) & `0x4nyroot <0x4nyroot@users.noreply.github.com>` (C Ephemeral Runner)

---

## 1. Genel Durum ve Faz 3 Kapanışı

Rric00 Master Mimari Şartnameleri ([`plan/WIRE_PROTOCOL.md`](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md), [`plan/EPHEMERAL_RUNNER.md`](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md), [`plan/CONTROL_PLANE.md`](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md)) ve [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) bağlayıcı kuralları uyarınca **Faz 3: Wire Protocol v3, Kriptografik El Sıkışma, Streaming Binary Framing ve Çapraz Dil Canlı TCP Entegrasyonu** başarıyla tamamlanmıştır.

Go Control Plane ile Musl-static C Ephemeral Runner arasında %50 / %50 eşit görev paylaşımıyla 6 aşamada inşa edilen sistemin temel başarıları:
1. **Çapraz Dil Kripto Uyumluluğu:** Go `crypto/ecdh`, `crypto/ed25519`, `golang.org/x/crypto/chacha20poly1305` ile C Musl-static `Monocypher 4.0.3` arasında RFC 8439, RFC 7748 ve RFC 8032 standartlarında tam uyumluluk sağlandı.
2. **Kriptografik Karşılıklı El Sıkışma (PFS):** Ephemeral X25519 anahtar değişimi, Master Ed25519 imza doğrulaması ve HKDF-SHA256 oturum anahtarı türetimi ile MITM saldırılarına dirençli fail-closed el sıkışma motoru kuruldu.
3. **İkili Akış Çerçeveleme (Streaming Framing):** 32-baytlık Big-Endian başlık, 12-bayt RFC 8439 deterministik nonce ve 16-bayt Poly1305 MAC etiketinden oluşan akış kodlayıcı/çözücüleri yazıldı; 16 MB yük sınırı enforce edildi.
4. **Acil Durum Killswitch:** `FRAME_ABORT_EMERGENCY` ile < 5 ms içinde alt süreçlerin `SIGKILL` ile vurulması, RAM arenanın sıfırlanması ve sistemde sıfır kalıntı ile kapanış sağlandı.
5. **Ampirik Doğrulama ve Güvenlik:**
   - LLVM AddressSanitizer ve UndefinedBehaviorSanitizer (`make -C runner test_asan`) altında 0 bellek kaçağı, 0 sınır aşımı.
   - Go Race Detector (`go test -race ./...`) altında 0 data race.
   - Canlı loopback TCP üzerinde Go Server <-> C Runner süreçler arası tam el sıkışma, şifreli görev aktarımı, SHA-256 kanıt doğrulaması ve sıfır kalıntı ile kapanış %100 doğrulandı.

---

## 2. Faz 3 Aşamalı Commit Detayları

### Aşama 3.1: Kriptografik Çekirdek (Go & C Primitives)
- **Mehmet (Go):** `control-plane/pkg/protocol/crypto.go` ve `crypto_test.go` (`f337f1a`). X25519 ECDH, Ed25519 imzalama/doğrulama, HKDF-SHA256 ve RFC 8439 ChaCha20-Poly1305 resmi test vektörleri.
- **0x4nyroot (C):** `runner/src/crypto.c`, `include/crypto.h`, Monocypher 4.0.3 entegrasyonu ve `test_crypto.c` (`9f53559`). Standart C11, musl-static uyumlu kripto motoru.

### Aşama 3.2: Akış Çerçeveleme (Streaming Framing)
- **Mehmet (Go):** `control-plane/pkg/protocol/stream.go` ve `stream_test.go` (`4e7a455`). `io.Reader`/`io.Writer` akış kodlayıcı, parçalanmaya dayanıklı `io.ReadFull`, 16MB sınır denetimi, stream chunker.
- **0x4nyroot (C):** `runner/src/protocol.c` genişletmesi ve `tests/test_protocol.c` (`a154f28`). Chunk toplayıcı accumulator, arena bellekten tahsis, zero-copy header parser.

### Aşama 3.3: Kriptografik El Sıkışma & Karşılıklı Kimlik
- **Mehmet (Go):** `control-plane/pkg/protocol/handshake.go` ve `handshake_test.go` (`5c99915`). `ServerHandshakeSession` ve `ClientHandshakeSession` FSM'leri, Ed25519 imzalama, MITM tamper tespiti.
- **0x4nyroot (C):** `runner/src/handshake.c`, `include/handshake.h`, `tests/test_handshake.c` (`3f8d7ff`). İstemci el sıkışma orkestratörü, Ed25519 doğrulayıcı, fail-closed iptal mantığı.

### Aşama 3.4: Taşıma Katmanı & Soket Döngüsü
- **Mehmet (Go):** `control-plane/internal/orchestrator/dispatcher.go` ve `dispatcher_test.go` (`ae5af6e`). TCP Dinleyici, `WireSession` thread-safe döngüsü, RFC 6479 anti-replay kayar penceresi.
- **0x4nyroot (C):** `runner/src/network.c`, `include/network.h`, `tests/test_network.c` (`71a38b5`). Non-blocking TCP soket istemcisi, timeout'lu `poll()` I/O döngüsü, arena-backed frame alıcısı.

### Aşama 3.5: Protokol Olayları & Killswitch
- **Mehmet (Go):** `control-plane/pkg/protocol/events.go` ve `events_test.go`, artı `WireSession` olay metodları (`ec1c28b`). Yapılandırılmış JSON olay serileştirmesi, SHA-256 sabit zamanlı kanıt sağlaması, öncelikli Emergency Abort çerçeveleri.
- **0x4nyroot (C):** `runner/src/session.c`, `include/session.h`, `main.c` CLI argümanları ve `executor.c` (`de59f1e`). In-memory payload yürütme, telemetry serileştirme ve ani killswitch (`runner_abort_emergency`).

### Aşama 3.6: Çapraz Dil Entegrasyon, Valgrind/ASan ve Stres Doğrulaması
- **0x4nyroot (C):** `runner/tests/test_network.c` uçtan uca canlı oturum ve acil killswitch testleri (`1f42623`).
- **Mehmet (Go):** `control-plane/pkg/protocol/interop_test.go`, `runner/tests/test_interop_client.c`, `network.c` ve `dispatcher.go` etiket/deadlock düzeltmeleri (`41ac346`).
- **Ortak Doğrulama:**
  - `TestInterop_LiveTCP_CrossLanguage_CRunner`: Go Server <-> C Runner süreçler arası canlı TCP entegrasyonu (%100 yeşil).
  - LLVM AddressSanitizer & UBSan denetimi (`make -C runner test_asan` 0 sızıntı / 0 hata).
  - Go Race Detector (`go test -race ./...` 0 race condition).

---

## 3. Tarihsel Faz 2 Aşama 2.6 Kapanışı (Arşiv)

Rric00 Master Mimari Planı ([`plan/STORAGE_AND_EVIDENCE.md`](file:///home/mehmet/Rric00/plan/STORAGE_AND_EVIDENCE.md), [`plan/ARCHITECTURE.md`](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md)) ve [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) bağlayıcı mühendislik kuralları doğrultusunda Faz 2 Aşama 2.6 kapsamındaki **Gerçek PostgreSQL 16 Entegrasyon Testleri, Tip Sadakati (Fidelity) ve Bağlantı Havuzu Stres Doğrulaması** eksiksiz tamamlanmıştır.

Tüm entegrasyon testleri `//go:build integration` derleme etiketiyle izole edilmiş; normal birim testlerinin (`go test ./...`) harici PostgreSQL deamon'ı gerektirmeden saliseler içinde (%100 yeşil) çalışması korunmuştur.

5 ardışık atomik commit ile gerçekleştirilen geliştirmeler aşağıda özetlenmiştir:

---

## 2. Beş Aşamalı Commit Detayları (Faz 2 Aşama 2.6)

### 1. Commit: `test(store): add docker-compose test profile and integration test helper` (`8b9cf2e`)
* **İzole Test Veritabanı Profili:** [`deployments/docker/docker-compose.test.yml`](file:///home/mehmet/Rric00/deployments/docker/docker-compose.test.yml) oluşturuldu. Konteyner adı `rric00_postgres_test`, veritabanı adı `rric00_test_db`, portu kesinlikle `5099` (GEMINI.md zorunluluğu) olarak ayarlandı. Testlerin disk I/O yerine RAM hızında koşması için `/var/lib/postgresql/data` alanı `tmpfs` ile yapılandırıldı.
* **Test Yardımcısı (`SetupTestDB`):** [`control-plane/internal/store/testhelper_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/testhelper_test.go) (`//go:build integration`) yazıldı. Her testten önce `public` şemasını sıfırlayarak (`DROP SCHEMA public CASCADE; CREATE SCHEMA public;`) testler arası kalıntı bırakmama garantisi (Zero Residue) sağlandı; `migrator.go` ile tüm SQL göçleri (001, 002, 003) otomatik koşturularak şema sürümü doğrulandı.

### 2. Commit: `test(store): implement repository CRUD integration tests` (`7e958a3`)
* **Uçtan Uca Repository Doğrulaması:** [`control-plane/internal/store/integration_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/integration_test.go) içerisinde 7 tablo repository'sinin tamamı (`Workspace`, `Scope`, `Target`, `Campaign`, `ValidationRun`, `EvidenceArtifact`, `AuditLedger`) gerçek PostgreSQL 16 üzerinde test edildi.
* **Kısıt ve Bütünlük Doğrulamaları:**
  * `uq_workspaces_name` (23505) benzersizlik ihlali reddi.
  * Bağımlı kayıtlar varken (Target -> Scope, ValidationRun -> Target) `ON DELETE RESTRICT` (23503) yabancı anahtar engeli.
  * Scope zaman penceresi (`window_end > window_start`) doğrulaması.
  * Campaign durumları için CHECK kısıtı (`chk_campaigns_status`) denetimi.
  * `ValidationRunRepo.UpdateState` altında gerçek transaction içinde `SELECT FOR UPDATE` satır kilitleme (pessimistic lock) ve durum sapması (State Drift) durumunda otomatik geri alma (rollback).
  * Evidence artifact SHA-256 aramasında `idx_evidence_sha256` indeksi doğrulaması.
* **PostgreSQL 16 Planlayıcı Uyumluluğu:** Parametrik sorgularda ortaya çıkan `ERROR: inconsistent types deduced for parameter $2 (SQLSTATE 42P08)` hatası, `campaign.go` ve `validation_run.go` dosyalarında `$2::varchar` açık tip dönüşümü yapılarak düzeltildi.

### 3. Commit: `test(store): add JSONB and INET round-trip verification tests` (`098e840`)
* **JSONB Çift Yönlü Sadakat Testi (`TestIntegration_JSONBRoundTripFidelity`):** [`control-plane/internal/store/fidelity_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/fidelity_test.go) içerisinde Go `[]string` dilimleri ile PostgreSQL `JSONB` arasındaki serileştirme test edildi. Boş dilimler (`[]string{}`), 14 farklı alt ağ CIDR'ı (`/8`'den `/128`'e), Türkçe karakterler (`şçöğüIİ`), matematik sembolleri (`∑∏∫`), tırnak işaretleri ve derin iç içe geçmiş JSON adli metadata'ları bayt-bayt doğrulandı.
* **INET Çift Yönlü Sadakat Testi (`TestIntegration_INETRoundTripFidelity`):** IPv4 loopback (`127.0.0.1`), özel A/B/C blokları (`10.0.0.1`, `172.16.0.1`, `192.168.1.1`), genel DNS (`8.8.8.8`, `1.1.1.1`), sıfır adres (`0.0.0.0`), broadcast (`255.255.255.255`), IPv6 loopback (`::1`), link-local (`fe80::1`) ve tam hex adresler üzerinde Go `net.IP` ile PostgreSQL `INET` tipi %100 eşitlikle doğrulandı.

### 4. Commit: `test(store): add connection pool stress test with 100 goroutines` (`f7ab8d9`)
* **Yüksek Eşzamanlılık Stres Testi (`TestIntegration_ConnectionPoolStressAndLeakVerification`):** [`control-plane/internal/store/stress_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/stress_test.go) içerisinde 100 eşzamanlı worker goroutine, maksimum 25 bağlantı ile sınırlandırılmış `pgxpool.Pool` havuzuna karşı serbest bırakıldı.
* **Ölçülen Metrikler:**
  * Toplam İşlem: **1000** (her worker 10 işlem: okuma, transaction yazma, WORM advisory lock ekleme, repository listeleme).
  * Başarılı İşlem: **1000 / 1000 (%100)**.
  * Hata / Zaman Aşımı: **0 / 1000 (%0.00)**.
  * En Yüksek Eşzamanlı Edinilen Bağlantı: **25 / 25** (Havuz sınırı aşılmadı).
  * **Sızıntı Denetimi (Zero Leak Guarantee):** Tüm goroutine'ler bittiğinde `pool.Stat().AcquiredConns() == 0` doğrulanarak bağlantı sızıntısı olmadığı kanıtlandı.

### 5. Commit: `build(make): add test_db and test_db_down targets and update test_all` (`e9765c9`)
* **Make Otomasyonu:** [`Makefile`](file:///home/mehmet/Rric00/Makefile) içerisine `test_db` (`docker compose -f deployments/docker/docker-compose.test.yml up -d && cd control-plane && go test -tags=integration -v ./internal/store/... -count=1`) ve `test_db_down` hedefleri eklendi; `test_all` hedefi ve `.PHONY` güncellendi.

---

## 3. Tarihsel Faz 2 Aşama 2.3 Kapanışı (Arşiv)

### 1. Commit: `feat(repo): define repository interfaces for all 7 tables` (`9e86ca3`)
* **Repository Sözleşmeleri:** [`control-plane/internal/store/repository.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository.go) içerisinde 7 tablo için Go interface'leri (`WorkspaceRepository`, `ScopeRepository`, `TargetRepository`, `CampaignRepository`, `ValidationRunRepository`, `EvidenceArtifactRepository`, `AuditLedgerRepository`) tanımlandı. Tüm metodlar iptal ve zaman aşımı desteği için `context.Context` kabul eder.
* **Hata Sentinelleri:** Standart `errors.Is` uyumlu `ErrNotFound`, `ErrDuplicateKey`, `ErrForeignKeyViolation`, `ErrInvalidState`, `ErrStateConflict`, `ErrValidation` tanımlandı.
* **Bağlantı ve İşlem Soyutlaması (`DBTX`):** `pgxpool.Pool` veya `pgx.Tx` ile şeffaf çalışabilen `DBTX` arayüzü kuruldu.
* **Tek Doğruluk Kaynağı:** [`internal/statemachine/fsm.go`](file:///home/mehmet/Rric00/control-plane/internal/statemachine/fsm.go) içerisindeki `IsValidTransition` export edilerek durum geçiş mantığı merkezileştirildi.
* **Model Doğrulamaları:** [`internal/store/models.go`](file:///home/mehmet/Rric00/control-plane/internal/store/models.go) içerisine `ValidationRun.Validate()`, SHA-256 hex doğrulaması (`isHex64`), VARCHAR sınır kontrolleri ve katı zaman aralığı denetimleri eklendi.

### 2. Commit: `feat(repo): implement WorkspaceRepo with pgx CRUD operations` (`4060aa5`)
* **CRUD Operasyonları:** [`control-plane/internal/store/repository/workspace.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/workspace.go) içerisinde `Create`, `GetByID`, `GetByName`, `List`, `Delete` operasyonları pgx parametrik sorgularıyla kodlandı.
* **Hata Kodu Dönüşümleri:** PostgreSQL `23505` (unique constraint) hatası `ErrDuplicateKey`, `23503` (foreign key) hatası `ErrForeignKeyViolation` olarak eşlendi.
* **Test Altyapısı:** Canlı PostgreSQL gereksinimi olmadan transaction ve satır tarama senaryolarını simüle eden `mockDB`, `mockTx` ve `mockRows` harness'ı kuruldu.

### 3. Commit: `feat(repo): implement ScopeRepo with JSONB marshaling for CIDRs and blacklists` (`1ff90ac`)
* **JSONB Tip Dönüşümü:** [`control-plane/internal/store/repository/scope.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/scope.go) içerisinde `allowed_cidrs` ve `blacklisted_ips` alanları Go `[]string` ile PostgreSQL `JSONB` arasında hatasız serileştirildi.
* **Fail-Closed Politika:** Boş CIDR listesi, geçersiz CIDR/IP formatları ve ters zaman pencereleri (`window_end <= window_start`) veritabanına gitmeden `ErrValidation` ile engellendi.
* **Birim Testleri:** JSONB round-trip doğruluğu, foreign key reddi ve zaman penceresi testleri yazıldı.

### 4. Commit: `feat(repo): implement TargetRepo with INET type conversion for net.IP` (`adc4154`)
* **INET Çift Yönlü Çözümleme:** [`control-plane/internal/store/repository/target.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/target.go) içerisinde Go `net.IP` tipi PostgreSQL `INET` tipine dönüştürüldü; okuma esnasında `net.ParseIP` ve CIDR son ekli adresler için `net.ParseCIDR` fallback'i sağlandı.
* **Boş Dilim ve Zaman Koruması:** `net.IP{}` boş bayt dilimleri ve sıfır zaman damgaları engellendi.
* **Birim Testleri:** IPv4/IPv6 çözünürlüğü ve bağımlı run varlığında silme kısıtı (`RESTRICT`) test edildi.

### 5. Commit: `feat(repo): implement CampaignRepo with status update and timestamp management` (`75e2c29`)
* **Yaşam Döngüsü Durumları:** [`control-plane/internal/store/repository/campaign.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/campaign.go) içerisinde durum güncellemeleri (`CREATED`, `ACTIVE`, `PAUSED`, `COMPLETED`, `ABORTED`) CHECK constraint ile uyumlu şekilde yönetildi.
* **Otomatik ve Açık Zaman Damgaları:** `UpdateStatus` durum değişiminde `started_at` ve `finished_at` alanlarını otomatik yönetirken, `SetStarted` ve `SetFinished` açık zaman damgası belirleme imkanı sundu.

### 6. Commit: `feat(repo): implement ValidationRunRepo with SELECT FOR UPDATE state sync` (`6ce4287`)
* **Pessimistic Locking:** [`control-plane/internal/store/repository/validation_run.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/validation_run.go) içerisinde `UpdateState` metodu `SELECT FOR UPDATE` ile satır düzeyinde kilit alarak eşzamanlı worker yarış durumlarını önledi.
* **State Drift Koruması:** DB'deki anlık durum ile beklenen `expectedState` uyuşmazlığında işlem derhal `Rollback` edilerek `ErrStateConflict` fırlatıldı.
* **Hızlı Red:** Geçersiz geçişler veritabanına sorgu atılmadan `statemachine.IsValidTransition` ile engellendi.
* **Durum ve Hata Metodları:** `SetCleanupVerified`, `SetError`, `SetFinished` (negatif süre ve sıfır zaman guard'lı) eklendi.

### 7. Commit: `feat(repo): implement EvidenceArtifactRepo with SHA-256 digest search` (`cc273ee`)
* **Hexadecimal SHA-256 Bütünlüğü:** [`control-plane/internal/store/repository/evidence.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/evidence.go) içerisinde digest'in tam 64 onaltılık karakterden oluştuğu doğrulandı.
* **İndeksli Arama:** `idx_evidence_sha256` indeksini kullanan `GetBySHA256` sorgusu yazıldı.
* **Aggregate Fabrikası:** [`repositories.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/repositories.go) altında tüm 7 repository'yi kapsayan `NewRepositories(db)` fonksiyonu sağlandı.

---

## 3. Tarihsel Faz 1 Kapanışı (Arşiv)

Rric00 Master Mimari Planı ([`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md), [`plan/EPHEMERAL_RUNNER.md`](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md), [`plan/WIRE_PROTOCOL.md`](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md)) doğrultusunda Faz 1 kapsamındaki tüm görevler eksiksiz tamamlanmış, birim testleri ve sanitizer kontrollerinden geçirilmiştir.

4 ardışık modüler commit ile gerçekleştirilen adımlar aşağıda özetlenmiştir:

---

## 2. Dört Aşamalı Commit Detayları

### 1. Commit: `feat(proto): generate Go protobuf and gRPC contracts for orchestrator and evidence`
* **Protobuf & gRPC Kod Üretimi:** [`api/proto/v3/orchestrator.proto`](file:///home/mehmet/Rric00/api/proto/v3/orchestrator.proto) ve [`api/proto/v3/evidence.proto`](file:///home/mehmet/Rric00/api/proto/v3/evidence.proto) dosyalarından Go sınıfları ve gRPC arayüzleri üretilerek [`control-plane/pkg/proto/v3/`](file:///home/mehmet/Rric00/control-plane/pkg/proto/v3/) dizinine yerleştirildi.
* **Birim Testleri:** [`control-plane/pkg/proto/v3/proto_test.go`](file:///home/mehmet/Rric00/control-plane/pkg/proto/v3/proto_test.go) yazılarak görev atama (`TaskAssignment`), kanıt parçası (`EvidenceChunk`) serileştirme/ayrıştırma ve gRPC sunucu arayüzü doğrulaması yapıldı.
* **Make Entegrasyonu:** Kök `Makefile` içerisine otomatik proto derleme hedefi (`make proto`) eklendi.

### 2. Commit: `feat(protocol): implement Wire Protocol v3 binary frame encoder and decoder in Go`
* **İkili Çerçeve Ayrıştırıcı (Binary Frame Codec):** C Runner'ın 32-baytlık `frame_header_t` yapısına bayt-bayt tam eşleşen Go `Header` yapısı ve Big-Endian kodlayıcı/çözücü kodlandı ([`control-plane/pkg/protocol/frame.go`](file:///home/mehmet/Rric00/control-plane/pkg/protocol/frame.go)).
* **RFC 8439 Deterministik Nonce:** Stream ID, gönderici rol biti (CP = 0, Runner = 1) ve 64-bit artan sayaç ile çarpışmasız nonce üreticisi Go tarafında yazıldı.
* **RFC 6479 Anti-Replay Penceresi:** 64-paket kayar pencereli tekrar saldırısı (replay attack) önleme mekanizması Go'ya taşındı.
* **Birim Testleri:** [`control-plane/pkg/protocol/frame_test.go`](file:///home/mehmet/Rric00/control-plane/pkg/protocol/frame_test.go) ile round-trip serileştirme, bozuk sihirli sayı tespiti ve replay engelleme %100 doğrulandı.

### 3. Commit: `feat(runner): implement in-memory execution via memfd_create and fexecve`
* **RAM Üzerinde Çalıştırma (Zero Disk Footprint):** [`runner/include/executor.h`](file:///home/mehmet/Rric00/runner/include/executor.h) ve [`runner/src/executor.c`](file:///home/mehmet/Rric00/runner/src/executor.c) içine `executor_run_memfd` fonksiyonu eklendi.
* **Sıfır Dosya Sistemi İzi:** Doğrulama komutları ve script payload'ları diske (`/tmp`) asla yazılmamakta; Linux çekirdeğinin `memfd_create()` sistem çağrısı ve `fexecve()` ile doğrudan RAM üzerinden anonim dosya tanımlayıcısı ile çalıştırılmaktadır.
* **Ortak Kilitlenmesiz Reaping Helper:** Pipe okuma ve alt süreç itlaf döngüsü ortak `executor_drain_and_reap` fonksiyonu ile birleştirildi; `poll()` tabanlı deadlock koruması korundu.
* **Birim Testi:** [`runner/tests/test_executor.c`](file:///home/mehmet/Rric00/runner/tests/test_executor.c) içerisine `test_memfd_in_memory_execution` eklenerek dosyasız script çalıştırma başarıyla doğrulandı.

### 4. Commit: `feat(build): add static build pipeline for runner and finalize Phase 1 roadmap`
* **Sıfır Dinamik Bağımlılık (Static Linking):** [`runner/Makefile`](file:///home/mehmet/Rric00/runner/Makefile) ve kök [`Makefile`](file:///home/mehmet/Rric00/Makefile) içerisine `static` (`-static` + `strip`) ve `musl` hedefleri eklendi.
* **Bağımsız Probe İkili Dosyası:** Üretilen `rico-runner` ikili dosyasının `ldd` denetiminde hiçbir paylaşımlı kütüphane (`.so`) veya glibc bağımlılığı olmadığı (`statically linked`) kesinleştirildi.
* **Yol Haritası Güncellemesi:** [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md) Gantt şeması ve Faz 1 maddeleri "Tamamlandı" olarak güncellendi. Faz 2 (PostgreSQL 5099 DDL & WORM Kanıt Defteri) aktif duruma getirildi.

---

## 3. Test ve Doğrulama Özeti

Tüm test katmanları hatasız geçmektedir:

```bash
# 1. Go Control Plane Testleri (Race & Unit)
cd control-plane && go test -v ./...
  ✓ internal/evidence (WORM hash chain & tamper detection)
  ✓ internal/jobqueue (Token bucket CIDR limiter)
  ✓ internal/scope (Fail-closed gatekeeper)
  ✓ internal/statemachine (Validation lifecycle FSM)
  ✓ internal/store (Strict Port 5099 PostgreSQL connection string)
  ✓ pkg/proto/v3 (Protobuf task assignment & evidence serialization)
  ✓ pkg/protocol (Wire Protocol v3 32-byte header & sliding replay window)

# 2. C Ephemeral Runner Testleri
make -C runner test
  ✓ test_arena (Bounded memory arena allocation & wipe)
  ✓ test_protocol (Wire Protocol frame parser & anti-replay)
  ✓ test_executor (Fork/pipe capture, timeout killing & memfd in-memory execution)

# 3. AddressSanitizer & UndefinedBehaviorSanitizer
make -C runner test_asan
  ✓ 0 memory leak, 0 buffer overflow, 0 undefined behavior

# 4. Statik İkili Dosya Doğrulaması
make runner_static
  -> runner/bin/rico-runner: ELF 64-bit LSB executable, statically linked, stripped
```

---

## 4. Faz 2'ye Geçiş

Faz 1'in %100 tamamlanmasıyla birlikte bir sonraki aşama **Faz 2: Veri Katmanı ve Kriptografik Kanıt Modeli (PostgreSQL 5099 DDL, Migrations ve WORM Kanıt Defteri Entegrasyonu)** olarak belirlenmiştir.
