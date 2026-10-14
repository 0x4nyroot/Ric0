# ⚙️ Rric00 (Rico) — Faz 4: Orkestrasyon, Kapsam Denetimi, FSM ve Eklenti Manifest Şartnamesi

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (24 Atomik Commit / %50 - %50)

> **Tarih:** 2026-10-14  
> **Branch:** `refactor/production-readiness`  
> **Aşama:** Faz 4 — Orkestrasyon Çekirdeği, Fail-Closed Scope Gatekeeper, YAML Manifest Şeması, Öncelikli İş Kuyruğu & Worker Havuzu, Token Bucket Hız Sınırlayıcı, Sonlu Durum Makinesi (FSM) Muhafızları, Kanıt Alma (Ingest) ve C Runner Kapsam Doğrulaması  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (Mehmet):** Control Plane Orkestrasyon, Öncelikli İş Kuyruğu, Worker Havuzu, FSM Kilit Muhafızları, REST API & Eşzamanlılık Testleri  
> - **Geliştirici 2 (0x4nyroot):** Scope Gatekeeper & Token İmzalayıcı, YAML Manifest Şeması & Doğrulayıcı, Kanıt Ayrıştırıcı (Ingester), C Runner Kapsam & Sıfır Kalıntı Denetimi  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Mühendislik Dürüstlüğü)  
> **Referans Şartnameler:**  
> - [`plan/CONTROL_PLANE.md`](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md)  
> - [`plan/PLUGIN_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/PLUGIN_SPECIFICATION.md)  
> - [`plan/ARCHITECTURE.md`](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md)  
> - [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md)  
> - [`plan/EPHEMERAL_RUNNER.md`](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md)  
> - [`plan/WIRE_PROTOCOL.md`](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md)  
> - [`plan/STORAGE_AND_EVIDENCE.md`](file:///home/mehmet/Rric00/plan/STORAGE_AND_EVIDENCE.md)  
> - [`plan/THREAT_MODEL.md`](file:///home/mehmet/Rric00/plan/THREAT_MODEL.md)  
> - [`plan/TESTING_AND_VERIFICATION.md`](file:///home/mehmet/Rric00/plan/TESTING_AND_VERIFICATION.md)

---

## 1. Faz 4 Kapsamının Genişliği ve Mimari Zorunluluklar

Faz 4, Rric00 platformunun "hareketsiz durumdaki parçalarını (depolama, wire protokolü ve ham C çalıştırıcısı)" yaşayan, güvenli, kurumsal seviyede orkestre edilen bir doğrulama fabrikasına dönüştürür.

Bu faz yalnızca basit bir iş dağıtıcısı değildir; bünyesinde 6 kritik alt sistemi barındırır:
1. **Scope Gatekeeper & Cryptographic Token Signer:** Ağ sınırlarını (CIDR), karalisteleri, zaman pencerelerini denetleyen ve Control Plane Ed25519 master anahtarıyla imzalanmış `signed_scope_token` üreten fail-closed güvenlik bekçisi.
2. **YAML Manifest Şeması & Doğrulayıcı:** [`plan/PLUGIN_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/PLUGIN_SPECIFICATION.md) standardında belirtilen eklenti sözleşmesini (MITRE ATT&CK taksonomisi, OS/Arch gereksinimleri, yetki seviyesi, güvenlik kontratı, zorunlu temizlik kuralları ve beklenen kanıt şeması) statik ve dinamik olarak doğrulayan motor.
3. **Öncelikli İş Kuyruğu (Priority Job Queue) & Bounded Worker Pool:** Acil durum ve yüksek öncelikli görevleri sıralayan, eşzamanlılığı sınırlayan (bounded goroutine pool) ve backpressure sağlayan kuyruk mimarisi.
4. **Token Bucket Hız Sınırlayıcı (Rate Limiter):** Hedef kurumsal ağların güvenlik testleri sırasında çökmesini veya DoS durumuna düşmesini engelleyen, IPv4 (/24) ve IPv6 (/64) alt ağ başına hız sınırlarını denetleyen mekanizma.
5. **FSM Yaşam Döngüsü ve Kalıcılık Güvenliği:** `PENDING` -> `SCOPE_VALIDATING` -> `QUEUED` -> `DISPATCHED` -> `RUNNING` -> `EVIDENCE_COLLECTED` -> `CLEANED_UP` -> `COMPLETED` geçişlerini PostgreSQL 5099 üzerinde satır düzeyinde kilitle (`SELECT FOR UPDATE`) yöneten durum makinesi muhafızları (`guards`).
6. **C Ephemeral Runner Kapsam & Sıfır Kalıntı Doğrulaması:** Hedef sistemde çalışan C probe'un imzalanmamış görevleri derhal reddetmesi, bellek alanını sıfırlaması (`explicit_bzero`), alt süreçleri reap etmesi ve `/tmp` artıklarını denetleyip temizlik kanıtı üretmesi.

Bu devasa mimari sorumluluk, **12 commit'lik dar bir planla geçiştirilemez**. Kod kalitesi, test edilebilirlik, modülerlik ve atomik izlenebilirlik için Faz 4 **toplam 24 atomik commit** olarak tasarlanmıştır.

---

## 2. Sistem Mimarisi ve Uçtan Uca Doğrulama Akışı

```mermaid
flowchart TD
    subgraph Ingress ["1. API & Doğrulama Kabul"]
        API["REST / gRPC Gateway<br/>(cmd/rico-server/api.go)"]
        ManifestVal["YAML Manifest Doğrulayıcı<br/>(internal/manifest/validator.go)"]
        API --> ManifestVal
    end

    subgraph ScopeBoundary ["2. Fail-Closed Kapsam & İmzalama"]
        Gatekeeper["Scope Gatekeeper<br/>(internal/scope/gatekeeper.go)"]
        TokenSigner["Ed25519 Token Signer<br/>(internal/scope/token_signer.go)"]
        ManifestVal --> Gatekeeper
        Gatekeeper -->|"Kapsam Onaylandı"| TokenSigner
        Gatekeeper -->|"İhlal (Fail-Closed)"| AbortEarly["🛑 403 Forbidden<br/>SCOPE_VIOLATION"]
    end

    subgraph QueueLayer ["3. Öncelikli Kuyruk & Hız Denetimi"]
        JobQueue["Priority Job Queue<br/>(internal/jobqueue/queue.go)"]
        RateLimiter["Subnet Token Bucket<br/>(internal/jobqueue/rate_limiter.go)"]
        WorkerPool["Bounded Worker Pool (N=32)<br/>(internal/jobqueue/worker_pool.go)"]
        TokenSigner --> JobQueue
        JobQueue --> RateLimiter
        RateLimiter --> WorkerPool
    end

    subgraph Orchestration ["4. FSM & Durum Senkronizasyonu (Port 5099)"]
        FSM["Persistent FSM & Guards<br/>(internal/statemachine)"]
        OrchestratorCore["Orchestrator Engine<br/>(internal/orchestrator)"]
        PostgresDB[("🗄️ PostgreSQL (Port 5099)<br/>ACID Durum & WORM Defteri")]
        WorkerPool --> OrchestratorCore
        OrchestratorCore <--> FSM
        FSM <-->|"SELECT FOR UPDATE"| PostgresDB
    end

    subgraph TransportLayer ["5. Wire Protocol v3 İletişimi"]
        Dispatcher["Wire Protocol v3 Dispatcher<br/>(internal/orchestrator/dispatcher.go)"]
        CRunner["⚡ C Ephemeral Runner<br/>(runner/src)"]
        OrchestratorCore --> Dispatcher
        Dispatcher ==>|"FRAME_TASK_ASSIGN (Signed Token)"| CRunner
    end

    subgraph IngestionLayer ["6. Kanıt Toplama & Defter Kaydı"]
        EvIngester["Evidence Ingester & Validator<br/>(internal/evidence)"]
        WORM["WORM Audit Ledger Service<br/>(internal/evidence/ledger_service.go)"]
        CRunner ==>|"FRAME_EVIDENCE_STREAM (JSON + SHA256)"| Dispatcher
        Dispatcher --> EvIngester
        EvIngester --> WORM
        WORM --> PostgresDB
        CRunner ==>|"FRAME_CLEANUP_ACK (Zero Residue)"| Dispatcher
    end
```

---

## 3. Mühendisler Arası Eşit Görev Dağılım Matrisi (50% / 50%)

Her iki mühendis 12'şer atomik commit ile tam paralel çalışır. Görevler mantıksal bağımlılıklarına göre eşleştirilmiştir:

```
┌──────────────────────────────────────────────┬──────────────────────────────────────────────┐
│        Mehmet (Geliştirici 1)                │        0x4nyroot (Geliştirici 2)             │
│   Control Plane, Concurrency & API           │  Scope Crypto, Manifest, Ingest & C Probe    │
├──────────────────────────────────────────────┼──────────────────────────────────────────────┤
│ 1. Priority Job Queue Core                   │ 2. Ed25519 Scope Token Signer & DTO          │
│ 3. Subnet Token Bucket Rate Limiter          │ 4. YAML Manifest Parser & Schema Spec        │
│ 5. Bounded Worker Pool & Backpressure        │ 6. Manifest Safety Contract Validator        │
│ 7. FSM Invariant Guards & State Rules        │ 8. C Runner Ed25519 Token Verifier           │
│ 9. FSM Watchdog Timer & DB Synchronization   │ 10. C Runner Scope Violation Test Harness    │
│ 11. Orchestrator Engine Core (Start/Abort)   │ 12. Evidence JSON Schema Validator           │
│ 13. Orchestrator Job Execution Pipeline      │ 14. Evidence Ingester & Multi-Chunk Reasm    │
│ 15. Orchestrator Dispatcher Session Bridge   │ 16. WORM Audit Ledger Pipeline Bridge        │
│ 17. REST API Handlers (/validations)         │ 18. C Runner Zero-Residual Cleanup Audit     │
│ 19. REST API Emergency Abort & Evidence      │ 20. C Runner Cleanup Report Framing          │
│ 21. HTTP Rate Limit & Audit Middleware       │ 22. C Runner Session Event Loop Integration  │
│ 23. Concurrency Race & Stress Suite (-race)  │ 24. End-to-End Interop & Valgrind Zero-Leak  │
└──────────────────────────────────────────────┴──────────────────────────────────────────────┘
```

---

## 4. 24 Atomik Commit Ayrıntılı Mühendislik Şartnamesi

### [BLOK 1] Kapsam Tokenı ve Öncelikli Kuyruk Temeli

#### Commit 1: `feat(jobqueue): implement thread-safe priority job queue with deduplication` (Mehmet)
- **Dosyalar:** `control-plane/internal/jobqueue/queue.go`, `queue_test.go`
- **Sorumluluk:**
  - `Priority` enum: `PriorityEmergency (0)`, `PriorityHigh (1)`, `PriorityNormal (2)`, `PriorityLow (3)`.
  - `ValidationJob` struct: `RunID`, `CampaignID`, `TargetID`, `ScopeID`, `TargetIP`, `PluginID`, `Priority`, `SignedScopeToken`, `Payload`, `Timeout`, `CreatedAt`.
  - `container/heap` tabanlı minimum-heap öncelik kuyruğu.
  - `jobMap map[string]*ValidationJob` ile tekilleştirme (deduplication) ve $O(1)$ indeksleme.
  - Bounded kapasite denetimi (`capacity` aşımında `ErrQueueFull` hatası).
  - İptal edilebilir `Pop(ctx context.Context)` ve `notifyChan` sinyal mekanizması.

#### Commit 2: `feat(scope): implement Ed25519 cryptographic scope token signer and verifier` (0x4nyroot)
- **Dosyalar:** `control-plane/internal/scope/token_signer.go`, `token_signer_test.go`
- **Sorumluluk:**
  - `ScopeTokenPayload`: `TaskID`, `ScopeID`, `TargetIP`, `PluginID`, `ValidUntil (Unix timestamp)`, `Nonce`.
  - `SignedScopeToken`: `Payload`, `RawJSON`, `Signature (64-byte Ed25519)`.
  - `TokenSigner` struct: `masterPrivKey`, `masterPubKey`.
  - `IssueToken(taskID, scopeID, targetIP, pluginID string, validity time.Duration) (*SignedScopeToken, []byte, error)`.
  - `VerifyToken(rawJSON []byte, signature []byte) (*ScopeTokenPayload, error)` (sabit zamanlı imza ve zaman aşımı denetimi).

---

### [BLOK 2] Hız Sınırlayıcı ve YAML Manifest Şeması

#### Commit 3: `feat(jobqueue): enhance subnet token bucket rate limiter with backoff calculations` (Mehmet)
- **Dosyalar:** `control-plane/internal/jobqueue/rate_limiter.go`, `rate_limiter_test.go`
- **Sorumluluk:**
  - IPv4 (`/24`) ve IPv6 (`/64`) alt ağ ayrıştırmasını (`SubnetKey`) güçlendirme.
  - Token tükenmesi durumunda bir sonraki tokenın ne zaman hazır olacağını mikrosaniye cinsinden hesaplayan `RetryAfter(ip net.IP) time.Duration` fonksiyonu.
  - Eşzamanlı okuma/yazma kilitlerinin optimizasyonu (RWMutex double-checked locking).

#### Commit 4: `feat(manifest): define YAML manifest model and JSON schema specification` (0x4nyroot)
- **Dosyalar:** `control-plane/internal/manifest/manifest.go`, `manifest/schema.go`, `manifest/manifest_test.go`
- **Sorumluluk:**
  - [`plan/PLUGIN_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/PLUGIN_SPECIFICATION.md) YAML spesifikasyonuna birebir uyan Go veri modelleri:
    - `Manifest`: `SchemaVersion`, `Metadata`, `MitreAttack`, `Requirements`, `SafetyContract`, `Parameters`, `Cleanup`, `EvidenceContract`.
  - Gömülü JSON şeması (`schema_v3.json`) üzerinden strict YAML ayrıştırma (`gopkg.in/yaml.v3` veya `sigs.k8s.io/yaml`).
  - Bilinmeyen alanların katı reddi (`KnownFields(true)`).

---

### [BLOK 3] Worker Havuzu ve Güvenlik Sözleşmesi Doğrulayıcısı

#### Commit 5: `feat(jobqueue): implement bounded worker pool with subnet backpressure` (Mehmet)
- **Dosyalar:** `control-plane/internal/jobqueue/worker_pool.go`, `worker_pool_test.go`
- **Sorumluluk:**
  - Yapılandırılabilir $N$ goroutine'lik `WorkerPool` (varsayılan: 16).
  - Kuyruktan iş çeken ve `TargetLimiter.Allow(targetIP)` kontrolü yapan dağıtıcı döngü.
  - Token yoksa işi üstel geri çekilme (`backoff`) ile kuyrukta tutma; hedef ağ saturasyonunu önleme.
  - `Stop()` ile aktif işlerin tamamlanmasını bekleyen (graceful drain) `sync.WaitGroup` koordinasyonu.

#### Commit 6: `feat(manifest): implement safety contract and system requirements validator` (0x4nyroot)
- **Dosyalar:** `control-plane/internal/manifest/validator.go`, `validator_test.go`
- **Sorumluluk:**
  - `SafetyContract` denetleyicisi: `timeout_seconds` sınırları (5s - 300s), `reversibility` ('full' | 'partial' | 'read_only'), `impact_level` ('low' | 'medium' | 'high').
  - `MitreAttack` geçerlilik denetimi (Taktik TAxxxx, Teknik Txxxx format denetimi).
  - `Requirements` denetimi: Hedef OS (`linux`), Mimari (`x86_64`, `aarch64`), `privileges_required` ('user' | 'root').
  - `Cleanup` zorunluluk denetimi (`mandatory: true` olmayan eklentileri derhal reddetme).

---

### [BLOK 4] FSM Muhafızları ve C Runner Kapsam Doğrulayıcısı

#### Commit 7: `feat(statemachine): implement state transition guards and invariant enforcers` (Mehmet)
- **Dosyalar:** `control-plane/internal/statemachine/guards.go`, `guards_test.go`
- **Sorumluluk:**
  - FSM durum kurallarını doğrulayan kesin koşul denetleyicileri:
    - `GuardScopeValidated`: Görevin onaylı bir `SignedScopeToken` taşıdığını denetler.
    - `GuardDispatched`: Görevin aktif bir `WireSession` üzerinden gönderildiğini denetler.
    - `GuardCleanupMandatory`: `STATE_RUNNING` veya `STATE_EVIDENCE_COLLECTED` durumundan doğrudan `STATE_COMPLETED`'e geçişi engeller (`ErrCleanupRequired`).
    - `GuardTerminal`: Terminal durumların (`COMPLETED`, `FAILED`, `ABORTED`) geri döndürülemezliğini garanti eder.

#### Commit 8: `feat(runner/scope): implement in-situ Ed25519 scope token verification in C` (0x4nyroot)
- **Dosyalar:** `runner/include/scope.h`, `runner/src/scope.c`
- **Sorumluluk:**
  - C Ephemeral Runner için `runner_scope_verify_and_parse()` fonksiyonu.
  - JSON içindeki `valid_until` zaman damgasını yerel sistem saati ile karşılaştırma.
  - Token yükü üzerindeki 64-baytlık Ed25519 imzasını `crypto_verify_ed25519()` ile doğrulama.
  - Fail-Closed: İmza hatası veya zaman aşımında anında `-1` dönerek yürütmeyi durdurma.

---

### [BLOK 5] FSM Watchdog ve C Runner Kapsam Testleri

#### Commit 9: `feat(statemachine): implement persistent FSM watchdog timer and crash recovery` (Mehmet)
- **Dosyalar:** `control-plane/internal/statemachine/persistent_fsm.go`, `persistent_fsm_test.go`
- **Sorumluluk:**
  - `STATE_RUNNING` durumunda kalan görevler için yapılandırılabilir zaman aşımı (watchdog) mekanizması.
  - Zaman aşımı dolduğunda veritabanında satır kilidi (`SELECT FOR UPDATE`) alarak durumu otomatik `STATE_TIMEOUT` -> `STATE_CLEANUP_ORDERED` adımlarına taşıma.
  - Süreç çöküşü (crash) sonrası veritabanından son bilinen durumu kurtaran `RecoverOrphanRuns` metodu.

#### Commit 10: `test(runner/scope): add C scope token verification and tamper rejection test harness` (0x4nyroot)
- **Dosyalar:** `runner/tests/test_scope.c`, `runner/Makefile`
- **Sorumluluk:**
  - Geçerli imzalı token doğrulama testi.
  - Tahrif edilmiş JSON payload reddi testi (1 bayt değiştirildiğinde fail-closed kontrolü).
  - Yanlış public key ile imza reddi testi.
  - Süresi dolmuş token (`valid_until < now`) zaman aşımı testi.
  - Bellek arenası sızıntı denetimi.

---

### [BLOK 6] Orkestratör Çekirdeği ve Kanıt Şema Doğrulayıcısı

#### Commit 11: `feat(orchestrator): implement validation orchestrator core lifecycle (start/abort)` (Mehmet)
- **Dosyalar:** `control-plane/internal/orchestrator/orchestrator.go`, `orchestrator_test.go`
- **Sorumluluk:**
  - `Orchestrator` struct tanımı ve kurucu fonksiyonu (`NewOrchestrator`).
  - `StartValidation(ctx, req)` metodu:
    1. Veritabanında `validation_runs` kaydı oluşturur (`STATE_PENDING`).
    2. `ScopeService.EvaluateTarget` ile CIDR/Zaman kontrolü yapar. İhlalde `STATE_ABORTED`'e geçer ve hata döner.
    3. `TokenSigner.IssueToken` ile imzalı token üretir.
    4. FSM durumunu `STATE_QUEUED` yapar ve `PriorityJobQueue`'ya ekler.
  - `AbortValidation(ctx, runID, reason)`: Acil durum killswitch tetiği.

#### Commit 12: `feat(evidence): implement evidence JSON schema and checksum validator` (0x4nyroot)
- **Dosyalar:** `control-plane/internal/evidence/validator.go`, `validator_test.go`
- **Sorumluluk:**
  - Runner'dan gelen `EvidenceChunkPayload` JSON formatını denetleme.
  - Base64 kodlu çıktıyı çözme ve çözülen verinin SHA-256 özetini sabit zamanlı (`subtle.ConstantTimeCompare`) doğrulama.
  - Bozuk sağlama özeti veya hatalı JSON durumunda `ErrEvidenceChecksumMismatch` hatası üretme.

---

### [BLOK 7] Görev Yürütme Hattı ve Kanıt Ayrıştırıcı (Ingester)

#### Commit 13: `feat(orchestrator): implement worker execution pipeline with active wire session binding` (Mehmet)
- **Dosyalar:** `control-plane/internal/orchestrator/orchestrator.go`
- **Sorumluluk:**
  - `JobHandler` arayüzünü gerçekleştiren `ExecuteJob(ctx, job)` metodu.
  - Hedef IP'ye ait bağlı ve kimliği doğrulanmış `WireSession`'ı bulma.
  - FSM durumunu `STATE_DISPATCHED` yapma.
  - `WireSession.SendTaskAssign` ile imzalı token ve yükü iletme.
  - `FRAME_TASK_ACK` yanıtını bekleme ve FSM'yi `STATE_RUNNING` durumuna geçirme.

#### Commit 14: `feat(evidence): implement evidence ingester and multi-chunk reassembly` (0x4nyroot)
- **Dosyalar:** `control-plane/internal/evidence/ingester.go`, `ingester_test.go`
- **Sorumluluk:**
  - `EvidenceIngester` struct tanımı (`evidenceRepo`, `ledgerSvc`).
  - `IngestChunk(ctx, runID, chunk)` metodu:
    - Çok parçalı (multi-chunk) kanıt akışlarını birleştirme (`total_chunks` denetimi).
    - `evidence_artifacts` tablosuna INSERT işlemi yapma (`raw_output`, `sha256_digest`, `metadata`).

---

### [BLOK 8] Oturum Köprüsü ve WORM Defter Entegrasyonu

#### Commit 15: `feat(orchestrator): integrate wire session events and cleanup ordering loop` (Mehmet)
- **Dosyalar:** `control-plane/internal/orchestrator/session_bridge.go`
- **Sorumluluk:**
  - Kanıt alındıktan sonra FSM durumunu `STATE_EVIDENCE_COLLECTED` yapma.
  - Runner'a `FRAME_CLEANUP_ORDER` çerçevesini gönderme ve FSM'yi `STATE_CLEANUP_ORDERED` yapma.
  - `FRAME_CLEANUP_ACK` yanıtını bekleme; temizlik başarılıysa FSM'yi `STATE_COMPLETED` yapıp oturumu sonlandırma (`FRAME_TERMINATE`).
  - Hata veya zaman aşımında acil temizlik protokolünü işletme.

#### Commit 16: `feat(evidence): link evidence ingestion and validation events to WORM audit ledger` (0x4nyroot)
- **Dosyalar:** `control-plane/internal/evidence/ingester.go`
- **Sorumluluk:**
  - Her onaylanan kanıt parçası için `LedgerService.RecordEvent` çağrısı yaparak PostgreSQL 5099 WORM defterine mikrosaniye zaman damgalı blok ekleme.
  - Olay tipleri: `EVIDENCE_CAPTURED`, `CLEANUP_VERIFIED`, `RUN_COMPLETED`, `SCOPE_VIOLATION`.
  - Blok hash zincirleme bütünlüğünü anlık teyit etme (`InlineVerify`).

---

### [BLOK 9] REST API Doğrulama Başlatma ve C Sıfır Kalıntı Denetimi

#### Commit 17: `feat(server/api): implement validation creation and status query REST endpoints` (Mehmet)
- **Dosyalar:** `control-plane/cmd/rico-server/api.go`, `api_test.go`
- **Sorumluluk:**
  - `POST /api/v1/validations`: Kampanya ID, Hedef ID ve Eklenti parametrelerini alıp `Orchestrator.StartValidation` çağıran handler.
  - `GET /api/v1/validations/{id}`: Doğrulama koşumunun güncel durumunu, süre bilgisini ve hata detayını dönen JSON API.
  - Giriş DTO'ları ve JSON şema doğrulama katmanı.

#### Commit 18: `feat(runner/cleanup): implement in-situ zero-residual verification in C` (0x4nyroot)
- **Dosyalar:** `runner/include/cleanup.h`, `runner/src/cleanup.c`
- **Sorumluluk:**
  - `runner_cleanup_verify_residual()` fonksiyonu:
    1. Alt süreç tablosunu kontrol etme; zombi veya yetim süreç varsa `SIGKILL` ile temizleme (`waitpid`).
    2. `/dev/shm` ve `/tmp` dizinlerinde test esnasında açılmış geçici dosyaları tarama ve yok etme.
    3. Bellek arenasını `explicit_bzero` ile sıfırlama.
  - Kalıntı durumunu `0 (temiz)` veya hata kodu olarak raporlama.

---

### [BLOK 10] REST API İptal/Kanıt Uç Noktaları ve C Temizlik Raporu

#### Commit 19: `feat(server/api): implement emergency abort and evidence download REST endpoints` (Mehmet)
- **Dosyalar:** `control-plane/cmd/rico-server/api.go`
- **Sorumluluk:**
  - `POST /api/v1/validations/{id}/abort`: Çalışan bir doğrulamayı derhal durduran ve killswitch sinyali gönderen handler.
  - `GET /api/v1/evidence/{run_id}`: Doğrulama sırasında toplanan kanıt artifact'larını ve WORM defter hash özetini dönen handler.

#### Commit 20: `feat(runner/cleanup): format structured cleanup report in FRAME_CLEANUP_ACK` (0x4nyroot)
- **Dosyalar:** `runner/src/cleanup.c`, `runner/src/session.c`
- **Sorumluluk:**
  - `FRAME_CLEANUP_ACK` çerçevesi içine yapılandırılmış JSON raporu ekleme:
    `{"task_id":"...","cleanup_success":true,"system_residue_detected":false,"duration_ms":4}`.
  - ChaCha20-Poly1305 ile şifreleyerek Control Plane'e iletme.

---

### [BLOK 11] API Middleware ve C Runner Olay Döngüsü Entegrasyonu

#### Commit 21: `feat(server/api): implement rate limiting, panic recovery, and audit log middleware` (Mehmet)
- **Dosyalar:** `control-plane/cmd/rico-server/middleware.go`, `middleware_test.go`
- **Sorumluluk:**
  - API uç noktalarına gelen istekleri koruyan Token Bucket HTTP middleware'i.
  - HTTP panik kurtarma (`recover()`) ve yapılandırılmış JSON hata yanıtları.
  - Her gelen API çağrısını WORM defter formatında loglayan denetim middleware'i.

#### Commit 22: `feat(runner): wire signed scope validation and cleanup telemetry into session loop` (0x4nyroot)
- **Dosyalar:** `runner/src/session.c`, `runner/src/main.c`
- **Sorumluluk:**
  - `runner_session_run_client` içinde `FRAME_TASK_ASSIGN` alındığında:
    1. Yük içindeki `signed_scope_token` ayrıştırılır ve `runner_scope_verify_and_parse` ile Ed25519 doğrulaması yapılır.
    2. Geçersizse `FRAME_TASK_ACK` içine `SCOPE_VIOLATION` hatası yazılarak yürütme engellenir.
    3. Geçerliyse `memfd` üzerinden yürütülür, kanıt basılır ve ardından temizlik onayı (`FRAME_CLEANUP_ACK`) gönderilerek süreç temiz kapatılır.

---

### [BLOK 12] Entegrasyon, Yarış Koşulu ve Bellek Sızıntısı Doğrulaması

#### Commit 23: `test(orchestrator): implement concurrent stress and data race verification suite` (Mehmet)
- **Dosyalar:** `control-plane/internal/orchestrator/stress_test.go`
- **Sorumluluk:**
  - 100 eşzamanlı doğrulama isteği ile `PriorityJobQueue`, `WorkerPool` ve `TargetLimiter` stres testi.
  - `go test -race ./...` ile sıfır data race garantisi.
  - PostgreSQL 5099 üzerinde eşzamanlı FSM durum geçişlerinde satır kilidi (`SELECT FOR UPDATE`) çakışmasızlık doğrulaması.

#### Commit 24: `test(interop): add end-to-end TCP validation lifecycle test and Valgrind verification` (0x4nyroot)
- **Dosyalar:** `control-plane/internal/orchestrator/e2e_test.go`, `runner/tests/test_e2e_lifecycle.c`, `runner/Makefile`
- **Sorumluluk:**
  - Canlı TCP soketi ve PostgreSQL 5099 üzerinde uçtan uca doğrulama: REST API -> Gatekeeper -> Token Signer -> Queue -> Worker -> Wire Protocol v3 -> C Runner (Scope Doğrulama + memfd + Cleanup) -> Ingester -> WORM Ledger.
  - `valgrind --leak-check=full` ile C Runner sürecinde 0 bayt sızıntı (`definitely lost: 0`) doğrulaması.
  - CI/CD Makefile hedeflerinin güncellenmesi.

---

## 5. Başarı ve Kabul Kriterleri (Doğrulama Standartları)

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) kuralları gereğince Faz 4'ün tamamlanmış sayılması için aşağıdaki kriterlerin ampirik olarak kanıtlanması zorunludur:

1. **Kapsam İhlali Toleransı:** **%0.00 (Sıfır Tolerans)**. Kapsam dışı veya imzasız tek bir görev dahi ne Control Plane'de kuyruğa girebilir ne de Runner üzerinde yürütülebilir.
2. **Kalıntısızlık (Zero Residue):** Test sonrası hedef makinede hiçbir dosya (`/tmp`, `/dev/shm`) ve hiçbir yetim süreç bırakılamaz.
3. **Bellek Güvenliği:** Valgrind çıktısında `definitely lost: 0`, `indirectly lost: 0` olmalıdır.
4. **Veri Yarışması:** `go test -race ./...` komutu sıfır uyarı ile geçmelidir.
5. **Veritabanı Uyumu:** Tüm bağlantılar kesinlikle **`5099`** portu üzerinden PostgreSQL'e bağlanmalıdır.
6. **Kanıt Kesinliği (Evidence Fidelity):** Üretilen tüm kanıtların SHA-256 sağlama özetleri PostgreSQL 5099 WORM defterinde zincirleme olarak doğrulanabilmelidir.
