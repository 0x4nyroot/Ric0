# 🛡️ Rric00 (Rico) — Faz 6: Üretim Seviyesi Doğrulama, Bellek Güvenliği ve CI/CD Sertleştirme

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (20 Atomik Commit / %50 - %50)

> **Tarih:** 2026-10-16  
> **Branch:** `refactor/production-readiness`  
> **Aşama:** Faz 6 — Valgrind / ASan Bellek Denetimleri, İzole Ağ Ortamlarında (Docker + Linux netns) Eşzamanlı Yük ve Hata Enjeksiyonu Testleri, Protokol Fuzzing (AFL++/libFuzzer), Otomatik CI/CD Pipeline, Performans Profilleme, Regresyon Süiti ve Üretim Seviyesi Sertleştirme  
> **Geliştirici Ekip:**  
>
> - **Geliştirici 1 (0x4nyroot):** 1. ile 10. commit arası (Go CP Race Detector, C Runner Valgrind & ASan, Concurrency Stress & Backpressure, CI/CD Pipeline Otomasyonu, Docker E2E Ortamı, Linux netns İzole Ağ Simülasyonu, REST API Yük Testi, Wire Protocol v3 AFL++/libFuzzer)  
> - **Geliştirici 2 (Mehmet8-Dev):** 11. ile 20. commit arası (PostgreSQL 5099 Hata Enjeksiyonu, TCP/Runner Crash Chaos Testleri, Go pprof Profilleme, C Runner Başlatma Benchmark, Python Eklenti Regresyon & Sandbox Escape Testleri, Statik Analiz Kapıları, THREAT_MODEL Doğrulaması, Üretim Hazırlığı Raporu ve Final E2E Smoke Test)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/ghost/Masaüstü/Rric00/GEMINI.md) (PostgreSQL Port 5099, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Meşru Operasyonel Kaybı Başarı Göstermeme, Mühendislik Dürüstlüğü)  
> **Referans Şartnameler:**  
> - [`plan/SCOPE.md`](file:///home/ghost/Masaüstü/Rric00/plan/SCOPE.md)  
> - [`plan/TESTING_AND_VERIFICATION.md`](file:///home/ghost/Masaüstü/Rric00/plan/TESTING_AND_VERIFICATION.md)  
> - [`plan/ARCHITECTURE.md`](file:///home/ghost/Masaüstü/Rric00/plan/ARCHITECTURE.md)  
> - [`plan/CONTROL_PLANE.md`](file:///home/ghost/Masaüstü/Rric00/plan/CONTROL_PLANE.md)  
> - [`plan/EPHEMERAL_RUNNER.md`](file:///home/ghost/Masaüstü/Rric00/plan/EPHEMERAL_RUNNER.md)  
> - [`plan/WIRE_PROTOCOL.md`](file:///home/ghost/Masaüstü/Rric00/plan/WIRE_PROTOCOL.md)  
> - [`plan/STORAGE_AND_EVIDENCE.md`](file:///home/ghost/Masaüstü/Rric00/plan/STORAGE_AND_EVIDENCE.md)  
> - [`plan/THREAT_MODEL.md`](file:///home/ghost/Masaüstü/Rric00/plan/THREAT_MODEL.md)  
> - [`plan/PLUGIN_SPECIFICATION.md`](file:///home/ghost/Masaüstü/Rric00/plan/PLUGIN_SPECIFICATION.md)  
> - [`plan/DIRECTORY_STRUCTURE.md`](file:///home/ghost/Masaüstü/Rric00/plan/DIRECTORY_STRUCTURE.md)

---

## 1. Faz 6 Kapsamının Genişliği ve Mimari Zorunluluklar

Faz 1'de modüler iskelet ve C Runner çekirdeği, Faz 2'de PostgreSQL 5099 veri katmanı ve WORM kanıt defteri, Faz 3'te Wire Protocol v3 güvenli taşıma katmanı, Faz 4'te FSM orkestrasyonu ile fail-closed kapsam denetimi, Faz 5'te YAML + Python eklenti motoru ve MITRE ATT&CK doğrulama süiti tamamlanmıştır.

Şimdi sistemin **"üretim seviyesi güvencesini sağlayan son doğrulama ve sertleştirme katmanı"** inşa edilmelidir. Faz 6, Rric00 platformunun gerçek kurumsal ortamlara konuşlandırılmadan önce geçmesi gereken son kapsamlı mühendislik doğrulamasını barındırır:

1. **Valgrind & ASan Sıfır Sızıntı Doğrulaması:** C Ephemeral Runner'ın tüm yaşam döngüsü boyunca (handshake, task execution, Python bridge, cleanup) `definitely lost: 0`, `indirectly lost: 0` ve UBSan sıfır undefined behavior garantisinin ampirik kanıtlanması.
2. **Wire Protocol v3 Fuzzing (AFL++ / libFuzzer):** İkili çerçeve ayrıştırıcısının milyonlarca rastgele ve yapılandırılmış mutant paket ile crash-safe olduğunun doğrulanması.
3. **İzole Ağ Ortamlarında Stres Testi (Docker + Linux netns):** Gerçekçi ağ koşullarında (gecikme, paket kaybı, bant genişliği sınırlaması) eşzamanlı çoklu Runner bağlantısı ile Control Plane'in kararlılık ve throughput doğrulaması.
4. **Hata Enjeksiyonu ve Dayanıklılık (Chaos Engineering):** TCP bağlantı kopması, PostgreSQL 5099 erişim kaybı, disk doluluğu ve Runner süreç çöküşü gibi arıza senaryolarında platformun graceful degradation göstermesi.
5. **CI/CD Pipeline Otomasyonu:** GitHub Actions üzerinde Go race detector, C Valgrind/ASan, Python pytest, PostgreSQL 5099 entegrasyon ve Docker E2E testlerinin tam otomatik çalışması.
6. **Performans Profilleme ve KPI Doğrulaması:** Runner başlatma süresi (<15ms), API yanıt gecikmesi, kuyruk throughput ve WORM defter yazma hızının `SCOPE.md` KPI'larıyla karşılaştırılması.
7. **Güvenlik Sertleştirme Denetimi:** Tüm bileşenlerin (Go, C, Python) statik analiz araçlarıyla (golangci-lint, cppcheck/clang-tidy, bandit/ruff) taranması ve `THREAT_MODEL.md` kontrollerinin ampirik doğrulanması.

Bu kapsamlı doğrulama katmanı, **toplam 20 atomik commit (10 Blok / %50 - %50)** olarak tasarlanmıştır.

---

## 2. Sistem Doğrulama Mimarisi ve Katmanlı Test Akışı

```mermaid
flowchart TD
    subgraph L1 ["Katman 1: Birim Seviyesi Bellek Güvenliği"]
        Valgrind["Valgrind --leak-check=full\n(C Runner Tüm Modüller)"]
        ASan["ASan + UBSan Derleme\n(CFLAGS: -fsanitize=address,undefined)"]
        GoRace["Go Race Detector\n(go test -race ./...)"]
    end

    subgraph L2 ["Katman 2: Protokol Sağlamlığı"]
        Fuzzer["AFL++ / libFuzzer\n(Wire Protocol v3 Frame Parser)"]
        ReplayTest["Replay Attack & Tamper\nRejection Suite"]
    end

    subgraph L3 ["Katman 3: İzole Ağ & Stres"]
        Netns["Linux netns (veth pair)\n+ Netem Gecikme & Paket Kaybı"]
        DockerE2E["Docker Compose E2E\n(CP + Runner + PostgreSQL 5099)"]
        ConcurrentStress["N=50 Eşzamanlı Runner\nYük & Throughput Testi"]
    end

    subgraph L4 ["Katman 4: Hata Enjeksiyonu & Chaos"]
        TCPDrop["TCP Bağlantı Kopması\nOrtasında Görev"]
        PGDown["PostgreSQL 5099\nErişim Kaybı Simülasyonu"]
        RunnerCrash["Runner SIGKILL\nOrtasında Görev"]
        DiskFull["Kanıt Yazma Sırasında\nDisk Doluluğu"]
    end

    subgraph L5 ["Katman 5: CI/CD & Raporlama"]
        CICD["GitHub Actions Pipeline\n(Tam Otomatik)"]
        PerfReport["Performans & KPI Raporu\n(SCOPE.md Hedefleri)"]
        SecurityAudit["Statik Analiz & Güvenlik\nSertleştirme Raporu"]
    end

    L1 --> L2
    L2 --> L3
    L3 --> L4
    L4 --> L5
```

---

## 3. Mühendisler Arası Eşit Görev Dağılım Matrisi (20 Commit / %50 - %50)

0x4nyroot 1. ile 10. commit arası; Mehmet8-Dev 11. ile 20. commit arası sorumlulukları üstlenmiştir:

```
┌──────────────────────────────────────────────┬──────────────────────────────────────────────┐
│ 0x4nyroot (1. - 10. commitler)               │ Mehmet8-Dev (11. - 20. commitler)            │
├──────────────────────────────────────────────┼──────────────────────────────────────────────┤
│ 1. Go CP Race Detector Full Suite            │ 11. PostgreSQL 5099 Fault Injection Tests    │
│ 2. C Runner Valgrind Full Lifecycle Suite    │ 12. TCP & Runner Crash Chaos Tests           │
│ 3. Go CP Concurrent Stress & Deadlock Test   │ 13. Go CP Performance Profiling (pprof)      │
│ 4. C Runner ASan/UBSan Comprehensive Harness │ 14. C Runner Startup Latency Benchmark       │
│ 5. CI/CD GitHub Actions Pipeline (Go + DB)   │ 15. Python Plugin Full Regression Suite      │
│ 6. CI/CD Pipeline (C Valgrind + Fuzzing)     │ 16. Python Sandbox Escape & Security Tests   │
│ 7. Docker Compose Production E2E Env         │ 17. Static Analysis & Lint Enforcement       │
│ 8. Linux netns Isolated Network Simulator    │ 18. THREAT_MODEL Empirical Verification      │
│ 9. REST API Load Test & Throughput Bench     │ 19. Production Readiness Report & Changelog  │
│ 10. Wire Protocol v3 AFL++/libFuzzer Suite   │ 20. Final E2E Smoke Test & KPI Validation    │
└──────────────────────────────────────────────┴──────────────────────────────────────────────┘
```

---

## 4. 20 Atomik Commit Ayrıntılı Mühendislik Şartnamesi

### [BLOK 1] Go Control Plane Yarış Koşulu ve C Runner Bellek Güvenliği

#### Commit 1: `test(control-plane): implement comprehensive Go race detector and goroutine leak verification suite` (0x4nyroot)

- **Dosyalar:**
  - `control-plane/internal/orchestrator/race_test.go`
  - `control-plane/internal/jobqueue/race_test.go`
  - `control-plane/internal/statemachine/race_test.go`
- **Mühendislik Sorumluluğu:**
  - `go test -race -count=3 ./...` ile tüm Control Plane paketlerinin sıfır data race garantisi.
  - 100 eşzamanlı `StartValidation` + 50 eşzamanlı `AbortValidation` çağrısıyla FSM, JobQueue ve WorkerPool yarış koşulu testi.
  - `goleak` kütüphanesi ile test sonrası sıfır yetim goroutine doğrulaması.
  - PostgreSQL 5099 bağlantı havuzunun (`pgxpool`) eşzamanlı erişimde kilitlenme (deadlock) yapmadığının teyidi.

#### Commit 2: `test(runner): implement Valgrind full lifecycle zero-leak verification for all C modules` (0x4nyroot)

- **Dosyalar:**
  - `runner/tests/test_valgrind_lifecycle.c`
  - `runner/Makefile` (yeni `test_valgrind_full` hedefi)
- **Mühendislik Sorumluluğu:**
  - C Runner'ın tüm yaşam döngüsünü kapsayan Valgrind test harness'i:
    - Arena allocator tahsis/serbest bırakma döngüsü.
    - X25519 handshake + ChaCha20-Poly1305 şifreleme/çözme.
    - `memfd_create` Python köprüsü çalıştırma ve kapatma.
    - `explicit_bzero` ile cleanup ve süreç sonlandırma.
  - `valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes --error-exitcode=1` çıktısında `definitely lost: 0`, `indirectly lost: 0`, `possibly lost: 0` zorunlu kontrolü.

---

### [BLOK 2] Eşzamanlılık Stresi ve ASan/UBSan Kapsamlı Denetim

#### Commit 3: `test(control-plane): implement concurrent stress test with deadlock detection and backpressure verification` (0x4nyroot)

- **Dosyalar:**
  - `control-plane/internal/orchestrator/stress_concurrent_test.go`
  - `control-plane/internal/jobqueue/backpressure_test.go`
- **Mühendislik Sorumluluğu:**
  - 200 eşzamanlı doğrulama isteğinin `PriorityJobQueue` (capacity: 1000) üzerinde kuyruklanması ve `WorkerPool` (N=32) ile işlenmesi.
  - Kuyruk kapasitesi dolduğunda `ErrQueueFull` backpressure mekanizmasının doğru çalıştığının testi.
  - `TargetLimiter` Token Bucket hız sınırlayıcının subnet başına sınırı enforce ettiğinin eşzamanlı kanıtı.
  - FSM `SELECT FOR UPDATE` satır kilidi ile eşzamanlı durum geçişlerinde sıfır veri kaybı.

#### Commit 4: `test(runner): implement ASan and UBSan comprehensive test harness with edge case coverage` (0x4nyroot)

- **Dosyalar:**
  - `runner/tests/test_asan_comprehensive.c`
  - `runner/Makefile` (yeni `test_asan_full` hedefi)
- **Mühendislik Sorumluluğu:**
  - `CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer -g` bayraklarıyla derleme.
  - Test kapsamı:
    - Arena sınır taşması (out-of-bounds) denemeleri → ASan tarafından yakalanması.
    - `use-after-free` senaryoları (cleanup sonrası pointer erişimi) → ASan algılama.
    - Signed integer overflow, null pointer dereference → UBSan algılama.
    - Frame parser'a sıfır uzunluk, maksimum uzunluk (16MB sınır) ve negatif uzunluk girdi.
  - Tüm testlerin ASan/UBSan aktifken sıfır hata ile geçmesi zorunludur.

---

### [BLOK 3] CI/CD Pipeline Otomasyonu

#### Commit 5: `ci(pipeline): implement GitHub Actions workflow for Go race detector, unit tests and PostgreSQL 5099 integration` (0x4nyroot)

- **Dosyalar:**
  - `.github/workflows/go_control_plane.yml`
  - `.github/workflows/postgres_integration.yml`
- **Mühendislik Sorumluluğu:**
  - Go Control Plane CI işleri:
    - `go test -v -race -count=1 ./...` (tüm paketler).
    - `golangci-lint run --timeout=5m` (statik analiz).
    - PostgreSQL 5099 servis konteyneri ile canlı veritabanı entegrasyon testleri.
  - PostgreSQL servisi:
    - `ports: ["5099:5432"]` — port kuralına tam uyum.
    - Migrasyon dosyalarının (`deployments/migrations/*.up.sql`) otomatik uygulanması.
    - WORM defter hash zinciri bütünlük testi.

#### Commit 6: `ci(pipeline): implement GitHub Actions workflow for C Valgrind, ASan and protocol fuzzing` (0x4nyroot)

- **Dosyalar:**
  - `.github/workflows/c_runner_verification.yml`
  - `.github/workflows/protocol_fuzzing.yml`
- **Mühendislik Sorumluluğu:**
  - C Runner CI işleri:
    - `musl-tools`, `valgrind`, `clang` kurulumu.
    - `make test_asan_full` — ASan/UBSan testleri.
    - `make test_valgrind_full` — Valgrind sıfır sızıntı denetimi.
  - Fuzzing CI işi:
    - `libFuzzer` ile Wire Protocol v3 frame parser'ın 60 saniye (CI) / 3600 saniye (nightly) fuzzing.
    - Bulunan crash'lerin `tests/fuzz/corpus/` altında kalıcı saklanması.
    - `--error-exitcode=1` ile herhangi bir crash durumunda pipeline kırılması.

---

### [BLOK 4] Docker E2E Ortamı ve İzole Ağ Simülasyonu

#### Commit 7: `infra(docker): implement production-grade Docker Compose E2E test environment` (0x4nyroot)

- **Dosyalar:**
  - `deployments/docker/docker-compose.e2e.yml`
  - `deployments/docker/Dockerfile.e2e_runner`
  - `tests/integration/e2e_docker_test.sh`
- **Mühendislik Sorumluluğu:**
  - Üç servisli Docker Compose ortamı:
    - `rico-postgres`: PostgreSQL 16, port **5099** (host) → 5432 (container).
    - `rico-control-plane`: Go Control Plane, migrasyon sonrası ayağa kalkma.
    - `rico-runner`: C Runner, `--server rico-control-plane --port 8443` ile bağlantı.
  - Uçtan uca test betiği:
    1. Ortam ayağa kaldırma (`docker compose up -d`).
    2. Migrasyon ve sağlık kontrolü bekleme.
    3. REST API üzerinden doğrulama başlatma (`POST /api/v1/validations`).
    4. FSM durumunun `COMPLETED` olarak teyidi.
    5. WORM defter bütünlüğünün doğrulanması.
    6. Ortam kapatma ve cleanup.

#### Commit 8: `test(network): implement Linux netns isolated network simulator with netem fault injection` (0x4nyroot)

- **Dosyalar:**
  - `tests/integration/setup_test_netns.sh`
  - `tests/integration/test_netns_wire_protocol.sh`
  - `tests/integration/teardown_test_netns.sh`
- **Mühendislik Sorumluluğu:**
  - [`plan/TESTING_AND_VERIFICATION.md`](file:///home/ghost/Masaüstü/Rric00/plan/TESTING_AND_VERIFICATION.md) Bölüm 4'teki netns şemasının tam implementasyonu.
  - `ip netns` ile izole `ns_control_plane` ve `ns_target_host` ortamları.
  - `tc qdisc netem` ile yapılandırılabilir ağ koşulları:
    - Senaryo A: 20ms RTT, %0 kayıp (normal).
    - Senaryo B: 100ms RTT, %5 kayıp (zayıf bağlantı).
    - Senaryo C: 500ms RTT, %15 kayıp (ciddi degradasyon).
  - Her senaryoda Wire Protocol v3 handshake, task assign ve evidence stream'in başarı/hata oranlarının ölçülmesi.
  - `GEMINI.md` Kural 2: Süre ve frekans tutarlılığı — ölçülen RTT ve throughput değerlerinin fiziksel sınırlarla matematiksel tutarlılığının raporlanması.

---

### [BLOK 5] API Yük Testi ve Protokol Fuzzing

#### Commit 9: `test(api): implement REST API load test and throughput benchmark with honest metrics` (0x4nyroot)

- **Dosyalar:**
  - `tests/integration/api_load_test.go`
  - `tests/integration/api_load_test.sh`
- **Mühendislik Sorumluluğu:**
  - Go `net/http/httptest` veya harici `hey`/`vegeta` ile REST API yük testi:
    - `POST /api/v1/validations`: 500 sıralı istek → ortalama, P50, P95, P99 yanıt süreleri.
    - `GET /api/v1/validations/{id}`: 1000 eşzamanlı istek → throughput (req/s).
    - `GET /api/v1/plugins`: Sayfalama ve filtreleme performansı.
  - `GEMINI.md` Kural 2 uyumu: Ölçülen süreler gerçek ağ RTT'sini ve PostgreSQL 5099 sorgu gecikmesini içerir; yazılımsal kuyruk gecikmesi ayrıştırılır.
  - Meşru operasyonel etki: API yük testi sırasında PostgreSQL 5099 CPU/bağlantı tüketimi ölçülür ve raporlanır.

#### Commit 10: `test(fuzzing): implement AFL++ and libFuzzer harness for Wire Protocol v3 binary frame parser` (0x4nyroot)

- **Dosyalar:**
  - `tests/fuzz/fuzz_protocol_frame.c`
  - `tests/fuzz/fuzz_handshake_init.c`
  - `tests/fuzz/Makefile`
  - `tests/fuzz/corpus/` (seed corpus dizini)
- **Mühendislik Sorumluluğu:**
  - İki ayrı fuzzing hedefi:
    1. `fuzz_protocol_frame`: `wire_proto_parse_frame()` fonksiyonuna rastgele bayt akışı → crash, hang veya bellek taşması olmamalı.
    2. `fuzz_handshake_init`: `FRAME_HANDSHAKE_INIT` ayrıştırıcısına malformed payload → fail-closed, crash yok.
  - Seed corpus: Geçerli handshake, task_assign, evidence_stream ve cleanup_ack paketleri.
  - `libFuzzer` entegrasyonu: `-fsanitize=fuzzer,address` bayrakları ile derleme.
  - Minimum 1 milyon iterasyon (CI) ve 10 milyon iterasyon (nightly) hedefi.

---

### [BLOK 6] Hata Enjeksiyonu ve Chaos Engineering

#### Commit 11: `test(chaos): implement PostgreSQL 5099 fault injection and graceful degradation tests` (Mehmet8-Dev)

- **Dosyalar:**
  - `tests/integration/chaos_postgres_test.go`
  - `tests/integration/chaos_postgres_test.sh`
- **Mühendislik Sorumluluğu:**
  - PostgreSQL 5099 arıza senaryoları:
    - Senaryo A: Görev yürütme sırasında `docker pause rico-postgres` → Control Plane pgxpool bağlantı zaman aşımı ve FSM'nin `STATE_ERROR` durumuna geçişi.
    - Senaryo B: Veritabanı tekrar erişime açıldığında (`docker unpause`) → `RecoverOrphanRuns` ile kurtarma ve işleme devam.
    - Senaryo C: WORM defter yazması sırasında bağlantı kaybı → Veri tutarlılığı ve hash zinciri bütünlüğü.
  - Tüm senaryolarda platformun sessizce hata yutmayıp sert `ERROR` durumuyla raporlaması zorunludur.

#### Commit 12: `test(chaos): implement TCP connection drop and Runner crash resilience tests` (Mehmet8-Dev)

- **Dosyalar:**
  - `tests/integration/chaos_network_test.sh`
  - `runner/tests/test_crash_resilience.c`
- **Mühendislik Sorumluluğu:**
  - TCP bağlantı kesme senaryoları:
    - Senaryo A: Görev yürütme ortasında `iptables -A INPUT -j DROP` → Runner timeout ve graceful cleanup.
    - Senaryo B: Evidence stream ortasında TCP RST → Control Plane partial evidence reject ve FSM `STATE_ERROR`.
  - Runner çöküşü senaryoları:
    - Senaryo C: `SIGKILL` ile Runner öldürme → Control Plane watchdog timer tetikleme ve `STATE_TIMEOUT`.
    - Senaryo D: Runner cleanup sırasında çöküş → Hedef sistemde sıfır kalıntı doğrulaması (post-crash residue audit).
  - Her senaryo sonrası hedef sistemde `runner_cleanup_verify_residual()` eşdeğeri kontrolü.

---

### [BLOK 7] Performans Profilleme ve Runner Başlatma Gecikmesi

#### Commit 13: `perf(control-plane): implement Go pprof CPU and memory profiling harness` (Mehmet8-Dev)

- **Dosyalar:**
  - `control-plane/cmd/rico-server/profiling.go`
  - `tests/integration/profile_analysis.sh`
- **Mühendislik Sorumluluğu:**
  - `net/http/pprof` uç noktalarının yapılandırılabilir ortam değişkeniyle (`RICO_ENABLE_PROFILING=true`) etkinleştirilmesi.
  - Yük testi sırasında CPU ve heap profili toplama:
    - `go tool pprof -http :6060 cpu.prof` analizi.
    - Hot-path optimizasyon fırsatlarının tespiti.
  - `SCOPE.md` KPI karşılaştırması:
    - API yanıt gecikmesi (hedef: SCOPE.md'de belirlenen sınırlar).
    - JobQueue enqueue/dequeue throughput.
    - WORM defter yazma hızı (insert/s).
  - `GEMINI.md` Kural 2: Profilleme sonuçlarının gerçekçi koşullarda (ağ gecikmesi dahil) raporlanması.

#### Commit 14: `perf(runner): implement C Runner startup latency and memory footprint benchmark` (Mehmet8-Dev)

- **Dosyalar:**
  - `runner/tests/benchmark_startup.c`
  - `runner/tests/benchmark_memory.c`
- **Mühendislik Sorumluluğu:**
  - `SCOPE.md` KPI: Runner başlatma süresi **< 15 ms**.
  - `clock_gettime(CLOCK_MONOTONIC)` ile mikrosaniye hassasiyetinde ölçüm:
    - `main()` girişinden handshake tamamlanmasına kadar geçen süre.
    - Arena allocator'ın ilk tahsisatı ve Python runtime detection süresi.
  - Bellek ayak izi profili:
    - Arena boyutu, peak RSS (Resident Set Size) ve çalışma anı bellek tüketimi.
    - `getrusage(RUSAGE_SELF)` ile `ru_maxrss` ölçümü.
  - `GEMINI.md` Kural 2: Donanım özelliklerinin (CPU model, RAM hızı) rapora eklenmesi ve "X milisaniyede başlatıldı" iddiasının hangi donanımda yapıldığının belirtilmesi.

---

### [BLOK 8] Python Eklenti Regresyon Süiti ve Güvenlik Testleri

#### Commit 15: `test(plugins): implement comprehensive Python plugin regression suite with idempotent cleanup verification` (Mehmet8-Dev)

- **Dosyalar:**
  - `plugins/tests/test_regression_all_plugins.py`
  - `plugins/tests/conftest.py`
- **Mühendislik Sorumluluğu:**
  - 8 referans MITRE ATT&CK eklentisinin tam regresyon süiti:
    - T1082, T1057, T1016, T1083 (Discovery).
    - T1059.004, T1053.003 (Execution).
    - T1070.004, T1562.001 (Defense Evasion).
  - Her eklenti için:
    - `pre_check()` → `execute()` → `gather_evidence()` → `cleanup()` yaşam döngüsü testi.
    - Cleanup sonrası dosya sistemi diff kontrolü (sıfır kalıntı).
    - `ValidationResult` JSON çıktısının şema uyumluluğu.
    - Timeout senaryosu (yapay gecikme ekleme → `TIMEOUT` durumu).
  - pytest fixture'ları ile izole test ortamı ve teardown garantisi.

#### Commit 16: `test(sandbox): implement Python sandbox escape prevention and restricted execution security tests` (Mehmet8-Dev)

- **Dosyalar:**
  - `plugins/tests/test_sandbox_security.py`
  - `plugins/tests/test_sandbox_escape.py`
- **Mühendislik Sorumluluğu:**
  - Sandbox güvenlik testleri:
    - Yasaklı modül import denemesi (`os.system`, `subprocess.Popen`, `ctypes`) → `ImportError` veya `SecurityViolation`.
    - Ağ soketi açma denemesi (`requires_network: false` durumunda) → Engellenmesi.
    - `eval()` ve `exec()` ile dinamik kod çalıştırma denemesi → Engellenmesi.
    - `/etc/shadow` okuma denemesi (unprivileged context) → OS tarafından engellenmesi ve `BLOCKED_BY_DEFENSE` raporlanması.
  - seccomp filtresi doğrulaması (Linux):
    - `ptrace`, `reboot`, `init_module` çağrılarının engellenmesi.
    - Yasaklı çağrı denemesinde sürecin sessizce devam etmemesi, sert hata dönmesi (`SECCOMP_RET_KILL_PROCESS` veya `SECCOMP_RET_ERRNO`).

---

### [BLOK 9] Statik Analiz ve Tehdit Modeli Doğrulaması

#### Commit 17: `chore(lint): enforce static analysis and code quality gates across all languages` (Mehmet8-Dev)

- **Dosyalar:**
  - `.golangci.yml`
  - `runner/.clang-tidy`
  - `plugins/sdk/python/pyproject.toml` (ruff/bandit konfigürasyonu)
  - `.github/workflows/static_analysis.yml`
- **Mühendislik Sorumluluğu:**
  - Go Control Plane:
    - `golangci-lint` konfigürasyonu: `govet`, `staticcheck`, `errcheck`, `gosec`, `ineffassign`, `unused`.
    - Sıfır uyarı ile geçme zorunluluğu (CI'da `--timeout=5m --issues-exit-code=1`).
  - C Runner:
    - `cppcheck --enable=all --error-exitcode=1` ve `clang-tidy` ile statik denetim.
    - Buffer overflow, null pointer, signed overflow ve use-after-free pattern tespiti.
  - Python SDK & Eklentiler:
    - `ruff check --select=ALL` veya `bandit -r plugins/` ile güvenlik denetimi.
    - Hardcoded credential, shell injection ve unsafe deserialization tespiti.

#### Commit 18: `test(security): implement empirical THREAT_MODEL.md validation and attack surface audit` (Mehmet8-Dev)

- **Dosyalar:**
  - `tests/security/test_threat_model_validation.sh`
  - `tests/security/test_scope_violation_matrix.go`
- **Mühendislik Sorumluluğu:**
  - `plan/THREAT_MODEL.md`'deki STRIDE kategorilerinin ampirik doğrulaması:
    - **Spoofing:** Sahte Runner kimliği ile bağlantı denemesi → Ed25519 handshake reddi.
    - **Tampering:** Görev yükü SHA-256 değiştirme → `BUNDLE_HASH_MISMATCH` reddi.
    - **Repudiation:** WORM defter zincirinde geriye dönük değişiklik denemesi → Hash chain doğrulama hatası.
    - **Information Disclosure:** Bellek dump sonrası hassas verinin `explicit_bzero` ile sıfırlandığının doğrulanması.
    - **Denial of Service:** Rate limiter ile subnet başına aşırı istek engelleme doğrulaması.
    - **Elevation of Privilege:** Kapsam dışı hedef IP ile scope violation testi (Fail-Closed).
  - Veritabanı port uyumu taraması: Tüm kod tabanında (`grep -rn "5432"`) standart PostgreSQL portuna referans olmaması.

---

### [BLOK 10] Üretim Hazırlığı Raporu ve Son E2E Doğrulama

#### Commit 19: `docs(release): compile production readiness report, changelog and KPI validation summary` (Mehmet8-Dev)

- **Dosyalar:**
  - `docs/PRODUCTION_READINESS_REPORT.md`
  - `CHANGELOG.md` (Faz 6 bölümü)
- **Mühendislik Sorumluluğu:**
  - `SCOPE.md` Bölüm 4 KPI tablosundaki tüm metriklerin gerçek test sonuçlarıyla karşılaştırılması:

    | Metrik | Hedef | Ölçülen | Durum |
    | :--- | :--- | :--- | :--- |
    | Kapsam İhlali | %0.00 | (test sonucu) | ✅/❌ |
    | Bellek Sızıntısı | 0 bayt | (Valgrind çıktısı) | ✅/❌ |
    | Kalıntı Bırakmama | %100 | (diff sonucu) | ✅/❌ |
    | Kanıt Doğruluk | %100 SHA-256 | (defter doğrulaması) | ✅/❌ |
    | Veritabanı Port | 5099 | (grep taraması) | ✅/❌ |
    | Runner Başlatma | <15 ms | (benchmark) | ✅/❌ |

  - Faz 1-6 arası tüm milestones'ların tarihsel özeti ve öğrenilen dersler.
  - Bilinen sınırlamalar ve gelecek yol haritası (Roadmap Beyond v3).
  - `GEMINI.md` Kural 1: Doğrulanmamış hiçbir metriğe "production-grade" etiketi verilemez; rapor yalnızca ampirik sonuçları içerir.

#### Commit 20: `test(e2e): implement final comprehensive smoke test and KPI validation gate` (Mehmet8-Dev)

- **Dosyalar:**
  - `tests/integration/final_smoke_test.sh`
  - `tests/integration/kpi_validator.py`
- **Mühendislik Sorumluluğu:**
  - Tüm Faz 1-6 bileşenlerinin uçtan uca son doğrulama testi:
    1. Docker Compose ortamı ayağa kaldırma (PostgreSQL 5099 + Control Plane + Runner).
    2. REST API üzerinden 3 farklı MITRE ATT&CK eklentisini (T1082, T1059.004, T1070.004) sırayla çalıştırma.
    3. Her doğrulama için FSM `PENDING` → `COMPLETED` tam geçiş doğrulaması.
    4. WORM defterdeki hash zinciri bütünlük kontrolü.
    5. Hedef sistemde sıfır kalıntı doğrulaması.
    6. Runner bellek sızıntısı kontrolü (Valgrind).
    7. PostgreSQL 5099 port uyum taraması.
  - `kpi_validator.py`: `SCOPE.md` KPI'larını CI çıktılarından otomatik ayrıştırıp PASS/FAIL raporlayan Python betiği.
  - Herhangi bir KPI ihlalinde pipeline'ın `exit 1` ile kırılması.

---

## 5. Başarı ve Kabul Kriterleri (Doğrulama Standartları)

[`GEMINI.md`](file:///home/ghost/Masaüstü/Rric00/GEMINI.md) kuralları gereğince Faz 6'nın tamamlanmış sayılması için aşağıdaki kriterlerin ampirik olarak kanıtlanması zorunludur:

| Metrik / Alan | Hedef Değer | Doğrulama Yöntemi |
| :--- | :--- | :--- |
| **Bellek Sızıntısı (C Runner)** | **0 bayt (Kesin Sıfır)** | Valgrind `--leak-check=full` çıktısında `definitely lost: 0`, `indirectly lost: 0` |
| **Undefined Behavior (C Runner)** | **0 hata (Kesin Sıfır)** | ASan + UBSan aktif derleme ve testlerde sıfır algılama |
| **Data Race (Go CP)** | **0 uyarı (Kesin Sıfır)** | `go test -race ./...` çıktısında sıfır race condition |
| **Goroutine Sızıntısı** | **0 yetim goroutine** | `goleak` test sonrası doğrulaması |
| **Fuzzing Crash** | **0 crash (Kesin Sıfır)** | AFL++/libFuzzer ≥1M iterasyonda sıfır crash |
| **Kapsam İhlali (Scope)** | **%0.00 (Sıfır Tolerans)** | STRIDE matrisindeki tüm saldırı senaryolarının fail-closed reddi |
| **Kalıntısızlık (Zero Residue)** | **%100 Başarı** | Crash dahil tüm senaryolarda hedef sistemde sıfır artık |
| **CI/CD Pipeline** | **%100 Otomatik** | Push/PR tetiklemeli tam otomatik test pipeline'ı |
| **Veritabanı Port Uyumu** | **Kesinlikle 5099** | Kod tabanında `5432` portuna sıfır referans |
| **Runner Başlatma Süresi** | **< 15 ms** | `clock_gettime` benchmark profili |
| **Statik Analiz** | **0 uyarı** | golangci-lint, cppcheck, clang-tidy, ruff/bandit sıfır bulgu |
| **THREAT_MODEL Doğrulaması** | **%100 STRIDE kapsamı** | 6 STRIDE kategorisinin tamamının ampirik test edilmesi |

---

## 6. Commit ve İş Akış Stratejisi

Tüm aşamalarda her iki mühendis kendi geliştirmelerini atomik commit'ler olarak sunacaktır. İlk 10 commit 0x4nyroot tarafından, 11-20 arası commitler ise Mehmet8-Dev tarafından üstlenilmiştir. Yapılan her commite ortak çalışma göstergesi olarak zorunlu co-author trailer eklenecektir:

```text
Co-authored-by: Mehmet8-Dev <mehmetokur756@gmail.com>
```

### Önerilen Commit Akışı (Toplam 20 Atomik Commit)

| # | Commit Mesajı | Geliştirici | Bağımlılık |
| :--- | :--- | :--- | :--- |
| 1 | `test(control-plane): implement comprehensive Go race detector and goroutine leak verification suite` | 0x4nyroot | — |
| 2 | `test(runner): implement Valgrind full lifecycle zero-leak verification for all C modules` | 0x4nyroot | — |
| 3 | `test(control-plane): implement concurrent stress test with deadlock detection and backpressure verification` | 0x4nyroot | Commit 1 |
| 4 | `test(runner): implement ASan and UBSan comprehensive test harness with edge case coverage` | 0x4nyroot | Commit 2 |
| 5 | `ci(pipeline): implement GitHub Actions workflow for Go race detector, unit tests and PostgreSQL 5099 integration` | 0x4nyroot | Commit 1, 3 |
| 6 | `ci(pipeline): implement GitHub Actions workflow for C Valgrind, ASan and protocol fuzzing` | 0x4nyroot | Commit 2, 4 |
| 7 | `infra(docker): implement production-grade Docker Compose E2E test environment` | 0x4nyroot | Commit 5 |
| 8 | `test(network): implement Linux netns isolated network simulator with netem fault injection` | 0x4nyroot | Commit 6 |
| 9 | `test(api): implement REST API load test and throughput benchmark with honest metrics` | 0x4nyroot | Commit 7 |
| 10 | `test(fuzzing): implement AFL++ and libFuzzer harness for Wire Protocol v3 binary frame parser` | 0x4nyroot | Commit 6 |
| 11 | `test(chaos): implement PostgreSQL 5099 fault injection and graceful degradation tests` | Mehmet8-Dev | Commit 7 |
| 12 | `test(chaos): implement TCP connection drop and Runner crash resilience tests` | Mehmet8-Dev | Commit 8 |
| 13 | `perf(control-plane): implement Go pprof CPU and memory profiling harness` | Mehmet8-Dev | Commit 9 |
| 14 | `perf(runner): implement C Runner startup latency and memory footprint benchmark` | Mehmet8-Dev | Commit 4 |
| 15 | `test(plugins): implement comprehensive Python plugin regression suite with idempotent cleanup verification` | Mehmet8-Dev | Commit 7 |
| 16 | `test(sandbox): implement Python sandbox escape prevention and restricted execution security tests` | Mehmet8-Dev | Commit 15 |
| 17 | `chore(lint): enforce static analysis and code quality gates across all languages` | Mehmet8-Dev | Commit 5, 6 |
| 18 | `test(security): implement empirical THREAT_MODEL.md validation and attack surface audit` | Mehmet8-Dev | Commit 12 |
| 19 | `docs(release): compile production readiness report, changelog and KPI validation summary` | Mehmet8-Dev | Commit 1-18 |
| 20 | `test(e2e): implement final comprehensive smoke test and KPI validation gate` | Mehmet8-Dev | Commit 1-19 |
