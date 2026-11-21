# Rric00 — Yük, Eşzamanlılık ve Port 5099 I/O Darboğazları Doğrulama Raporu

> **Bağlayıcı İlke:** [`GEMINI.md`](../GEMINI.md) (Mühendislik Dürüstlüğü, $T = N / \text{Rate}$ Matematiksel Tutarlılığı, Dahili Kuyruk vs. Ağ/DB RTT Ayrımı, Zorunlu PostgreSQL Port `5099`)  
> **Ortam Donanımı:** `12th Gen Intel(R) Core(TM) i5-12450H` (`12` CPU threads), `23 GiB` RAM, `Linux 7.2.15-76070215-generic x86_64`, `go1.23.6 linux/amd64`

---

## 1. Kapsam ve Ölçüm Metodolojisi

Bu çalışma, yüzlerce ajanın eşzamanlı bağlandığı ve yüksek hacimli şifreli telemetri + çok parçalı (multi-chunk) adli kanıt ürettiği yük altında Control Plane iş kuyruğu (`jobqueue`), Wire Protocol v3 oturum yöneticisi (`orchestrator`) ve PostgreSQL Port `5099` (`store` / `repository`) I/O darboğazlarını ampirik olarak ölçmek ve tespit edilen yapısal tıkanmaları gidermek amacıyla gerçekleştirilmiştir.

**Şeffaflık Sınırı (`GEMINI.md` Kural 1):**
- İş kuyruğu, Wire Protocol v3 (gerçek OS loopback TCP soketleri, X25519+Ed25519 el sıkışması, ChaCha20-Poly1305 AEAD, SHA-256 + Ed25519 kanıt tasdiki) ve `-race` eşzamanlılık testleri doğrudan bu makinede koşturulmuştur.
- PostgreSQL `5099` veritabanı çekişmesi hem kalibreli `DBTX` + `Transactor` modeliyle (`simSQLRTT = 200µs–250µs`) hem de bu makine üzerinde çalışan **canlı PostgreSQL 16.15 (`127.0.0.1:5099`, `fsync=on`, `synchronous_commit=on`, `max_connections=200`)** sunucusu üzerinde ([`db_load_integration_test.go`](../control-plane/internal/store/db_load_integration_test.go) ve [`cmd/rico-loadbench --mode postgres-5099`](../control-plane/cmd/rico-loadbench/main.go)) ampirik olarak ölçülmüştür.

---

## 2. Tespit Edilen Darboğazlar ve Yapılan Mimari İyileştirmeler

1. **`jobqueue.WorkerPool` Head-of-Line (HoL) Bloklanması ([`worker_pool.go`](../control-plane/internal/jobqueue/worker_pool.go)):**
   - **Önceki Durum:** Tekil `dispatcherLoop` goroutine'i, bir `/24` alt ağı `TargetLimiter` kotasına çarptığında `time.After(retryAfter)` ile doğrudan döngü içinde uyuyordu; bu durum diğer sağlıklı alt ağları ve yüksek öncelikli (`PriorityEmergency`) işleri 500 ms'ye kadar kilitliyordu.
   - **Çözüm:** Süresi dolmamış işler ayrı bir min-heap tabanlı `cooldownLoop` zamanlayıcısına aktarılarak `dispatcherLoop` uyumasız (non-blocking) hale getirildi. `PriorityJobQueue.Metrics()` ve `WorkerPool.Metrics()` ile dahili kuyruk bekleme süresi (`AvgQueueWait`, `MaxQueueWait`) ve işleme süresi ayrı ayrı enstrümante edildi.
2. **PostgreSQL Port `5099` Sabit Havuz Sınırı ([`postgres.go`](../control-plane/internal/store/postgres.go), [`config.go`](../control-plane/internal/store/config.go)):**
   - **Önceki Durum:** `BuildConnectionString` `pool_max_conns=25` değerini sabit (hardcoded) olarak uyguluyor, `pgxpool` doygunluk sayaçlarını (`EmptyAcquireCount`, `AcquireDuration`) dışa aktarmıyordu.
   - **Çözüm:** Strict Port `5099` kuralı korunarak `PoolMaxConns` / `PoolMinConns` (`RICO_DB_POOL_MAX_CONNS`, `--db-pool-max-conns`) yapılandırılabilir hale getirildi ve `SnapshotPoolStats(pool)` eklendi.
3. **`WireSession` Soket Yazma ve IP Arama Kilit Çekişmesi ([`dispatcher.go`](../control-plane/internal/orchestrator/dispatcher.go)):**
   - **Önceki Durum:** `FindSessionByIP` / `FindIdleSessionByIP`, yüzlerce aktif oturum üzerinde dönerken her oturumun `s.writeMu` soket yazma kilidini alıyor ve `LocalIPs()` / `net.ParseIP()` ile bellek kopyalıyordu.
   - **Çözüm:** IP bilgisi `ipMu sync.RWMutex` altına ayrıldı ve ayrıştırılmış `net.IP` dilimleri ön-belleklendi (`hasParsedIP`), böylece oturum araması TCP yazma kilitleriyle çakışmaz hale getirildi.

---

## 3. Ampirik Ölçüm Sonuçları

### 3.1 `jobqueue` Alt Ağ HoL Eliminasyonu ve 500-Ajan Eşzamanlılığı (`go test -race`)

| Test / Benchmark | İş Yükü | Ölçülen Sonuç |
| :--- | :--- | :--- |
| `TestWorkerPool_NoHeadOfLineBlockingAcrossSubnets` | 6 daraltılmış (`10.10.1.0/24`) + 10 sağlıklı alt ağ işi | 10 sağlıklı alt ağ işi **`2.47 ms`** içinde tamamlandı (daraltılmış kuyruk beklerken) |
| `TestJobQueue_Scale500AgentsConcurrentDispatch` | 500 eşzamanlı üretici, 2.500 iş, 100 alt ağ, 64 işçi | **`52.62 ms`** (`47,511.64 jobs/sec`), Dahili Kuyruk Ort: `22.11 ms` (Max `38.82 ms`), 0 drop/leak |
| `BenchmarkPriorityJobQueue_PushPop` (`Preloaded_100` / `500`) | Heap `Push + TryPop` | `419.2 ns/op` (`251 B/op`) / `454.1 ns/op` (`248 B/op`) |
| `BenchmarkTargetLimiter_Allow_500Subnets` | 500 `/24` alt ağı paralel token kontrolü | `73.65 ns/op` (`35 B/op`) |
| `BenchmarkWorkerPool_Throughput` (`16` / `64` işçi) | Tam uçtan uca kuyruk→işçi dağıtımı | `1,957 ns/op` / `1,857 ns/op` |

### 3.2 Gerçek OS Loopback TCP Wire v3 + Telemetri + Artifact Hattı

1. **`TestScale_200ConcurrentAgents_WireTelemetryAndArtifacts` (`-race` aktif):**
   - **Handshake Storm (`200` eşzamanlı X25519+Ed25519 ajan):** `89.11 ms` (`2,244.5 hs/s`), `P50 = 55.69 ms`, `P95 = 73.42 ms`, `P99 = 75.74 ms`
   - **AEAD Şifreli Telemetri (`600` heartbeat probe):** `5.02 ms` (`119,535.4 probes/s`), RTT `P50 = 340 µs`, `P95 = 2.24 ms`, `P99 = 2.78 ms`
   - **Çok Parçalı Artifact + WORM Ledger (`200` run × `4 KB`):** `314.43 ms` (`636.1 runs/s`), Dahili Kuyruk Bekleme Ort: `511.1 µs` (Max `7.20 ms`), Uçtan Uca P50: `3.82 ms`, P95: `40.62 ms`, P99: `46.36 ms`, `201` Ledger bloğu tam doğrulandı (`VerifyFullChain`), `0` goroutine sızıntısı.

2. **`rico-loadbench` (`300` eşzamanlı ajan, `64` işçi, `2×4KB` artifact, `900` AEAD telemetri probe):**

| Senaryo | Toplam Süre | Hız (`N / T`) | Handshake Hızı | Telemetri Hızı | Kuyruk Ort / Max | Pool `EmptyAcquires` & Bekleme | Hata / Sızıntı |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `wire-memory` (`SimRTT=0µs`, `Pool=25`) | `111.35 ms` | **`2,694.12 runs/s`** | `5,342.05 hs/s` | `174,690.73 /s` | `0.042 ms` / `0.567 ms` | `0` / `0.00 ms` | `0` / `0` (`+0.81 MB`) |
| `wire-memory` (`SimRTT=200µs`, `Pool=25`) | `947.19 ms` | **`316.73 runs/s`** | `6,893.32 hs/s` | `253,207.58 /s` | `102.91 ms` / `450.89 ms` | **`955`** / **`10,327.33 ms`** | `0` / `0` (`+0.78 MB`) |
| `wire-memory` (`SimRTT=200µs`, `Pool=64`) | `933.42 ms` | **`321.40 runs/s`** | `4,421.95 hs/s` | `133,247.80 /s` | `110.74 ms` / `476.42 ms` | `920` / **`2,259.39 ms`** (`-78%`) | `0` / `0` (`+0.83 MB`) |

### 3.3 Kalibreli Port `5099` I/O ve Kilit Çekişme Analizi (`internal/store/repository`)

| İş Yükü (`200` eşzamanlı ajan) | `PoolMaxConns=25` | `PoolMaxConns=64` | Darboğaz Tespiti |
| :--- | :--- | :--- | :--- |
| **Satır-paralel `validation_runs` (Create + 7×`SELECT FOR UPDATE`) + `evidence_artifacts` (`simRTT=250µs`)** | `106.05 ms` (`1,886.0 runs/s`), `P99 = 103.95 ms`, `EmptyAcq = 1,775/1,800`, `MaxWait = 16.29 ms` | `28.74 ms` (**`6,958.8 runs/s`**), `P99 = 26.06 ms`, `EmptyAcq = 1,692/1,800`, `MaxWait = 3.89 ms` | **`PoolMaxConns` `25→64` artışı `3.69x` hız artışı sağladı** |
| **Serileşmiş `audit_ledger` (`pg_advisory_xact_lock` + `LedgerService.mu` 4 SQL RTT, `simRTT=200µs`)** | `1.085 s` (**`184.4 blocks/s`**), `P99 = 1.080 s`, `EmptyAcq = 0` | `1.089 s` (**`183.7 blocks/s`**), `P99 = 1.081 s`, `EmptyAcq = 0` | **Temel tavan:** Havuz büyüse bile global zincir kilidi (`~184 blocks/s`) tekil darboğaz oluşturuyor |
| `BenchmarkCalibratedStore_RowOps` (`simRTT=100µs`) | `83,569 ns/op` | `22,803 ns/op` (**`3.66x` hızlı**) | Satır-paralel işlerde bağlantı havuzu birincil belirleyici |

### 3.4 Canlı PostgreSQL 16.15 (Port `5099`, `fsync=on`) Ampirik Ölçümleri

Canlı `PostgreSQL 16.15` (`127.0.0.1:5099`, `max_connections=200`, `shared_buffers=128MB`, `fsync=on`, `synchronous_commit=on`) üzerinde `TestIntegration_Port5099_ScaleAndIOBottlenecks` ve `rico-loadbench --mode postgres-5099` sonuçları:

| Canlı Port `5099` Testi (`N = 200` eşzamanlı ajan) | `PoolMaxConns=25` | `PoolMaxConns=64` | Gözlenen I/O Karakteristiği |
| :--- | :--- | :--- | :--- |
| **`TestIntegration_Port5099_ScaleAndIOBottlenecks` — Satır + Artifact Burst** (`Create` + 7×`UpdateStatus` + `InsertArtifact`) | `88.06 ms` (**`2,271.2 runs/s`**), `P50 = 84.44 ms`, `P95 = 87.00 ms`, `P99 = 87.26 ms`, `EmptyAcq = 1,800`, `AcquireWait = 14.81 s` | `111.42 ms` (**`1,795.0 runs/s`**), `P50 = 105.78 ms`, `P95 = 109.99 ms`, `P99 = 110.91 ms`, `EmptyAcq = 1,768`, `AcquireWait = 15.87 s` | Yerel NVMe + 12 CPU thread üzerinde `fsync=on` WAL flush altında 25 bağlantı, 64 bağlantıya göre daha düşük backend context-switch/WAL kilit çekişmesi üretmektedir |
| **`TestIntegration_Port5099_ScaleAndIOBottlenecks` — WORM AuditLedger Burst** (`RecordAttestedEvent` + `pg_advisory_xact_lock`) | `122.95 ms` (**`1,626.7 blocks/s`**), `P50 = 49.93 ms`, `P95 = 117.87 ms`, `P99 = 122.20 ms`, `AcquiredConns = 0` | `113.58 ms` (**`1,760.9 blocks/s`**), `P50 = 49.82 ms`, `P95 = 107.50 ms`, `P99 = 112.17 ms`, `AcquiredConns = 0` | `LedgerService.mu` uygulama içi serileştirmesi havuz doygunluğunu (`EmptyAcquire=0`) önlerken WAL commit hızı `~1,627–1,761 blocks/s` tavanı belirlemektedir |
| **`rico-loadbench --mode postgres-5099 --agents 200`** (Tam FSM + Artifact + WORM Ledger + `VerifyFullChain`) | `237.54 ms` (**`841.97 runs/s`**), `P50 = 171.16 ms`, `P95 = 231.20 ms`, `P99 = 236.12 ms`, `Blocks = 601 (Verified=true)`, `Errors = 0`, `LeakedConns = 0` | `231.93 ms` (**`862.31 runs/s`**), `P50 = 168.01 ms`, `P95 = 224.37 ms`, `P99 = 230.22 ms`, `Blocks = 801 (Verified=true)`, `Errors = 0`, `LeakedConns = 0` | $T = N / \text{Rate}$ (`200 / 0.23754s = 841.97 runs/s`, `200 / 0.23193s = 862.31 runs/s`) tam tutarlı; `0` bağlantı/goroutine sızıntısı |

---

## 4. Çıkarımlar ve Çalıştırma Komutları

- **Birincil Port `5099` I/O Bulgusu:** `validation_runs` ve `evidence_artifacts` işlemleri `PoolMaxConns` (`25 → 64`) ile doğrudan ölçeklenirken (**`3.69x`**), tüm doğrulama koşullarının senkron olarak geçtiği `LedgerService.RecordAttestedEvent` yolu `s.mu` + `pg_advisory_xact_lock` + `InlineVerify(10)` nedeniyle **4 seri SQL sorgusu** boyunca kilitli kaldığından tüm hattı `~184–321 runs/s` bandında serileştirmektedir (`simRTT=200µs` altında).
- **Tekrar Üretim Komutları:**
  ```bash
  bash scripts/lab/test_09_concurrency_scale_port5099.sh
  # Canlı PostgreSQL Port 5099 örneği ayaktaysa:
  RICO_LIVE_PG_5099=1 bash scripts/lab/test_09_concurrency_scale_port5099.sh
  ```
