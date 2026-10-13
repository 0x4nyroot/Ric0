# 🔍 Rric00 (Rico) — Mimari Kod İnceleme ve Düzeltme Raporu (Code Review Report)

> **Tarih:** 2026-10-13  
> **Dal (Branch):** `refactor/production-readiness`  
> **Kapsam:** 10, 11 ve 12 Ekim 2026 tarihlerinde atılan tüm commit'lerin derinlemesine mimari incelemesi ve düzeltme yamaları  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Port 5099, Sıfır Kalıntı, Mühendislik Dürüstlüğü)  
> **Co-Author:** `0x4nyroot <0x4nyroot@users.noreply.github.com>`

---

## 1. Yönetici Özeti (Executive Summary)

10-12 Ekim 2026 tarihleri arasında Rric00 platformu üzerinde **Faz 1 (Musl-Static Ephemeral Runner, Wire Protocol v3, Bellek Arenası)** ve **Faz 2 (PostgreSQL 5099 DDL, Migrations, 7 Tablolu Repository Katmanı, WORM Kanıt Defteri ve Entegrasyon Testleri)** geliştirilmiştir.

Yapılan detaylı Principal Software Engineer kod incelemesinde tespit edilen 6 potansiyel hata/iyileştirme noktası incelenmiş, ampirik olarak test edilmiş ve 6 atomik commit halinde `0x4nyroot` künyesi ile yamalanmıştır.

---

## 2. İncelenen Bulgular ve Uygulanan Yamalar

### 1. `control-plane/internal/store/repository/audit_ledger.go` (Kritiklik: YÜKSEK)
* **Problem:** WORM kanıt defterine blok ekleyen `AppendBlock` sorgusunda `WITH lock_barrier AS (SELECT pg_advisory_xact_lock(...)) INSERT INTO ...` sözdizimi kullanılmıştı. PostgreSQL 12+ sorgu planlayıcısı (query planner), ana `INSERT` sorgusunda referans verilmeyen saf `SELECT` CTE bloklarını "ölü kod (dead code)" olarak ele alır ve sorgu planından tamamen çıkarır. Yapılan ampirik doğrulamada advisory lock'un hiç alınmadığı (`pg_locks` count = 0) ispatlanmıştır. Bu durum çoklu süreçli veya dağıtık ortamlarda defter zincirinin çatallanmasına (fork/split) yol açabilirdi.
* **Çözüm:** Danışma kilidi `FROM (SELECT pg_advisory_xact_lock(...)) AS lock_barrier` alt sorgusuna taşınarak Postgres sorgu yürütücüsünün kilidi her `INSERT` işleminde zorunlu olarak edinmesi sağlandı (`pg_locks` count = 1 doğrulandı).
* **Commit:** `37906e9` — `fix(ledger): serialize audit ledger append with advisory lock subquery`

### 2. `runner/src/executor.c` (Kritiklik: ORTA)
* **Problem:** `executor_run_memfd` fonksiyonunda script/ikili yük `write()` döngüsüyle `memfd` içine yazıldıktan sonra dosya imleci (seek offset) dosyanın en sonunda (EOF) kalıyordu. Yükün doğrudan `/proc/self/fd/<fd>` veya yorumlayıcı (`/bin/sh`) üzerinden çalıştırıldığı durumlarda yorumlayıcı dosyayı 0. bayttan okumayı beklediğinden beklenmedik çalıştırma hataları oluşabilirdi.
* **Çözüm:** Yazma döngüsünün hemen ardından `lseek(memfd, 0, SEEK_SET)` çağrısı eklenerek dosya imleci güvenle başa sarıldı.
* **Commit:** `911c082` — `fix(runner): rewind memfd file offset to beginning before execution`

### 3. `runner/src/main.c` (Kritiklik: ORTA)
* **Problem:** Ephemeral Runner CLI ana sürecinde `runner_setup_watchdog(timeout_seconds)` ile `alarm(timeout_seconds)` kuruluyordu. Watchdog alarm süresi komutun kendi çalışma süresine birebir eşit olduğunda, `SIGALRM` sinyali `executor_drain_and_reap` fonksiyonunun zaman aşımını tespit edip çıktıyı zarifçe toplamasından (`result.timed_out = true`) hemen önce veya aynı anda gelerek süreci acil durum sinyaliyle (`_exit(142)`) erken sonlandırıyordu. Ayrıca komut normal tamamlandığında alarm devre dışı bırakılmıyordu.
* **Çözüm:** Watchdog alarmına 5 saniyelik güvenlik payı (`timeout_seconds + 5`) verildi ve yürütme tamamlandığında `alarm(0)` çağrılarak alarm saati kapatıldı.
* **Commit:** `b36d44f` — `fix(runner): add watchdog timeout grace period and disarm alarm on exit`

### 4. `control-plane/cmd/rico-server/main.go` (Kritiklik: ORTA)
* **Problem:** `/healthz` uç noktasını sunan `http.Server` yapılandırmasında `ReadHeaderTimeout` tanımlanmamıştı. Go standart kütüphanesinde zaman aşımı verilmeyen HTTP sunucuları yavaş başlık gönderen istemciler üzerinden dosya tanımlayıcısı/goroutine tükenmesine (Slowloris) açıktır.
* **Çözüm:** `http.Server` tanımına `ReadHeaderTimeout: 5 * time.Second` koruması eklendi.
* **Commit:** `df74c15` — `fix(server): configure ReadHeaderTimeout on healthcheck HTTP server`

### 5. `control-plane/internal/store/migrator.go` (Kritiklik: DÜŞÜK)
* **Problem:** `newMigrateInstance` fonksiyonunda `stdlib.OpenDBFromPool(m.pool)` ile açılan `*sql.DB` bağlantısı, `migrate.NewWithDatabaseInstance` aşamasında hata alınması durumunda kapatılmıyordu (`driver.Close()` ve `sqlDB.Close()` çağrılmıyordu).
* **Çözüm:** Hata yollarında açıkça `driver.Close()` ve `sqlDB.Close()` çağrılarak kaynak sızıntısı önlendi.
* **Commit:** `6b70eb4` — `fix(migrate): prevent sqlDB resource leak on migration driver initialization error`

### 6. `control-plane/pkg/protocol/frame.go` (Kritiklik: DÜŞÜK)
* **Problem:** 64-paketlik kayar pencereli anti-replay koruyucusunda (`ReplayWindow`), bit haritası kontrolleri `1 << absDiff` şeklinde tipsiz tamsayı sabitiyle yapılıyordu. Farklı mimarilerde ve derleyici bağlamlarında açık 64-bit genişlik garantisi sağlamak için tür güvenliği artırılmalıydı.
* **Çözüm:** `uint64(1) << absDiff` açık tür dönüşümü uygulandı.
* **Commit:** `fix(protocol): use explicit uint64 in replay window bit shifts and add code-review.md`

---

## 3. Doğrulama ve Test Matrisi

Tüm yamalar uygulandıktan sonra aşağıdaki testler uçtan uca koşturulmuş ve %100 yeşil tamamlanmıştır:

| Test Paketi | Komut | Durum | Açıklama |
| :--- | :--- | :--- | :--- |
| **C Runner Testleri** | `make -C runner test` | ✅ PASS | Arena, Anti-Replay ve Executor harness testleri eksiksiz geçti. |
| **Go Birim Testleri** | `cd control-plane && go test -v ./...` | ✅ PASS | Tüm çekirdek paketler (protocol, statemachine, scope, store, server) hatasız. |
| **Go Race Detector** | `cd control-plane && go test -race ./...` | ✅ PASS | 0 race condition. |
| **Go Vet** | `cd control-plane && go vet ./...` | ✅ PASS | 0 uyarı/hata. |
| **PostgreSQL Entegrasyon** | `make test_db` | ✅ PASS | Port 5099 üzerinde 7 tablo CRUD, INET/JSONB sadakati ve WORM advisory lock append testleri geçti. |

---

## 4. Altı Aşamalı Commit Tablosu

| # | Commit SHA | Kapsam | Mesaj |
| :---: | :---: | :--- | :--- |
| 1 | `37906e9` | `control-plane` | `fix(ledger): serialize audit ledger append with advisory lock subquery` |
| 2 | `911c082` | `runner` | `fix(runner): rewind memfd file offset to beginning before execution` |
| 3 | `b36d44f` | `runner` | `fix(runner): add watchdog timeout grace period and disarm alarm on exit` |
| 4 | `df74c15` | `control-plane` | `fix(server): configure ReadHeaderTimeout on healthcheck HTTP server` |
| 5 | `6b70eb4` | `control-plane` | `fix(migrate): prevent sqlDB resource leak on migration driver initialization error` |
| 6 | *HEAD* | `protocol & docs` | `fix(protocol): use explicit uint64 in replay window bit shifts and add code-review.md` |

Tüm commit'ler `Co-authored-by: 0x4nyroot <0x4nyroot@users.noreply.github.com>` künyesi ile mühürlenmiştir.
