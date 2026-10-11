# 📋 Rric00 (Rico) — Değişiklik Günlüğü (Changelog)

> **Tarih:** 2026-10-11  
> **Dal (Branch):** `refactor/production-readiness`  
> **Aşama:** Faz 1 — Temel Mimari & Ephemeral Runner Çekirdeği (Tamamlandı ✅)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)  
> **Co-Author:** `0x4nyroot <0x4nyroot@users.noreply.github.com>`

---

## 1. Genel Durum ve Faz 1 Kapanışı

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
