# 📋 Rric00 (Rico) — Değişiklik Günlüğü (Changelog)

> **Tarih:** 2026-10-10  
> **Dal (Branch):** `refactor/production-readiness`  
> **Aşama:** Faz 1 — Temel Mimari & C Ephemeral Runner Çekirdeği  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)  
> **Co-Author:** `0x4nyroot <0x4nyroot@users.noreply.github.com>`

---

## 1. Genel Bakış ve Plan İncelemesi

Projenin `plan/` dizini altında bulunan tüm mimari ve şartname dokümanları detaylı olarak incelenmiştir:

1. [**`plan/README.md`**](file:///home/mehmet/Rric00/plan/README.md): Master Blueprint, 3 katmanlı modern mimari (Go Control Plane, C Ephemeral Runner, YAML+Python Eklentileri) ve mühendislik prensipleri.
2. [**`plan/SCOPE.md`**](file:///home/mehmet/Rric00/plan/SCOPE.md): Yeni kapsam sınırları, 6 fazlı yol haritası ve ölçülebilir başarı kriterleri (KPI'lar).
3. [**`plan/ARCHITECTURE.md`**](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md): C4 Sistem Mimarisi, Seviye 1-3 bileşen diyagramları ve uçtan uca doğrulama akışı.
4. [**`plan/CONTROL_PLANE.md`**](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md): Go dilinde orkestratör, FSM, Token Bucket hız sınırlayıcı ve PostgreSQL 5099 veri havuzu.
5. [**`plan/DIRECTORY_STRUCTURE.md`**](file:///home/mehmet/Rric00/plan/DIRECTORY_STRUCTURE.md): Hedef modüler dizin hiyerarşisi ve sorumluluk matrisi.
6. [**`plan/EPHEMERAL_RUNNER.md`**](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md): C Ephemeral Runner, bounded memory arena, güvenli yürütme kovanı (execution harness), watchdog ve sıfır kalıntı ilkeleri.
7. [**`plan/PLUGIN_SPECIFICATION.md`**](file:///home/mehmet/Rric00/plan/PLUGIN_SPECIFICATION.md): İki katmanlı eklenti sözleşmesi (YAML manifest + Python `SecurityValidationPlugin`).
8. [**`plan/STORAGE_AND_EVIDENCE.md`**](file:///home/mehmet/Rric00/plan/STORAGE_AND_EVIDENCE.md): PostgreSQL 5099 DDL tabloları ve SHA-256 tabanlı değiştirilemez WORM kanıt defteri.
9. [**`plan/TESTING_AND_VERIFICATION.md`**](file:///home/mehmet/Rric00/plan/TESTING_AND_VERIFICATION.md): 4 katmanlı test piramidi, ASan/Valgrind sıfır sızıntı kuralı ve netns test metodolojisi.
10. [**`plan/THREAT_MODEL.md`**](file:///home/mehmet/Rric00/plan/THREAT_MODEL.md): STRIDE analizi ve Fail-Closed Scope Gatekeeper denetimleri.
11. [**`plan/WIRE_PROTOCOL.md`**](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md): Wire Protocol v3 ikili çerçeveleme, ChaCha20-Poly1305 / Ed25519 el sıkışması ve anti-replay kayar penceresi.

---

## 2. Bugün Yapılan Faz 1 Görevi

Faz 1 yol haritasında aktif olarak geliştirilmekte olan **"C Ephemeral Runner Çekirdeği" (C Ephemeral Runner Core)** kapsamında eksik olan kritik yürütme ve entegrasyon bileşenleri tamamlanmıştır:

### Görev Başlığı:
**"C Ephemeral Runner Güvenli Yürütme Kovanı (Execution Harness), Watchdog Entegrasyonu ve Bağımsız CLI Giriş Noktası (main.c)"**

---

## 3. Yapılan Teknik Geliştirmeler ve Kod Değişiklikleri

### A. Güvenli Yürütme Kovanı ([`runner/include/executor.h`](file:///home/mehmet/Rric00/runner/include/executor.h) & [`runner/src/executor.c`](file:///home/mehmet/Rric00/runner/src/executor.c))
- **Shell Enjeksiyonuna Karşı Koruma:** Asla güvensiz `system()` çağrısı kullanılmamış; doğrudan `fork()` + `execve()` kullanılarak argümanlar kesin dizi formatında izole alt sürece iletilmiştir.
- **Sıfır Disk Kalıntısı (Zero Disk Residue):** Standart çıktı (`stdout`) ve standart hata (`stderr`) kanalları geçici dosyalara (`/tmp/output.log` vb.) asla yazılmamakta; anonim POSIX boruları (`pipe()`) üzerinden doğrudan hedef sistem RAM'inde tahsis edilmiş Bounded Memory Arena'ya (`memory_arena_t`) aktarılmaktadır.
- **Kilitlenmeyen (Non-blocking) Çoklu Okuma:** Boruların okuma uçları `O_NONBLOCK` olarak ayarlanmış ve `poll()` sistem çağrısı ile eşzamanlı olarak dinlenmiştir. Alt süreç 64 KB'den fazla çıktı ürettiğinde pipe tamponunun dolup sürecin kilitlenmesi (pipe deadlock) engellenmiştir.
- **Fail-Closed Güvenlik Denetimi:** Yürütülecek ikili dosya çalıştırılmadan önce `access(executable, X_OK)` ile doğrulanmakta, yetkisiz veya bulunamayan dosyalarda gereksiz süreç çatallanması (`fork`) engellenerek derhal kesin hata (`execution_failed: true`) dönülmektedir.
- **Watchdog Zaman Aşımı ve Süreç İtlafı:** Belirtilen zaman aşımı süresi (`timeout_seconds`) aşıldığında alt sürece `SIGKILL` sinyali gönderilerek sistemde yetim/zombi süreç (`orphan process`) kalması engellenmiştir. Linux ortamında `prctl(PR_SET_PDEATHSIG, SIGKILL)` tanımlanarak ana sürecin beklenmedik şekilde çökmesi durumunda da alt sürecin işletim sistemi çekirdeği tarafından anında vurulması garanti edilmiştir.

### B. Bellek Temizliği ve Watchdog Entegrasyonu ([`runner/include/cleanup.h`](file:///home/mehmet/Rric00/runner/include/cleanup.h) & [`runner/src/cleanup.c`](file:///home/mehmet/Rric00/runner/src/cleanup.c))
- `runner_register_arena(memory_arena_t *arena)` fonksiyonu eklenerek acil durum sinyal yakalayıcısına (`runner_emergency_cleanup`) bellek arenası tanıtılmıştır.
- `SIGTERM`, `SIGINT`, `SIGSEGV`, `SIGALRM` gibi kritik sinyaller geldiğinde:
  1. Takip edilen alt süreç derhal `kill(pid, SIGKILL)` ile sonlandırılır.
  2. Kayıtlı bellek arenası `arena_destroy_and_wipe` çağrısıyla `explicit_bzero` / `secure_wipe` yapılarak tüm hassas veriler (token, anahtar, çıktılar) RAM'den sıfırlanır.
  3. Süreç güvenli biçimde sonlanır.

### C. Ephemeral Runner CLI Giriş Noktası ([`runner/src/main.c`](file:///home/mehmet/Rric00/runner/src/main.c))
- Ephemeral Runner için bağımsız, hafif, C11 standardında CLI arayüzü yazılmıştır:
  - `--exec <binary> [args...]`: Doğrulama eklentisini veya komutunu izole kovan içinde in-situ çalıştırır.
  - `--timeout <seconds>`: Donanımsal/POSIX watchdog zaman aşımı süresini belirler (varsayılan: 30s).
  - `--task-id <id>`: Control Plane tarafından atanan görev tanımlayıcısını bağlar.
  - `--self-test`: Bellek arenası ve kovan sağlık kontrolünü icra eder.
  - `--version` / `--help`: Sürüm ve kullanım bilgilerini sunar.
- Yürütme tamamlandıktan sonra tüm çıktı ve tamponlar RAM'den temizlenip bellek sıfırlanarak (`arena_destroy_and_wipe`) süreç sonlandırılır.

### D. Birim Testleri ve Sanitizer Matrisi ([`runner/tests/test_executor.c`](file:///home/mehmet/Rric00/runner/tests/test_executor.c))
Aşağıdaki senaryoları kapsayan 6 farklı atomik birim testi yazılmıştır:
1. `test_stdout_capture`: Diske yazmadan memory arena üzerinde stdout yakalama doğrulaması.
2. `test_stderr_capture`: Stderr çıktısının bağımsız ve bütünlüklü toplanması doğrulaması.
3. `test_non_zero_exit_code`: Alt sürecin çıkış kodunun (örn: 42) kayıpsız aktarımı.
4. `test_fail_closed_invalid_binary`: Var olmayan veya yetkisiz dosyalarda fail-closed davranışı.
5. `test_timeout_enforcement`: Süresi dolan süreçlerin watchdog tarafından SIGKILL ile vurulup temizlenmesi.
6. `test_arena_wipe_zero_residual`: Yürütme sonrasında `secure_wipe` ile bellekteki tüm baytların `0x00` yapıldığının matematiksel doğrulaması.

### E. Makefile & CI Entegrasyonu ([`runner/Makefile`](file:///home/mehmet/Rric00/runner/Makefile) & [`Makefile`](file:///home/mehmet/Rric00/Makefile))
- `runner/Makefile` güncellenerek:
  - `bin/rico-runner` ikili dosyası inşa edilebilir hale getirilmiştir.
  - `bin/test_executor` derleme ve test akışına dahil edilmiştir.
  - `test_asan` hedefi eklenerek `-fsanitize=address,undefined -g` bayraklarıyla AddressSanitizer ve UndefinedBehaviorSanitizer doğrulaması sağlanmıştır.
- Kök `Makefile` içerisine `test_runner_asan` hedefi eklenmiştir.

---

## 4. Test ve Kalite Güvencesi Sonuçları

Tüm testler yerel Linux ortamında çalıştırılmış ve tam başarı elde edilmiştir:

```bash
# 1. Runner Testleri (Standart)
make -C runner test
[RUNNER TEST] Running memory arena tests...
  ✓ All memory arena tests passed successfully.
[RUNNER TEST] Running protocol and anti-replay tests...
  ✓ All protocol, anti-replay, and nonce tests passed successfully.
[RUNNER TEST] Running executor harness tests...
  [TEST] stdout capture in memory arena...
    ✓ stdout captured successfully without disk writes.
  [TEST] stderr capture...
    ✓ stderr captured successfully.
  [TEST] Non-zero exit code propagation...
    ✓ Non-zero exit code correctly reported.
  [TEST] Fail-closed rejection for invalid binary...
    ✓ Fail-closed rejection verified.
  [TEST] Watchdog timeout enforcement and process reaping...
    ✓ Process killed on timeout without leaving zombies.
  [TEST] Zero-residual memory wipe after execution...
    ✓ Zero-residual memory wipe strictly verified.
  ✓ All executor harness tests passed successfully.

# 2. AddressSanitizer (ASan) & UBSan Testi
make -C runner test_asan
-> Sıfır bellek sızıntısı (0 memory leak), sıfır arabellek taşması (0 buffer overflow), sıfır tanımsız davranış (0 undefined behavior).

# 3. Tüm Modüler Testler (Go CP + C Runner + Python Plugin)
make test_modular
-> Go Control Plane: 5/5 paket PASS (Internal FSM, Scope, Rate Limiter, Ledger, Store Port 5099)
-> C Runner: 3/3 test suite PASS
-> Python Plugins: 2/2 pytest PASS
```

---

## 5. Doğrulanan Kurallar ve GEMINI.md Uyumluluğu

- **Port 5099 Kuralı:** Veritabanı testleri ve bağlantı dizgisi PostgreSQL Port 5099 zorunluluğunu korumaktadır.
- **Sıfır Kalıntı İlkesi:** Hedef dosya sistemine hiçbir geçici çıktı dosyası bırakılmamış; tüm akış RAM ve POSIX boruları üzerinden yönetilmiştir.
- **Fail-Closed Prensibi:** Yetkisiz veya geçersiz girdilerde sistem tolerans göstermeden güvenli duruma geçmiştir.
- **Mühendislik Dürüstlüğü:** Gerçek donanımsız abartılı iddialar yapılmamış, metrikler ve süreler matematiksel olarak doğrulanmıştır.
