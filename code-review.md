# 🔍 Rric00 (Rico) — Bütünleşik Mimari Kod İnceleme ve Düzeltme Raporu (Comprehensive Code Review & Remediation Report)

> **Tarih:** 2026-10-14 (Son Güncelleme: 13 Ekim Faz 3 Commit İncelemeleri ve Yamaları)  
> **Dal (Branch):** `refactor/production-readiness`  
> **Kapsam:** 10, 11, 12 ve 13 Ekim 2026 tarihlerinde atılan tüm commit'lerin derinlemesine mimari incelemesi, güvenlik denetimi ve düzeltme yamaları  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099, Sıfır Kalıntı / Zero-Residue, Fail-Closed Scope, Mühendislik Dürüstlüğü)  
> **Co-Author:** `0x4nyroot <0x4nyroot@users.noreply.github.com>`

---

## 1. Yönetici Özeti (Executive Summary)

10-13 Ekim 2026 tarihleri arasında Rric00 platformu üzerinde üç ana geliştirme fazı icra edilmiştir:
1. **Faz 1 (Musl-Static Ephemeral Runner Temeli):** Saf C dili ile yazılmış, harici bağımlılığı olmayan, `memfd_create` tabanlı disk izi bırakmayan (in-situ execution) ve `explicit_bzero` ile sıfır kalıntı (zero-residue) prensibini uygulayan geçici çalıştırıcı çekirdeği.
2. **Faz 2 (PostgreSQL 5099 Persistence & WORM Ledger):** 5099 portu üzerinde ACID garantili 7 tablolu ilişkisel veri modeli, fail-closed scope doğrulama motoru, advisory lock korumalı WORM (Write-Once-Read-Many) adli denetim defteri (Audit Ledger) ve durum makineleri.
3. **Faz 3 (Wire Protocol v3 & Cross-Language TCP Interop):** 13 Ekim 2026 tarihinde atılan 19 commit ile hayata geçirilen; karşılıklı X25519 + Ed25519 el sıkışması (mutual handshake), RFC 8439 ChaCha20-Poly1305 AEAD akış şifrelemesi, 64-bit kayar pencereli anti-replay savunması, acil durum sonlandırma anahtarı (killswitch) ve C Runner ile Go Control Plane arasındaki canlı TCP olay akışı.

Yapılan detaylı Principal Software Engineer ve Güvenlik İncelemesinde iki dalga halinde toplam **11 kritik/yüksek/orta seviyeli zafiyet ve mantık hatası** tespit edilmiş, ampirik olarak test edilmiş ve atomik commit'ler halinde `0x4nyroot` künyesi ile mühürlenerek yamalanmıştır.

---

## 2. Faz 1 ve Faz 2 İnceleme Bulguları ve Uygulanan İlk Dalga Yamalar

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
* **Commit:** `5759534` — `fix(protocol): use explicit uint64 in replay window bit shifts and add code-review.md`

---

## 3. Faz 3 (13 Ekim) Wire Protocol v3 İnceleme Bulguları ve Uygulanan İkinci Dalga Yamalar

13 Ekim 2026 tarihinde atılan 19 commit (`3ce9c66` ... `e56690e`) kapsamlı bir güvenlik ve mimari incelemeye tabi tutulmuş; C Runner ve Go Control Plane'in kritik sınırlarında 5 adet yüksek ve kritik seviyeli mantık/güvenlik açığı tespit edilerek yamalanmıştır.

### 1. `runner/src/crypto.c` (Kritiklik: KRİTİK — RFC 8439 Sıfır-Bayt AEAD Doğrulaması)
* **Problem:** `crypto_aead_encrypt` ve `crypto_aead_decrypt` fonksiyonlarında yük uzunluğu 0 (`len == 0`) olduğunda dahi `!ciphertext` veya `!plaintext` pointer'ları için fail-closed `-1` dönülüyordu. RFC 8439 standardına göre sıfır baytlık bir düz metin şifrelendiğinde 0 bayt şifreli metin ve 16 bayt Poly1305 MAC etiketi üretilir. Bu katı `NULL` denetimi sebebiyle boş yük taşıyan heartbeat ve cleanup onay çerçeveleri (`FRAME_HEARTBEAT_ACK`, `FRAME_CLEANUP_ACK`) AEAD etiketi üretemeyerek şifreleme hatası veriyordu.
* **Çözüm:** `(len > 0 && !ciphertext)` ve `(len > 0 && !plaintext)` koşulları eklenerek uzunluk sıfır olduğunda NULL tamponlara izin verildi ve 16 baytlık Poly1305 MAC etiketi başarıyla doğrulandı.
* **Commit:** `7073649` — `fix(runner/crypto): allow null buffers on zero-length aead operations`

### 2. `runner/src/session.c` (Kritiklik: KRİTİK / YÜKSEK — Kimlik Doğrulamalı Killswitch & Bellek Güvenliği)
* **Problem 1 (Kimlik Doğrulamasız Acil Durum DoS Açığı):** `session_network_event_loop` içerisinde `FRAME_ABORT_EMERGENCY` çerçevesi ve `FLAG_EMERGENCY_ABORT` bayrağı, paket AEAD Poly1305 etiketinden geçirilmeden (`crypto_aead_decrypt`) önce işleniyordu. Bu durum, ağ hattı üzerindeki herhangi bir yetkisiz saldırganın (on-path attacker) oturum anahtarına sahip olmadan sahte bir iptal çerçevesi ile ajanın tüm görevlerini ve süreçlerini anında sonlandırabilmesine (Denial-of-Service) yol açıyordu.
* **Problem 2 (Yığın Bellek Sızıntısı - Uninitialized Memory Leak):** Boş yük taşıyan çerçeveler şifrelenirken `crypto_aead_encrypt` fonksiyonunun dönüş kodu denetlenmiyordu. Olası bir şifreleme arızasında yığın üzerindeki rastgele bellek baytları ağa basılabilirdi.
* **Problem 3 (Bump Arena Bellek Tükenmesi / OOM):** `while(1)` ağ olay döngüsü içinde her gelen paket bump-pointer arenadan tahsis alıyordu; ancak döngü iterasyonlarında `arena->offset` sıfırlanmıyordu. Uzun süren TCP oturumlarında 4 MB'lık bellek arenası dolarak sessizce OOM hatası veriyordu.
* **Problem 4 (Protokol Şema Uyumsuzluğu):** Görev yürütme çıktısı Control Plane'in beklediği `EvidenceChunkPayload` (Base64 + SHA-256 digest) JSON şeması yerine doğrudan ham metin olarak gönderiliyordu.
* **Çözüm:**
  - Acil durum killswitch değerlendirmesi Poly1305 AEAD doğrulamasının arkasına taşındı; imzasız/geçersiz çerçeveler yok sayıldı.
  - Kurulmuş v3 oturumlarında şifresiz çerçeveler `fail-closed` ilkesiyle anında reddedildi.
  - Her döngü iterasyonunun başında `arena->offset = 0` çağrılarak bellek tükenmesi kesin olarak engellendi.
  - Şifreleme dönüş kodları kontrol edildi ve tamponlar sıfırlandı.
  - Kanıt akışı `EvidenceChunkPayload` Base64 + SHA-256 formatına uyarlandı; GCC `-Werror=format-truncation` hatasını önlemek için `ev_b64[2048]` ve `ev_json[8192]` boyutlandırması yapıldı.
* **Commit:** `1ab2f64` — `fix(runner/session): authenticate emergency abort, prevent stack leak and memory exhaustion`

### 3. `runner/src/executor.c` (Kritiklik: ORTA — İkili Eklenti ELF Başlık Koruması & Dinamik Bütçe)
* **Problem:** `executor_run_payload` fonksiyonu, başında `#!` shebang'i olmayan her yükü kabuk betiği varsayıp başına `#!/bin/sh\n` ekliyordu. Bu mantık, doğrudan derlenmiş bir C/Go ELF ikili eklentisi (binary plugin) çalıştırılmak istendiğinde ELF başlığındaki sihirli baytları (`\x7fELF`) bozarak dosyanın çalıştırılamamasına (`Exec format error`) neden oluyordu. Ayrıca test ortamlarında kullanılan küçük bellek arenalarında (64KB) statik 256KB çıktı tamponu talebi OOM ile sonuçlanıyordu.
* **Çözüm:** Yükün ilk 4 baytı `\x7fELF` kontrolünden geçirildi; ikili dosyalar shebang eklenmeden doğrudan `memfd` üzerinden yürütüldü. Çıktı tamponu (output buffer) arenada kalan boş alana göre dinamik olarak bütçelendi.
* **Commit:** `1160557` — `fix(runner/executor): preserve elf binary header in executor_run_payload`

### 4. `runner/src/main.c` (Kritiklik: YÜKSEK — Ağ Modunda Watchdog Erken Sonlanma Koruması)
* **Problem:** Ağ kipine girmeden önce süreç genelinde `runner_setup_watchdog(timeout_seconds + 5)` çağrılarak 35 saniyelik bir `alarm(35)` kuruluyordu. Ağ modunda TCP üzerinden Control Plane'den görev bekleyen ajan, 35 saniye sonra gelen `SIGALRM` sinyaliyle zamansız ve aniden öldürülüyordu (`_exit(142)`).
* **Çözüm:** Ağ moduna girildiğinde alarm kurulmadan sadece acil durum sinyal işleyicileri kaydedildi (`runner_setup_watchdog(0)`). Süreç alarmı yalnızca yerel CLI komut yürütme moduna tahsis edildi.
* **Commit:** `24e6ae6` — `fix(runner/main): disarm watchdog alarm in network mode`

### 5. `control-plane/internal/orchestrator/dispatcher.go` (Kritiklik: YÜKSEK — Şifreleme Düşürme (Downgrade) & Deadline Koruması)
* **Problem 1 (Plaintext Downgrade Zafiyeti):** El sıkışması tamamlanmış ve `Established` durumuna geçmiş bir `WireSession` üzerinde gelen çerçevelerde `FlagEncrypted` bayrağının bulunmaması durumunda paket sessizce düz metin (plaintext) olarak kabul ediliyordu. Araya giren bir saldırganın şifresiz enjeksiyon yapmasına açıktı.
* **Problem 2 (TCP I/O Deadline Eksikliği):** Yapılandırmadaki `WriteTimeout` ve `ReadTimeout` değerleri `net.Conn` soketlerine uygulanmıyordu. Yavaş veya asılı kalan istemciler goroutine sızıntısına yol açabilirdi.
* **Problem 3 (Oturum ID Çakışması):** Hızlı yeniden bağlanmalarda `RemoteAddr` ve `StreamID` aynı kaldığında eski oturumun silinmesi yeniyi haritadan düşürüyordu.
* **Çözüm:**
  - Kurulmuş oturumlarda şifresiz çerçeveler `ErrSessionNotEncrypted` ile fail-closed reddedildi.
  - Her okuma ve yazma öncesinde `SetDeadline` uygulanarak zaman aşımı güvenceye alındı.
  - Nanosaniye zaman damgalı çakışmasız oturum ID'si (`fmt.Sprintf("%s-%d-%d", ..., time.Now().UnixNano())`) üretildi.
  - `acceptLoop` içinde geçici soket hatalarında CPU sömürüsünü önlemek için 50ms bekleme eklendi.
* **Commit:** `ede03bd` — `fix(orchestrator): enforce encryption, configure io deadlines, and prevent session id collision`

---

## 4. Bütünleşik Doğrulama ve Test Matrisi

Uygulanan tüm düzeltmelerin ardından C Ephemeral Runner ve Go Control Plane test paketleri uçtan uca koşturulmuş ve %100 oranında tam başarı elde edilmiştir.

### C Ephemeral Runner Testleri (`make -C runner test`)
Derleyici Bayrakları: `-Wall -Wextra -Werror -pedantic -std=c11`

| Test İkili Dosyası | Kapsam ve Doğrulanan Güvenlik Kontrolleri | Sonuç |
| :--- | :--- | :---: |
| `test_arena` | Bump-pointer bellek hizalaması (8-bayt), taşma sınırları, `explicit_bzero` ile sıfır kalıntı sıfırlaması | ✅ PASS |
| `test_protocol` | RFC 8439 12-bayt deterministik Nonce, 64-bit Replay Window, Big-Endian başlık ayrıştırma, 16MB sınır denetimi | ✅ PASS |
| `test_executor` | `memfd_create` ile sıfır disk izi, stdout/stderr bellek içi yakalama, watchdog timeout & süreç sonlandırma | ✅ PASS |
| `test_crypto` | FIPS 180-4 bilinen SHA-256 vektörleri, RFC 5869 HKDF-SHA256, X25519 ECDH, Ed25519 imza & sahtecilik reddi, RFC 8439 AEAD | ✅ PASS |
| `test_handshake` | Karşılıklı X25519 + Ed25519 el sıkışma FSM'si, MITM sahte imza ve anahtar manipülasyonu fail-closed reddi | ✅ PASS |
| `test_network` | Non-blocking TCP soket yöneticisi, tam çift yönlü olay akışı, AEAD doğrulamalı acil durum killswitch ve temiz çıkış | ✅ PASS |
| `test_interop_client` | Çapraz dil interop test koşucusu ikili dosyası | ✅ PASS |

### Go Control Plane & Interop Testleri (`cd control-plane && go test -v ./...`)

| Paket | Kapsam | Sonuç |
| :--- | :--- | :---: |
| `pkg/protocol` | RFC 8439 ChaCha20-Poly1305 resmi vektörleri, 16MB sınır kontrolü, frame chunking & streaming codec | ✅ PASS |
| `pkg/protocol` (Interop) | Canlı TCP üzerinden **Go Control Plane <-> C Ephemeral Runner** çapraz dil el sıkışması ve kanıt akışı (`TestInterop_LiveTCP_CrossLanguage_CRunner`) | ✅ PASS |
| `internal/orchestrator` | Wire Protocol v3 TCP dispatcher, oturum FSM, fail-closed şifreleme zorunluluğu, concurrent stress | ✅ PASS |
| `internal/store/repository`| PostgreSQL 5099 portu üzerinde 7 tablo CRUD, advisory lock WORM defteri append, INET/JSONB bütünlüğü | ✅ PASS |
| `cmd/rico-server` | HTTP `/healthz` Slowloris koruması (`ReadHeaderTimeout`), grace shutdown | ✅ PASS |
| **Go Race Detector** | `go test -race ./...` (Tüm paketlerde veri yarışması denetimi) | ✅ PASS (0 Data Race) |
| **Go Vet** | `go vet ./...` (Statik kod analizi) | ✅ PASS (0 Hata) |

---

## 5. Eksiksiz Commit Geçmişi Tablosu

Tüm commit'ler atomik olarak işlenmiş ve kullanıcı talimatı doğrultusunda **`Co-authored-by: 0x4nyroot <0x4nyroot@users.noreply.github.com>`** künyesi ile mühürlenmiştir:

| # | Commit SHA | Kapsam | Açıklama |
| :---: | :---: | :--- | :--- |
| 1 | `37906e9` | `control-plane` | `fix(ledger): serialize audit ledger append with advisory lock subquery` |
| 2 | `911c082` | `runner` | `fix(runner): rewind memfd file offset to beginning before execution` |
| 3 | `b36d44f` | `runner` | `fix(runner): add watchdog timeout grace period and disarm alarm on exit` |
| 4 | `df74c15` | `control-plane` | `fix(server): configure ReadHeaderTimeout on healthcheck HTTP server` |
| 5 | `6b70eb4` | `control-plane` | `fix(migrate): prevent sqlDB resource leak on migration driver initialization error` |
| 6 | `5759534` | `protocol & docs` | `fix(protocol): use explicit uint64 in replay window bit shifts and add code-review.md` |
| 7 | `7073649` | `runner/crypto` | `fix(runner/crypto): allow null buffers on zero-length aead operations` |
| 8 | `1ab2f64` | `runner/session` | `fix(runner/session): authenticate emergency abort, prevent stack leak and memory exhaustion` |
| 9 | `1160557` | `runner/executor` | `fix(runner/executor): preserve elf binary header in executor_run_payload` |
| 10 | `24e6ae6` | `runner/main` | `fix(runner/main): disarm watchdog alarm in network mode` |
| 11 | `ede03bd` | `orchestrator` | `fix(orchestrator): enforce encryption, configure io deadlines, and prevent session id collision` |
| 12 | `46b491a` | `docs` | `docs(review): record Phase 3 code review findings and remediation matrix` |

---

## 6. Mühendislik Dürüstlüğü ve Mimari Durum Değerlendirmesi

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) kuralları çerçevesinde Rric00 platformunun güncel teknik konumu:

1. **Ürün Kimliği:** Rric00 bir zararlı yazılım (malware), botnet veya gizli istismar kiti değildir. Kurumsal savunma kontrollerini (EDR, SIEM, WAF, Segmentation) deterministik, matematiksel olarak doğrulanabilir ve geride kalıntı bırakmayan testlerle denetleyen **"Evidence-Driven Security Validation Platform"**dur.
2. **Mimari Aşama:** Sistem henüz tüm kurumsal ortam testlerinden geçmemiş olup **"Refactor / Production-Readiness Mimari Dönüşüm Aşaması"**ndadır; temelsiz "kırılamaz / FUD / production-grade" gibi pazarlama iddiaları kesinlikle reddedilmiştir.
3. **Sıfır Kalıntı ve Güvenlik:** Ajanın kalıcılık (persistence) sağlaması yasaktır. Tüm bellek alanları `explicit_bzero` ile sıfırlanmakta, görevler `memfd_create` üzerinden RAM'de icra edilmekte ve kapsam dışı (out-of-scope) tek bir işlem dahi sert bir `SCOPE_VIOLATION` hatasıyla anında fail-closed durdurulmaktadır.
4. **Veritabanı Standardı:** PostgreSQL veritabanı portu kesin olarak **`5099`** olarak belirlenmiş olup standart 5432 kullanımı yasaklanmıştır.
