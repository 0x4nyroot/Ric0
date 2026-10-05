# 🐚 Rric00 — Proje Kapsam Dokümanı

> **Proje:** Gelişmiş Ters Kabuk (Advanced Reverse Shell)  
> **Dil:** C  
> **Amaç:** Eğitim & Portföy  
> **Tarih:** 2026-07-26  
> **Durum:** 🟡 Planlama Aşaması

---

## ⚠️ Yasal Uyarı

Bu proje **tamamen eğitim ve portföy amaçlıdır**.  
Yalnızca kendi kontrol ettiğimiz sistemlerde ve izole Docker ortamında test edilecektir.  
Üçüncü taraf sistemlere karşı kullanılması **yasadışıdır** ve bu projenin kapsamı dışındadır.

---

## ✅ YAPILACAKLAR

### Aşama 1 — Temel TCP Bağlantı & Platform Desteği
- [x] Proje yapısı oluşturulacak (include/, src/, docker/, tests/)
- [ ] Platform soyutlama katmanı yazılacak (`platform.h/c`)
  - Linux socket API (`sys/socket.h`)
  - Windows socket API (`winsock2.h`) — `#ifdef` ile
  - macOS desteği (POSIX uyumlu, Linux ile ortak)
- [ ] Temel TCP server (listener) yazılacak
  - `bind()` → `listen()` → `accept()` akışı
  - Bağlantı bilgisi loglama (IP, port, zaman)
- [ ] Temel TCP client (implant) yazılacak
  - `connect()` ile sunucuya bağlanma
  - Komut alma → `popen()`/`system()` ile çalıştırma → çıktıyı geri gönderme
- [ ] Basit Makefile hazırlanacak (server ve client ayrı target)

### Aşama 2 — Özel Protokol Tasarımı
- [x] Paket yapısı tanımlanacak (`ghost_packet_t`)
  - Magic bytes (`0xGH`) — paket tanımlayıcı
  - Versiyon numarası
  - Paket tipi (enum)
  - Payload uzunluğu
  - Sequence ID (sıra numarası)
  - CRC32 checksum
- [x] Paket tipleri tanımlanacak
  - `PKT_HANDSHAKE` — el sıkışma
  - `PKT_KEY_EXCHANGE` — anahtar değişimi
  - `PKT_CMD_EXEC` — komut çalıştır
  - `PKT_CMD_RESULT` — komut sonucu
  - `PKT_FILE_UPLOAD` — dosya yükle
  - `PKT_FILE_DOWNLOAD` — dosya indir
  - `PKT_FILE_CHUNK` — dosya parçası
  - `PKT_HEARTBEAT` — canlılık kontrolü
  - `PKT_DISCONNECT` — bağlantı kes
- [x] Serialize / Deserialize fonksiyonları yazılacak
- [x] CRC32 hesaplama ve doğrulama implementasyonu

### Aşama 3 — AES-256 Şifreleme & Anahtar Değişimi
- [x] OpenSSL (`libssl-dev`) entegrasyonu
- [x] AES-256-CBC şifreleme/çözme fonksiyonları
  - PKCS7 padding
  - IV (Initialization Vector) üretimi
- [x] RSA anahtar çifti üretimi (key exchange için)
- [x] Anahtar değişim akışı
  - Server → RSA public key gönderir
  - Client → AES anahtarını RSA ile şifreleyip gönderir
  - Bundan sonra tüm trafik AES-256 ile şifreli
- [x] Şifreleme unit testleri (`tests/test_crypto.c`)

### Aşama 4 — Dosya Transfer Sistemi
- [x] Chunk tabanlı dosya gönderme (8KB parçalar)
- [x] Chunk tabanlı dosya alma ve birleştirme
- [x] Her chunk için CRC32 doğrulama
- [x] Toplam dosya için SHA-256 hash doğrulama
- [x] Upload komutu (`upload <local_path> <remote_path>`)
- [x] Download komutu (`download <remote_path> <local_path>`)
- [x] Transfer ilerleme takibi (yüzde gösterimi)
- [ ] Dosya transfer testleri (`tests/test_filetransfer.c`)

### Aşama 5 — Kalıcı Bağlantı & Auto-Reconnect
- [x] Heartbeat mekanizması (select() + HEARTBEAT_INTERVAL timeout)
- [x] Bağlantı kopma tespiti (heartbeat timeout → break → reconnect)
- [x] Otomatik yeniden bağlanma (auto-reconnect)
  - Exponential backoff algoritması (`delay *= 2`, max 300s)
  - `delay = min(base * 2^attempt, max_delay)`
- [x] Jitter ekleme (`platform_get_jitter_ms()` — %20 sapma)
- [x] Maksimum deneme sayısı konfigürasyonu (`MAX_RECONNECT_ATTEMPTS`)
- [x] Bağlantı durumu loglama (deneme sayısı, bekleme süresi, oturum durumu)
- [x] Kalıcılık (Persistence) - İşletim sistemine göre (Registry / .bashrc)

### Aşama 6 — Modüler Komut Sistemi
- [x] Function pointer tabanlı komut registry yapısı
- [x] Komut kayıt mekanizması (`cmd_register()`)
- [x] Komut çalıştırma dispatcher'ı (`cmd_execute()`)
- [x] Built-in komutlar:
  - [x] `sysinfo` — işletim sistemi, hostname, kullanıcı bilgisi
  - [x] `proclist` — çalışan process listesi
  - [x] `netstat` — ağ bağlantıları
  - [x] `download` — dosya indir (client.c özel durum)
  - [x] `upload` — dosya yükle (client.c özel durum)
  - [x] `shell <cmd>` — raw shell komutu çalıştır
  - [x] `help` — komut listesi
  - [x] `exit` — bağlantıyı kapat
- [x] Yeni komut ekleme kolaylığı (tek fonksiyon + register çağrısı)
- [x] `client.c` entegrasyonu (eski if-else → cmd_execute)

### Aşama 7 — Anti-Detection & Stealth
- [x] Process isim maskeleme (`prctl(PR_SET_NAME)` — Linux)
- [x] String obfuscation (kritik stringleri XOR ile gizleme)
- [x] Timing jitter (komutlar arası rastgele bekleme)
- [x] HTTP header wrapping (trafiği HTTP gibi göster)
- [ ] Bellek içi çalıştırma konsepti (`memfd_create` — Linux)

- [x] **Geçici ve Uyandırıcı Öğelerin Temizlenmesi (OPSEC Cleanup - Final Sürüm Öncesi):**
  - [x] Tüm `LOG_INFO`, `LOG_DEBUG`, `LOG_ERROR` makrolarının istemci (implant) tarafında derleme bayraklarıyla tamamen kapatılması (Sessiz mod).
  - [x] Dosya transferi (Aşama 4) sırasındaki SHA-256 ekran çıktıları ve "Yüzde kaç indi" gibi konsol yazılarının gizlenmesi.
  - [x] Bağlantı kurulduğunda, koptuğunda veya yeniden bağlandığında (Aşama 5) konsola basılan tüm durum mesajlarının istemciden silinmesi.
  - [x] Final derleme aşamasında Makefile içine `strip` komutu eklenerek binary içindeki tüm gereksiz fonksiyon isimleri ve debug sembollerinin silinmesi.

### Docker Test Ortamı
- [ ] `Dockerfile.server` — server container imajı
- [ ] `Dockerfile.client` — client container imajı
- [ ] `docker-compose.yml` — izole ağ + servis tanımları
- [ ] İzole bridge network (`172.20.0.0/24`)
- [ ] Server sabit IP (`172.20.0.10`)
- [ ] Client sabit IP (`172.20.0.20`)
- [ ] Otomatik test script'i (`docker/test_network.sh`)
- [ ] Loot dizini volume mount'u

### Genel
- [ ] Kapsamlı `README.md` yazılacak
- [ ] Makefile multi-target desteği (server, client, test, clean, docker)
- [ ] Her aşama sonrası Docker'da test
- [ ] Kod yorum ve dokümantasyonu

---


## 📦 Gerekli Araçlar

| Araç | Kurulum | Amaç |
|------|---------|------|
| `gcc` | `sudo apt install gcc` | C derleyici |
| `make` | `sudo apt install make` | Build sistemi |
| `libssl-dev` | `sudo apt install libssl-dev` | OpenSSL (şifreleme) |
| `docker` | [docs.docker.com](https://docs.docker.com/engine/install/) | Container ortamı |
| `docker-compose` | Docker ile gelir | Servis orchestration |
| `tcpdump` | `sudo apt install tcpdump` | Trafik analizi (opsiyonel) |
| `wireshark` | `sudo apt install wireshark` | GUI trafik analizi (opsiyonel) |

---

## 📊 Aşama Sırası & Bağımlılıklar

```
Aşama 1 (TCP Bağlantı)
    │
    ├── Docker Ortamı (paralel kurulabilir)
    │
    ▼
Aşama 2 (Protokol)
    │
    ▼
Aşama 3 (Şifreleme)  ← OpenSSL gerekli
    │
    ▼
Aşama 4 (Dosya Transfer)
    │
    ▼
Aşama 5 (Reconnect)
    │
    ▼
Aşama 6 (Komut Sistemi)
    │
    ▼
Aşama 7 (Anti-Detection)
    │
    ▼
✅ Proje Tamamlandı → Generator Entegrasyonu (ayrı proje)
```

---

## 🔴 V2 — ADIM 1: Multi-Threading & Session Yönetimi (rric00-core v2)

> **Hedef:** Sunucuyu single-threaded yapıdan çoklu bağlantı destekleyen, her istemciye özel thread atayan ve operatör tarafından oturumlar arası kolayca geçiş yapılabilen bir mimariye yükseltmek.
>
> **Bağımlılıklar:** v1 tamamlanmış olmalı (Aşama 1-7 ✅)

---

### V2-1.1 — Thread Pool & Çok İş Parçacıklı Altyapı

Mevcut `start_server()` fonksiyonu (server.c) tek bir `net_accept_connection()` çağrısı ile sadece 1 istemci kabul ediyor. Bu adımda sunucu, sürekli dinleyen bir ana thread ve her yeni bağlantıyı ayrı bir worker thread'e devreden bir yapıya geçecek.

**Yeni Dosyalar:**
- [x] `include/thread_pool.h` — Thread pool veri yapıları ve API tanımları
- [x] `src/server/thread_pool.c` — Thread pool implementasyonu

**Görevler:**

- [x] **V2-1.1.1** `thread_pool_t` struct tanımla
  - `pthread_t *threads` — worker thread dizisi
  - `task_queue` — görev kuyruğu (yeni bağlantıları sıraya almak için)
  - `pthread_mutex_t queue_lock` — kuyruk erişimi için mutex
  - `pthread_cond_t queue_cond` — kuyruğa yeni iş geldiğinde sinyal
  - `int thread_count` — aktif thread sayısı
  - `int shutdown` — pool kapatma flag'i

- [x] **V2-1.1.2** Thread pool API fonksiyonlarını yaz
  - `thread_pool_create(int max_threads)` → pool oluştur
  - `thread_pool_submit(pool, task_func, arg)` → kuyruğa görev ekle
  - `thread_pool_destroy(pool)` → pool'u düzgün kapat (tüm thread'leri join et)

- [x] **V2-1.1.3** Worker thread fonksiyonunu yaz (`worker_routine`)
  - Kuyruktan görev al (condition variable ile bekle)
  - Görevi çalıştır (her görev = bir client session handler)
  - Thread bitince tekrar kuyruğa dön (havuzdan çıkma)

- [x] **V2-1.1.4** `config.h`'a yeni sabitler ekle
  - `MAX_CLIENTS` — eş zamanlı maksimum istemci sayısı (varsayılan: 64)
  - `THREAD_POOL_SIZE` — thread havuzu büyüklüğü (varsayılan: 16)
  - `LISTEN_BACKLOG` değerini 1'den `MAX_CLIENTS`'a güncelle

- [x] **V2-1.1.5** `start_server()` fonksiyonunu refactor et (server.c)
  - Eski: tek `accept()` → tek istemci → komut döngüsü
  - Yeni: `while(1)` içinde `accept()` → yeni bağlantıyı thread pool'a submit et
  - Ana thread sadece listen + accept yapacak, komut işlemlerini thread'lere devredecek

- [x] **V2-1.1.6** `client_session_handler(void *arg)` fonksiyonunu yaz
  - Parametre: `session_t *session` (aşağıda tanımlanacak)
  - İçerik: key exchange → komut bekleme döngüsü (mevcut server.c while(1) bloğu buraya taşınacak)
  - Thread sonlandığında session state'i güncelle ve socket'i kapat

- [x] **V2-1.1.7** Makefile'a `-lpthread` flag'ini ekle
  - `LDFLAGS` satırına `-lpthread` ekle

---

### V2-1.2 — Session (Oturum) Yönetim Sistemi

Her bağlanan istemciye benzersiz bir Session ID atanacak. Operatör, oturumlar arasında geçiş yapabilecek, listeleyebilecek, öldürebilecek ve toplu komut gönderebilecek.

**Yeni Dosyalar:**
- [x] `include/session.h` — Session veri yapıları ve API tanımları
- [x] `src/server/session.c` — Session yönetim implementasyonu

**Görevler:**

- [x] **V2-1.2.1** `session_t` struct tanımla
  ```text
  typedef struct {
      int              id;              // Benzersiz session ID (1, 2, 3...)
      sock_t           socket_fd;       // İstemcinin socket descriptor'ı
      char             remote_ip[64];   // Bağlantı IP adresi
      uint16_t         remote_port;     // Bağlantı portu
      char             hostname[128];   // İstemcinin hostname bilgisi
      char             os_info[64];     // İstemcinin OS bilgisi (Linux/Windows)
      char             username[64];    // İstemcinin kullanıcı adı
      crypto_ctx_t     crypto;          // Bu session'a özel AES/RSA context
      pthread_t        thread_id;       // Bu session'ı yöneten thread
      session_status_t status;          // ACTIVE, IDLE, DEAD
      time_t           connected_at;    // Bağlantı zamanı
      time_t           last_activity;   // Son aktivite zamanı
  } session_t;
  ```

- [x] **V2-1.2.2** `session_status_t` enum tanımla
  - `SESSION_ACTIVE` — operatör bu session ile etkileşimde
  - `SESSION_IDLE` — bağlı ama şu an kullanılmıyor
  - `SESSION_DEAD` — bağlantı kopmuş / kapatılmış

- [x] **V2-1.2.3** Global session listesi yönetim yapısı
  - `session_manager_t` struct: session dizisi + sayaç + mutex
  - `pthread_mutex_t sessions_lock` — session listesine erişim için mutex
  - `int next_session_id` — auto-increment ID sayacı

- [x] **V2-1.2.4** Session CRUD API fonksiyonlarını yaz
  - `session_manager_init()` → manager'ı başlat
  - `session_create(net_conn_t *conn)` → yeni session oluştur, ID ata, listeye ekle
  - `session_remove(int id)` → session'ı listeden çıkar, socket'i kapat
  - `session_find(int id)` → ID ile session bul (pointer döndür)
  - `session_get_all(session_t **list, int *count)` → tüm session'ları al
  - `session_update_status(int id, session_status_t status)` → durum güncelle
  - `session_manager_cleanup()` → tüm session'ları kapat ve belleği temizle

- [x] **V2-1.2.5** Session oluşturma akışını `client_session_handler()`'a entegre et
  - `accept()` sonrası → `session_create()` çağır
  - Key exchange başarılı → session status = `SESSION_IDLE`
  - Handshake sırasında istemciden `hostname`, `os_info`, `username` bilgilerini al
  - Bağlantı koptuğunda → session status = `SESSION_DEAD`

- [x] **V2-1.2.6** İstemciden (client) sistem bilgisi alma mekanizması
  - Key exchange sonrası istemci otomatik olarak sysinfo gönderecek
  - Server tarafında bu bilgiyi parse edip session struct'ına yazacak
  - Client tarafında `client.c`'ye minimal ekleme: bağlantı sonrası otomatik sysinfo paketi

---

### V2-1.3 — Operatör Konsol Arayüzü (Lobby + Session Komutları)

Mevcut sunucu, doğrudan komut döngüsüne giriyor. V2'de operatör önce bir "lobby" ekranına düşecek, buradan oturumları yönetecek ve bir session seçtikten sonra o session'a komut gönderebilecek.

**Değişen Dosyalar:**
- [x] `src/server/server.c` — Ana akışın yeniden yapılandırılması
- [x] `include/session.h` — cmd_queue ve response_buffer eklenmesi
- [x] `src/server/session.c` — IPC mutex/cond init/cleanup ve session_manager_stop_all

**Yeni Dosyalar:**
- [x] `src/server/console.c` — Operatör konsol döngüsü
- [x] `src/server/console.h` — Konsol API tanımları

**Görevler:**

- [x] **V2-1.3.1** Lobby (Ana Menü) komut döngüsünü yaz
  - Prompt: `Rric00 > `
  - Bu döngüde operatör henüz hiçbir session'a bağlı değildir
  - Kullanılabilir komutlar: `sessions`, `use <id>`, `kill <id>`, `broadcast <cmd>`, `help`, `exit`

- [x] **V2-1.3.2** `sessions` komutu implementasyonu
  - Tüm aktif session'ları tablo formatında listele
  - Sütunlar: ID, Hostname, IP, OS, Username, Status, Connected At
  - Renkli çıktı (ANSI escape codes)
  ```text
  Rric00 > sessions

   ID   Hostname       IP              OS         User        Status    Connected
   --   --------       --              --         ----        ------    ---------
   1    PC-Ahmet       192.168.1.15    Linux      root        Active    2m ago
   2    PC-Mehmet      10.0.0.5        Windows    admin       Idle      15m ago
   3    SRV-DB01       172.16.0.10     Linux      postgres    Idle      1h ago
  ```

- [x] **V2-1.3.3** `use <id>` komutu implementasyonu
  - Belirtilen session'a geçiş yap
  - Prompt değişsin: `Rric00 [PC-Mehmet] > `
  - Bu modda girilen komutlar seçili session'ın thread'ine iletilecek
  - `background` veya `bg` komutu ile lobby'e geri dön

- [x] **V2-1.3.4** `kill <id>` komutu implementasyonu
  - Belirtilen session'ı sonlandır
  - Socket'i kapat, thread'i temizle, session status = DEAD
  - Kullanıcıya onay iste: `[?] Session #2 sonlandırılsın mı? (y/n)`

- [x] **V2-1.3.5** `broadcast <cmd>` komutu implementasyonu
  - Tüm ACTIVE/IDLE session'lara aynı komutu gönder
  - Her session'dan gelen cevabı sırayla ekrana bas
  ```text
  Rric00 > broadcast whoami

  [Session #1 - PC-Ahmet] root
  [Session #2 - PC-Mehmet] mehmet\admin
  [Session #3 - SRV-DB01] postgres
  ```

- [x] **V2-1.3.6** Session'a komut iletme mekanizması (Inter-Thread Communication)
  - Operatör lobby'den `use <id>` ile session seçtiğinde:
  - Komutlar operatör thread'inden → session thread'ine güvenli şekilde iletilmeli
  - Yöntem: Her session'a bir `cmd_queue` (komut kuyruğu) ekle
    - `pthread_mutex_t cmd_lock` + `pthread_cond_t cmd_ready`
    - Operatör komutu kuyruğa yazar, session thread'i okur ve çalıştırır
  - Cevaplar session thread'inden → operatör thread'ine geri iletilmeli
    - `response_queue` veya basit bir `char response_buffer[]` + flag

---

### V2-1.4 — Thread Safety & Senkronizasyon

Tüm paylaşımlı verilerin thread-safe olmasını garanti etmek.

**Görevler:**

- [x] **V2-1.4.1** Kritik bölgeleri tanımla ve mutex'le koru
  - Session listesi erişimi → `sessions_lock` (`mgr.lock`)
  - Her session'ın komut kuyruğu → `cmd_lock`
  - Log çıktıları (fprintf) → `log_lock` (`g_log_mutex`)
  - Oturum yaşam döngüsü ve Use-After-Free koruması → `ref_count` & `session_acquire`/`session_release`
  - Aktivite zamanı güncellemesi → `session_touch`

- [x] **V2-1.4.2** Race condition ve deadlock kontrolleri
  - Mutex sıralaması kuralı belirle (Seviye 0: log, Seviye 1: mgr, Seviye 2: cmd, Seviye 3: resp, Seviye 4: queue)
  - Timeout'lu lock denemesi (`pthread_mutex_timedlock` / `mutex_timedlock_sec`)
  - Thread sonlanma koşullarında mutex'lerin düzgün serbest bırakılması

- [x] **V2-1.4.3** Graceful shutdown mekanizması
  - `SIGINT` (Ctrl+C) ve `SIGTERM` handler'ı ekle (`sigaction` tabanlı)
  - Tüm session thread'lerini düzgünce kapat (`session_manager_stop_all`)
  - Thread pool'u destroy et (`thread_pool_destroy`)
  - Tüm socket'leri kapat
  - Bellek sızıntısı olmaması için deterministik 6 aşamalı cleanup sırası uygula

---

### V2-1.5 — Testler & Doğrulama

- [ ] **V2-1.5.1** Çoklu bağlantı testi
  - 3+ istemciyi aynı anda bağla, her birinin ayrı session aldığını doğrula
  - `sessions` komutu ile listelendiğini kontrol et

- [ ] **V2-1.5.2** Session geçiş testi
  - `use <id>` ile session'lar arası geçiş yap
  - Her session'a farklı komut gönder, doğru cevap geldiğini doğrula

- [ ] **V2-1.5.3** Session kill testi
  - `kill <id>` ile session sonlandır
  - Listeden düştüğünü, socket'in kapandığını doğrula

- [ ] **V2-1.5.4** Broadcast testi
  - `broadcast whoami` ile tüm session'lara komut gönder
  - Her birinden farklı cevap geldiğini doğrula

- [ ] **V2-1.5.5** Stres testi
  - Aynı anda `MAX_CLIENTS` kadar bağlantı denemesi
  - Thread pool'un doğru çalıştığını kontrol et
  - Bellek sızıntısı kontrolü (valgrind ile)

---

### 📁 V2 Adım 1 Sonrası Dosya Yapısı (Hedef)

```text
rric00-core/
├── include/
│   ├── config.h          ← MAX_CLIENTS, THREAD_POOL_SIZE eklendi
│   ├── platform.h        ← (değişiklik yok)
│   ├── network.h         ← (değişiklik yok)
│   ├── crypto.h          ← (değişiklik yok)
│   ├── commands.h        ← (değişiklik yok)
│   ├── session.h         ← ✨ YENİ — Session struct & API
│   └── thread_pool.h     ← ✨ YENİ — Thread pool struct & API
├── src/
│   ├── server/
│   │   ├── server.c      ← 🔄 REFACTOR — accept loop + thread pool entegrasyonu
│   │   ├── server.h      ← 🔄 GÜNCELLE
│   │   ├── session.c     ← ✨ YENİ — Session CRUD implementasyonu
│   │   ├── thread_pool.c ← ✨ YENİ — Thread pool implementasyonu
│   │   ├── console.c     ← ✨ YENİ — Operatör lobby & komut arayüzü
│   │   └── console.h     ← ✨ YENİ — Konsol API
│   ├── client/
│   │   ├── client.c      ← 🔄 MİNİMAL — Bağlantı sonrası sysinfo gönderimi
│   │   └── client.h
│   ├── common/           ← (değişiklik yok)
│   └── main_server.c     ← (minimal değişiklik)
├── Makefile              ← 🔄 -lpthread, yeni .c dosyaları eklendi
└── ...
```

---

## 🟡 V2 — ADIM 2: Generator / Payload Builder (rric00-generator)

> **Hedef:** Operatörün elle C kaynak kodu düzenleyip derlemek zorunda kalmadan, sadece IP, Port ve hedef OS bilgisini girerek tek komutla hazır payload (client binary) üretebilmesini sağlayan bir Python CLI aracı geliştirmek.
>
> **Bağımlılıklar:** v2 Adım 1 tamamlanmış olmalı (Multi-Threading & Session Yönetimi ✅)
>
> **Dil:** Python 🐍
>
> **Konum:** Aynı repo içinde `generator/` klasörü altında

---

### V2-2.1 — Proje İskeleti & Klasör Yapısı

Generator, mevcut Rric00 reposunun kök dizininde `generator/` klasörü altında yaşayacak. Bu adımda proje iskeleti oluşturulacak.

**Yeni Dosya & Klasörler:**
- [ ] `generator/` — Ana generator klasörü
- [ ] `generator/builder.py` — Ana giriş noktası (entry point)
- [ ] `generator/core/` — İş mantığı modülleri
- [ ] `generator/core/__init__.py`
- [ ] `generator/core/compiler.py` — Derleme (gcc/mingw) işlemleri
- [ ] `generator/core/config_patcher.py` — C şablonlarındaki değerleri yamalama
- [ ] `generator/core/obfuscator.py` — Basit kod karıştırma (ileri seviye, opsiyonel)
- [ ] `generator/templates/` — C kaynak kodu şablonları
- [ ] `generator/templates/client_template.c` — İstemci C kodu şablonu
- [ ] `generator/templates/config_template.h` — config.h şablonu (yer tutucular ile)
- [ ] `generator/output/` — Üretilen payload dosyaları (gitignore'a eklenecek)
- [ ] `generator/output/.gitkeep`
- [ ] `generator/requirements.txt` — Python bağımlılıkları
- [ ] `generator/README.md` — Generator kullanım kılavuzu

**Görevler:**

- [ ] **V2-2.1.1** `generator/` klasör yapısını oluştur
  - Yukarıdaki tüm dosya ve klasörleri oluştur
  - `__init__.py` dosyalarını ekle

- [ ] **V2-2.1.2** `requirements.txt` dosyasını hazırla
  - `rich` — Renkli ve zengin terminal çıktıları (progress bar, tablo, panel)
  - `click` veya `argparse` — CLI argüman yönetimi (tercihe göre)
  - `colorama` — Windows terminal renk desteği (opsiyonel)

- [ ] **V2-2.1.3** `.gitignore`'a generator çıktılarını ekle
  - `generator/output/*.exe`
  - `generator/output/*.elf`
  - `generator/output/*.bin`
  - `generator/output/*` (output klasörünü ignore et, sadece `.gitkeep` kalsın)

- [ ] **V2-2.1.4** Hedef dosya yapısı doğrulama
  ```text
  Rric00/
  ├── include/          ← Mevcut C header'lar
  ├── src/              ← Mevcut C kaynak kodları
  ├── generator/        ← ✨ YENİ — Payload Builder
  │   ├── builder.py
  │   ├── core/
  │   │   ├── __init__.py
  │   │   ├── compiler.py
  │   │   ├── config_patcher.py
  │   │   └── obfuscator.py
  │   ├── templates/
  │   │   ├── client_template.c
  │   │   └── config_template.h
  │   ├── output/
  │   │   └── .gitkeep
  │   ├── requirements.txt
  │   └── README.md
  ├── Makefile
  └── ...
  ```

---

### V2-2.2 — Şablon (Template) Sistemi

Generator'ın çekirdeği, C kaynak kodunu şablondan üretme sistemidir. Mevcut `src/client/client.c` ve `include/config.h` baz alınarak, içinde yer tutucu (placeholder) bulunan şablonlar oluşturulacak.

**Görevler:**

- [ ] **V2-2.2.1** `config_template.h` şablonu oluştur
  - Mevcut `include/config.h`'ın kopyası olacak
  - Değiştirilecek alanlar yer tutucularla işaretlenecek:
    - `%%LHOST%%` → `DEFAULT_HOST` değeri yerine (örn: `"192.168.1.100"`)
    - `%%LPORT%%` → `DEFAULT_PORT` değeri yerine (örn: `4444`)
    - `%%MAX_RECONNECT%%` → `MAX_RECONNECT_ATTEMPTS` değeri yerine
    - `%%HEARTBEAT_INTERVAL%%` → `HEARTBEAT_INTERVAL` değeri yerine
  - Derleme flag'leri de yer tutucu olacak:
    - `%%ENABLE_CRYPTO%%` → 0 veya 1
    - `%%ENABLE_STEALTH%%` → 0 veya 1
    - `%%ENABLE_PERSISTENCE%%` → 0 veya 1
    - `%%SILENT_MODE%%` → Tanımlı / Tanımsız

- [ ] **V2-2.2.2** `client_template.c` şablonu oluştur
  - Mevcut `src/client/client.c`'nin kopyası
  - Şablon olarak kullanılabilir hale getir
  - Gerekirse ek yer tutucular ekle (ama büyük olasılıkla config.h üzerinden ayar yeterli olacak)

- [ ] **V2-2.2.3** Şablon dosyalarının mevcut C koduyla senkron kalması için strateji belirle
  - Şablonlar mevcut `src/` ve `include/` dosyalarından otomatik mi üretilecek, yoksa manuel mi kopyalanacak?
  - **Önerilen yaklaşım:** Generator, doğrudan mevcut `include/config.h` dosyasını `sed`-benzeri string replace ile yamalasın (şablon yerine doğrudan kaynak kod üzerinde çalışsın). Böylece kod evrildikçe şablon güncel kalmak zorunda kalmaz.
  - Alternatif: Ayrı şablon dosyası tutulup, her güncellemede senkron edilir.

---

### V2-2.3 — Config Patcher Modülü (`config_patcher.py`)

Şablon dosyasındaki (veya doğrudan kaynak koddaki) yer tutucuları kullanıcının girdiği değerlerle değiştiren modül.

**Görevler:**

- [ ] **V2-2.3.1** `ConfigPatcher` sınıfını yaz
  ```python
  class ConfigPatcher:
      def __init__(self, template_path: str, output_path: str):
          """Şablon dosya yolunu ve çıktı yolunu al."""

      def patch(self, replacements: dict) -> str:
          """
          Şablondaki yer tutucuları değerlerle değiştir.
          replacements = {
              '%%LHOST%%': '"192.168.1.100"',
              '%%LPORT%%': '4444',
              '%%ENABLE_CRYPTO%%': '1',
              ...
          }
          Dönüş: Yamalanmış dosya içeriği (string)
          """

      def write(self, content: str):
          """Yamalanmış içeriği output_path'e yaz."""
  ```

- [ ] **V2-2.3.2** Yer tutucu doğrulama
  - Tüm `%%...%%` yer tutucularının karşılığının verildiğini kontrol et
  - Eksik yer tutucu varsa kullanıcıyı uyar (hata fırlat veya varsayılan değer kullan)

- [ ] **V2-2.3.3** Alternatif mod: Doğrudan `config.h` yamalama
  - Şablon yerine mevcut `include/config.h` dosyasını doğrudan oku
  - `#define DEFAULT_HOST "127.0.0.1"` satırını regex ile bulup değiştir
  - `#define DEFAULT_PORT 4444` satırını regex ile bulup değiştir
  - Avantaj: Şablon senkron derdi yok, her zaman güncel koda karşı çalışır
  - Bu mod desteklenecek, kullanıcıya seçenek sunulacak

---

### V2-2.4 — Compiler Modülü (`compiler.py`)

Yamalanmış C kaynak kodunu hedef platforma göre derleyen modül.

**Görevler:**

- [ ] **V2-2.4.1** `Compiler` sınıfını yaz
  ```python
  class Compiler:
      def __init__(self, target_os: str, output_dir: str):
          """
          target_os: 'linux' veya 'windows'
          output_dir: Derlenmiş dosyanın yazılacağı dizin
          """

      def check_dependencies(self) -> bool:
          """Gerekli derleyicinin sistemde kurulu olup olmadığını kontrol et."""
          # Linux: gcc kurulu mu?
          # Windows: x86_64-w64-mingw32-gcc (mingw-w64) kurulu mu?

      def compile(self, source_files: list, output_name: str, extra_flags: list = None) -> str:
          """
          Derleme işlemini gerçekleştir.
          Dönüş: Derlenmiş dosyanın tam yolu
          """

      def strip_binary(self, binary_path: str):
          """Binary'den sembol tablosunu sıyır (strip komutu)."""
  ```

- [ ] **V2-2.4.2** Linux derleme desteği
  - Derleyici: `gcc`
  - Çıktı formatı: ELF binary
  - Çıktı adı: `rric00_client` veya `rric00_payload` (kullanıcı belirleyebilir)
  - Derleme komutu yapısı:
    ```bash
    gcc -o output/rric00_client \
        src/client/client.c src/common/*.c src/main_client.c \
        -Iinclude -lssl -lcrypto -lpthread \
        -DSILENT_MODE -O2 -s
    ```

- [ ] **V2-2.4.3** Windows çapraz derleme desteği
  - Derleyici: `x86_64-w64-mingw32-gcc` (mingw-w64)
  - Çıktı formatı: PE executable (.exe)
  - Çıktı adı: `rric00_client.exe` veya `rric00_payload.exe`
  - Derleme komutu yapısı:
    ```bash
    x86_64-w64-mingw32-gcc -o output/rric00_client.exe \
        src/client/client.c src/common/*.c src/main_client.c \
        -Iinclude -lws2_32 -lssl -lcrypto \
        -DSILENT_MODE -DWIN32 -O2 -s -mwindows
    ```
  - `-mwindows` flag'i: Konsol penceresi açmadan çalışmasını sağlar (GUI subsystem)

- [ ] **V2-2.4.4** Derleme flag yönetimi
  - `SILENT_MODE` aktifse → `-DSILENT_MODE` ekle (log çıktıları kapatılır)
  - `ENABLE_CRYPTO` aktifse → `-lssl -lcrypto` ekle
  - `ENABLE_STEALTH` aktifse → `-DENABLE_STEALTH=1` ekle
  - Optimizasyon seviyesi: `-O2` (varsayılan) veya `-Os` (boyut optimizasyonu)
  - Strip: `-s` flag'i veya derleme sonrası `strip` komutu

- [ ] **V2-2.4.5** `subprocess` ile derleme çağrısı
  - `subprocess.run()` ile gcc/mingw çağrısı
  - stdout/stderr yakalama
  - Return code kontrolü (0 = başarılı, diğer = hata)
  - Hata durumunda kullanıcıya anlamlı mesaj göster (derleme hataları)
  - Timeout: 60 saniye (uzun süren derlemelerde)

- [ ] **V2-2.4.6** Bağımlılık kontrolü
  - `gcc --version` → Linux derleyici var mı?
  - `x86_64-w64-mingw32-gcc --version` → Windows cross-compiler var mı?
  - Yoksa kurulum talimatını göster:
    ```
    [!] mingw-w64 bulunamadı. Kurmak için:
        sudo apt install gcc-mingw-w64-x86-64
    ```

---

### V2-2.5 — Obfuscator Modülü (`obfuscator.py`) — İleri Seviye, Opsiyonel

Üretilen payload'ın statik analiz araçlarından kaçınması için basit kod karıştırma teknikleri.

**Görevler:**

- [ ] **V2-2.5.1** String XOR karıştırma
  - C kodundaki kritik stringleri (IP, port, komut isimleri) XOR ile şifrele
  - Derleme öncesi şablona XOR decode fonksiyonu ve şifrelenmiş stringleri yerleştir
  - Örnek:
    ```c
    // Önce (açık):
    #define DEFAULT_HOST "192.168.1.100"

    // Sonra (karışık):
    const unsigned char host_enc[] = {0x5a, 0x2b, ...}; // XOR key ile şifrelenmiş
    char *get_host() { return xor_decode(host_enc, sizeof(host_enc), XOR_KEY); }
    ```

- [ ] **V2-2.5.2** Değişken isim randomizasyonu (opsiyonel)
  - C kaynak kodundaki fonksiyon ve değişken isimlerini rastgele isimlerle değiştir
  - `#define` ile mapping oluştur veya doğrudan string replace
  - Basit seviyede: sadece dışa açık (exported) olmayan fonksiyonlarda

- [ ] **V2-2.5.3** Junk code injection (opsiyonel)
  - Derleme öncesi kaynak koda anlamsız ama derleyicinin optimize edemeyeceği kod blokları ekle
  - Statik analiz araçlarının imza tabanlı tespitini zorlaştır

---

### V2-2.6 — CLI Arayüzü (`builder.py`)

Kullanıcının Generator ile etkileşim kurduğu ana giriş noktası. Hem interaktif menü hem de komut satırı argümanları desteklenecek.

**Görevler:**

- [ ] **V2-2.6.1** ASCII Art banner tasarla
  ```text
  ╔══════════════════════════════════════════════╗
  ║           ██████╗ ██████╗ ██╗ ██████╗       ║
  ║           ██╔══██╗██╔══██╗██║██╔════╝       ║
  ║           ██████╔╝██████╔╝██║██║            ║
  ║           ██╔══██╗██╔══██╗██║██║            ║
  ║           ██║  ██║██║  ██║██║╚██████╗       ║
  ║           ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝ ╚═════╝       ║
  ║            Rric00 Generator v1.0              ║
  ╚══════════════════════════════════════════════╝
  ```

- [ ] **V2-2.6.2** İnteraktif menü sistemi
  - `rich` kütüphanesi ile renkli ve profesyonel menü
  - Menü seçenekleri:
    ```text
    [1] 🐧 Linux Payload Üret (ELF)
    [2] 🪟 Windows Payload Üret (EXE)
    [3] ⚙️  Ayarları Yapılandır
    [4] 📋 Mevcut Ayarları Göster
    [5] 🔍 Bağımlılık Kontrolü
    [6] ❌ Çıkış
    ```

- [ ] **V2-2.6.3** Kullanıcıdan bilgi alma akışı
  - Hedef OS seçimi sonrası sırayla sor:
    1. `LHOST` (Sunucu IP adresi) — varsayılan: `127.0.0.1`
    2. `LPORT` (Sunucu Port numarası) — varsayılan: `4444`
    3. Çıktı dosya adı — varsayılan: `rric00_payload` / `rric00_payload.exe`
    4. Sessiz mod (SILENT_MODE) aktif mi? — varsayılan: Evet
    5. Şifreleme aktif mi? (ENABLE_CRYPTO) — varsayılan: Hayır (henüz)
    6. Stealth modu aktif mi? (ENABLE_STEALTH) — varsayılan: Hayır
  - IP ve port doğrulama (geçerli IP formatı, port 1-65535 arası)

- [ ] **V2-2.6.4** Komut satırı argüman desteği (non-interactive mod)
  ```bash
  python3 builder.py --lhost 192.168.1.100 --lport 4444 --os linux --silent --output payload_linux
  python3 builder.py --lhost 10.0.0.5 --lport 8080 --os windows --output payload_win.exe
  ```
  - `--lhost` — Sunucu IP
  - `--lport` — Sunucu Port
  - `--os` — Hedef OS (`linux` / `windows`)
  - `--silent` — Sessiz mod aktif
  - `--crypto` — Şifreleme aktif
  - `--stealth` — Stealth aktif
  - `--output` — Çıktı dosya adı
  - `--strip` — Binary'den sembol sıyır (varsayılan: aktif)

- [ ] **V2-2.6.5** İlerleme göstergesi (Progress Bar)
  - `rich.progress` ile derleme sürecini adım adım göster:
    ```text
    [*] Hedef: Linux x64
    [*] config.h yamalanıyor...        ━━━━━━━━━━━━━━━━━━━━ 100%
    [*] Kaynak kod derleniyor...       ━━━━━━━━━━━━━━━━━━━━ 100%
    [*] Binary strip ediliyor...       ━━━━━━━━━━━━━━━━━━━━ 100%
    [✓] Başarılı! → output/rric00_payload (42 KB)
    ```

- [ ] **V2-2.6.6** Mevcut ayarları gösterme (`[4]` menü seçeneği)
  - Güncel konfigürasyonu tablo formatında göster:
    ```text
    ┌─────────────────────┬──────────────────┐
    │ Ayar                │ Değer            │
    ├─────────────────────┼──────────────────┤
    │ LHOST               │ 192.168.1.100    │
    │ LPORT               │ 4444             │
    │ Hedef OS            │ Linux            │
    │ Sessiz Mod          │ ✅ Aktif          │
    │ Şifreleme           │ ❌ Kapalı         │
    │ Stealth             │ ❌ Kapalı         │
    │ Strip               │ ✅ Aktif          │
    │ Çıktı Dizini        │ generator/output │
    └─────────────────────┴──────────────────┘
    ```

---

### V2-2.7 — Derleme Pipeline'ı (Uçtan Uca Akış)

Tüm modüllerin birbirine bağlandığı ana akış. `builder.py` → `config_patcher` → `compiler` → çıktı.

**Görevler:**

- [ ] **V2-2.7.1** Ana derleme akışını (`build_payload()`) yaz
  ```text
  Kullanıcı girişleri al (IP, Port, OS, flag'ler)
      │
      ▼
  Config Patcher: config.h'deki değerleri yamala
      │  → Geçici bir build dizini oluştur (generator/.build_tmp/)
      │  → Yamalanmış config.h'ı geçici dizine kopyala
      │
      ▼
  Compiler: Kaynak kodu derle
      │  → gcc veya mingw ile derleme
      │  → Geçici dizindeki yamalanmış config.h kullanılsın (-I ile include path)
      │
      ▼
  Strip: Sembol tablosunu sıyır (opsiyonel)
      │
      ▼
  Çıktı: output/ dizinine taşı
      │  → Dosya boyutunu göster
      │  → SHA-256 hash göster (doğrulama için)
      │
      ▼
  Temizlik: Geçici build dizinini sil
  ```

- [ ] **V2-2.7.2** Geçici build dizini yönetimi
  - `generator/.build_tmp/` dizini oluştur
  - Yamalanmış dosyaları buraya yaz
  - Derleme sonrası bu dizini sil (`tempfile.mkdtemp` veya manuel)
  - Hata durumunda da temizlik yap (try/finally)

- [ ] **V2-2.7.3** Derleme sonrası çıktı doğrulama
  - Üretilen binary gerçekten var mı? (dosya boyutu > 0)
  - `file` komutu ile tip kontrol: `ELF 64-bit` veya `PE32+ executable`
  - SHA-256 hash hesapla ve ekrana bas

- [ ] **V2-2.7.4** Hata yönetimi
  - Derleyici bulunamadı → kurulum talimatı göster
  - Derleme hatası → gcc/mingw hata çıktısını göster
  - Kaynak dosya bulunamadı → dosya yollarını kontrol et
  - İzin hatası → `output/` dizini yazılabilir mi?

---

### V2-2.8 — Entegrasyon & Test

Generator'ın mevcut Rric00 C koduyla doğru çalıştığını test etme.

**Görevler:**

- [ ] **V2-2.8.1** Linux payload üretim testi
  - Generator ile bir Linux payload üret
  - Üretilen binary'yi çalıştır
  - Sunucuya bağlanıp session oluşturduğunu doğrula
  - `sessions` komutu ile listede göründüğünü kontrol et

- [ ] **V2-2.8.2** Windows payload üretim testi (cross-compile)
  - Generator ile bir Windows payload üret (mingw ile)
  - Üretilen `.exe`'nin geçerli bir PE dosyası olduğunu doğrula (`file` komutu)
  - (Windows ortamı varsa) çalıştırıp test et

- [ ] **V2-2.8.3** Farklı konfigürasyon kombinasyonları testi
  - Farklı IP/Port değerleriyle payload üret → config.h'da doğru değerlerin yazıldığını kontrol et
  - SILENT_MODE aktif/pasif → log çıktılarının durumunu doğrula
  - Strip aktif/pasif → binary boyut farkını kontrol et

- [ ] **V2-2.8.4** Hata senaryoları testi
  - Geçersiz IP formatı girişi → hata mesajı gösterilmeli
  - Geçersiz port numarası (0, 99999) → hata mesajı gösterilmeli
  - Derleyici kurulu değilken → anlamlı hata mesajı gösterilmeli
  - Kaynak dosyalar eksikken → anlamlı hata mesajı gösterilmeli

- [ ] **V2-2.8.5** `README.md` dokümantasyonu
  - Generator nedir, ne yapar
  - Kurulum talimatları (`pip install -r requirements.txt`)
  - Kullanım örnekleri (interaktif ve CLI modları)
  - Gereksinimler (gcc, mingw-w64, Python 3.8+)
  - Ekran görüntüleri / örnek çıktılar

---

### 📁 V2 Adım 2 Sonrası Dosya Yapısı (Hedef)

```text
Rric00/
├── include/                ← Mevcut (değişiklik yok)
├── src/                    ← Mevcut (değişiklik yok)
├── generator/              ← ✨ YENİ — Payload Builder
│   ├── builder.py          ← Ana giriş noktası
│   ├── core/
│   │   ├── __init__.py
│   │   ├── compiler.py     ← gcc/mingw derleme mantığı
│   │   ├── config_patcher.py ← C kodundaki değerleri yamalama
│   │   └── obfuscator.py   ← Basit kod karıştırma (opsiyonel)
│   ├── templates/
│   │   ├── client_template.c  ← İstemci C kodu şablonu
│   │   └── config_template.h  ← config.h şablonu (%%LHOST%%, %%LPORT%%)
│   ├── output/             ← Üretilen payload'lar (gitignore'da)
│   │   └── .gitkeep
│   ├── requirements.txt    ← Python bağımlılıkları (rich, click)
│   └── README.md           ← Generator dokümantasyonu
├── docker/                 ← Mevcut
├── tests/                  ← Mevcut
├── Makefile                ← (Değişiklik yok)
├── SCOPE.md
├── rric00_v2_roadmap.md
└── .gitignore              ← 🔄 generator/output/* eklendi
```
