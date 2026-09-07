# 🐚 gHost_Shell — Proje Kapsam Dokümanı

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
- [ ] String obfuscation (kritik stringleri XOR ile gizleme)
- [x] Timing jitter (komutlar arası rastgele bekleme)
- [ ] HTTP header wrapping (trafiği HTTP gibi göster)
- [ ] Bellek içi çalıştırma konsepti (`memfd_create` — Linux)

- [ ] **Geçici ve Uyandırıcı Öğelerin Temizlenmesi (OPSEC Cleanup - Final Sürüm Öncesi):**
  - [ ] Tüm `LOG_INFO`, `LOG_DEBUG`, `LOG_ERROR` makrolarının istemci (implant) tarafında derleme bayraklarıyla tamamen kapatılması (Sessiz mod).
  - [ ] Dosya transferi (Aşama 4) sırasındaki SHA-256 ekran çıktıları ve "Yüzde kaç indi" gibi konsol yazılarının gizlenmesi.
  - [ ] Bağlantı kurulduğunda, koptuğunda veya yeniden bağlandığında (Aşama 5) konsola basılan tüm durum mesajlarının istemciden silinmesi.
  - [ ] Final derleme aşamasında Makefile içine `strip` komutu eklenerek binary içindeki tüm gereksiz fonksiyon isimleri ve debug sembollerinin silinmesi.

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

## ⏳ ŞİMDİLİK YAPILMAYACAK — İLERİDE EKLENEBİLİR

> **Not:** Aşağıdaki özellikler mevcut 7 aşamalı planda **yok** ama proje ilerledikçe
> veya generator entegrasyonu sırasında **eklenebilir**. Öncelik seviyelerine göre sıralı.

### 🟢 Yüksek Öncelik — Büyük İhtimalle Eklenecek
| Özellik | Açıklama | Ne Zaman Eklenebilir |
|---------|----------|---------------------|
| DNS/ICMP tunneling | TCP dışı kanallar üzerinden iletişim | Aşama 7 sonrası veya generator'de |
| Screenshot yakalama | Hedef ekranın görüntüsünü al | Aşama 6'da komut olarak |
| Keylogger modülü | Tuş vuruşlarını kaydet | Aşama 6'da komut olarak |
| Anti-VM/sandbox detection | Sanal makine tespiti ve kaçınma | Aşama 7'ye ek olarak |
| C2 framework genişletme | Multi-session, multi-client yönetimi | Generator entegrasyonunda |
| Windows servis desteği | Registry, servis olarak çalışma | Platform desteği genişletilince |

### 🟡 Orta Öncelik — İhtiyaca Göre Eklenebilir
| Özellik | Açıklama | Ne Zaman Eklenebilir |
|---------|----------|---------------------|
| GUI arayüz | Server için görsel kontrol paneli | Proje tamamlandıktan sonra |
| Web dashboard | Tarayıcı üzerinden session yönetimi | Generator'e entegre edilirken |
| Polymorphic kod | Her derleme farklı binary üretir | Generator'de template sistemiyle |
| Domain fronting | CDN arkasına gizlenme | İleri seviye ağ modülü olarak |
| CI/CD pipeline | Otomatik build & test | Proje olgunlaştığında |
| Veritabanı desteği | Session/log kalıcı saklama | Multi-client C2 olursa |

### 🔴 Düşük Öncelik — Belki İleride
| Özellik | Açıklama | Ne Zaman Eklenebilir |
|---------|----------|---------------------|
| Android/iOS desteği | Mobil platform implant | Tamamen ayrı proje olarak |
| Embedded sistemler | ARM/MIPS cross-compile | Cross-compile altyapısı kurulunca |
| Gerçek rootkit | Kernel module, syscall hooking | Çok ileri seviye — ayrı proje |
| Exploit entegrasyonu | CVE exploitation, priv-esc | Etik sınırlar dahilinde, ayrı proje |
| Webcam/mikrofon | Medya yakalama | Platform-specific, karmaşık |
| Cloud deployment | Gerçek sunucuya deploy | Gerekirse, güvenli ortamda |

---

## 🔗 Sonraki Adım: Generator Entegrasyonu

Bu proje tamamlandıktan sonra **ayrı bir proje** olarak generator'e entegre edilecek:

- [ ] Bu proje template/kaynak kod olarak kullanılacak
- [ ] Generator, kullanıcı seçimlerine göre (platform, özellikler, IP/port) kod üretecek
- [ ] `#define` flag'leri ile özellik toggle sistemi
- [ ] Cross-compile desteği (generator tarafında)

> **Not:** Generator entegrasyonu bu projenin kapsamında **DEĞİLDİR**.  
> Önce bu proje tamamlanacak, sonra ayrı proje olarak entegrasyon yapılacak.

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
