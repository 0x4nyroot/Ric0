# 🎯 Rric00 (Rico) — Proje Kapsam Dokümanı (Evidence-Driven Security Validation Platform)

> 🛑 **MİMARİ DÖNÜŞÜM VE KURUMSAL ÜRETİME GEÇİŞ BİLDİRİMİ (PHASE 8 BRIDGE)**  
> **Platform:** Evidence-Driven Security Validation Platform (Kanıta Dayalı Güvenlik Doğrulama Platformu)  
> **Mimari Sürüm:** v3.1-Enterprise-Readiness  
> **Tarih:** 2026-10-19  
> **Durum:** 🟢 Aktif Mimari ve Kurumsal Yol Haritası (Faz 8 Aktif)  
> **Tarihsel Durum:** Rric00, v1/v2 monolitik C Reverse Shell / C2 PoC yapısından, kurumsal seviyede **"Evidence-Driven Security Validation Platform"** mimarisine dönüştürülmüştür. Eski C2 kod tabanı [`legacy/v2/`](file:///home/mehmet/Rric00/legacy/v2/) altında izole edilmiştir.  
> **Tamamlanan Fazlar:** Faz 1 (Temel İskelet), Faz 2 (Postgres 5099 & WORM Defter), Faz 3 (Wire Protocol v3), Faz 4 (FSM Orkestrasyonu), Faz 5 (YAML+Python Eklenti Motoru), Faz 6 (Doğrulama & ASan), Faz 7 (Mimari Ayrım & Birleşik CLI `cmd/rico`).  
> **Aktif Faz:** **Faz 8 — Kurumsal Üretime Geçiş, E2EE AAD Bütünlüğü, WORM Nesne Depolama, Çapraz Platform HAL, Bellek Güvenliği Kapıları ve Genişletilmiş ATT&CK Matrisi**.  
> **Aktif Ana Kapsam Dokümanı:** [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md)  
> **Uygulama Planı:** [`plan/PHASE8_IMPLEMENTATION_PLAN.md`](file:///home/mehmet/Rric00/plan/PHASE8_IMPLEMENTATION_PLAN.md)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099, Sıfır Kalıntı, Fail-Closed Kapsam, Mühendislik Dürüstlüğü)

---

## 1. Giriş ve Proje Misyonu

**Rric00 (Rico)**, kurumların savunma katmanlarını (EDR, SIEM, SOC, Network IDS/IPS, WAF, DLP ve Micro-segmentation) gerçekçi saldırgan teknikleriyle test eden, ampirik ve adli kanıt toplayan, hedef sistemlerde sıfır kalıntı bırakan ve matematiksel kesinlikle rapor üreten **Kanıta Dayalı Güvenlik Doğrulama Platformu'dur (Evidence-Driven Security Validation Platform)**.

### Temel Hedefler
1. **Deterministik Doğrulama:** Bir güvenlik denetiminin (ör. LSASS bellek erişim denetimi [diske döküm yok], DNS tünelleme telemetri probu, yanal hareket erişim testi) savunma araçları tarafından tespit edilip edilmediğini kesin log ve telemetri kanıtlarıyla doğrulamak.
2. **Kapsam Güvenliği (Fail-Closed Scope):** İmzalanmış ve kriptografik olarak yetkilendirilmiş ağ ve zaman sınırları (CIDR, IP sabitleme, time window) ve ajanın çalıştığı yerel ağ arayüzü (NIC IP) dışına tek bir bayt dahi sızdırmamak.
3. **Sıfır Kalıntı (Zero Residual):** Test tamamlandığında veya hata durumunda hedef sistemde hiçbir proses, yetim süreç (orphan process), dosya, servis, kayıt anahtarı veya bellek izi bırakmamak.
4. **Kriptografik Bütünlük ve İnkâr Edilemezlik:** Wire Protocol v3 üzerinde 20 baytlık ikili başlık AAD doğrulaması ve her kanıt nesnesi için geçici (ephemeral) Ed25519 dijital imzası üretmek.
5. **Kurumsal Değiştirilemez Kanıt Kasası (WORM):** Büyük boyutlu adli çıktıları (stdout, stderr, pcap, bellek dökümü) PostgreSQL'den ayrıştırarak S3/MinIO Object Lock `COMPLIANCE` modunda saklamak; PostgreSQL 5099 üzerinde yalnızca hafif metadata ve SHA-256 defter zincirini tutmak.
6. **Çapraz Platform Yürütücü Soyutlaması (HAL):** Saf C11 ile Linux (musl-static) ve Windows (Win32 Job Objects ile `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) üzerinde sıfır harici bağımlılıkla çalışabilmek.

---

## 2. Kapsam Sınırları (In-Scope vs. Out-of-Scope)

```mermaid
flowchart TB
    subgraph InScope ["✅ Dahil Olan Kapsam (In-Scope / Kurumsal v3 Mimari Bileşenleri)"]
        direction TB
        A1["Go Control Plane (FSM, Priority Queue, Rate Limiter, Zero-DB Dev Mode)"]
        A2["C Ephemeral Runner HAL (Linux musl & Windows Win32 Job Objects)"]
        A3["Wire Protocol v3 E2EE (X25519 + ChaCha20-Poly1305 + 20B AAD Bütünlüğü)"]
        A4["Ayrıştırılmış Depolama: PostgreSQL (Port 5099) + MinIO/S3 WORM Vault"]
        A5["İki Aşamalı Fail-Closed Kapsam: CP Gatekeeper + In-Situ Runner NIC IP Eşleme"]
        A6["Sertleştirilmiş Bellek Güvenliği: Valgrind XML Eşik Kapısı + ASan/UBSan CI"]
        A7["Genişletilmiş MITRE ATT&CK: Credential Access, Lateral, Persistence, C2/Exfiltration"]
        A8["Birleşik Go Operatör CLI (cmd/rico: server, runner, test run, db, plugin)"]
    end

    subgraph OutOfScope ["🛑 Kapsam Dışı ve Yasaklı Unsurlar (Out-of-Scope)"]
        direction TB
        B1["Kalıcı Arka Kapılar (Persistence / Services / Run Keys — Test Sonrası Temizlenmeyen)"]
        B2["Çekirdek Seviyesi Rootkit, Sürücü veya Gizlenme (Hooking) Araçları"]
        B3["Kapsam Dışı IP/Ağlara Yönelik İzinsiz veya Onaysız Trafik"]
        B4["Geri Alınamayan / Yıkıcı İstismar Kodları (Destructive Exploits / Disk Wipers)"]
        B5["Gerçek Donanımsız Sahte 'Production-Grade' ve Pazarlama İddiaları"]
        B6["Standart Port 5432 Üzerinden Sessiz Veritabanı Bağlantıları"]
    end

    InScope -.->|"Sıkı Güvenlik ve Uyumluluk Sınırı (Fail-Closed)"| OutOfScope
```

### Dahil Olan Bileşenler (In-Scope)
- **Go Control Plane:**
  - REST API ve Wire Protocol v3 TCP dinleyicisi (`:8080`, `:8443`).
  - Merkezi Sonlu Durum Makinesi (FSM: `PENDING` -> `SCOPE_VERIFIED` -> `DISPATCHED` -> `RUNNING` -> `EVIDENCE_COLLECTED` -> `CLEANED_UP` -> `COMPLETED`).
  - Katı Kapsam Denetleyicisi (Scope Gatekeeper), RFC 8785 Kanonik JSON token imzalama ve Acil İptal Listesi (CRL).
  - Streaming Evidence Ingest Motoru: `io.Pipe` ile sıfır kopyalamalı (zero-copy) S3 WORM aktarımı ve in-flight SHA-256 hesaplaması.
  - Zero-DB Local Dev modu (`--dev` / in-memory store) ve PostgreSQL 5099 canlı entegrasyonu.
  - Birleşik Operatör CLI arayüzü ([`cmd/rico`](file:///home/mehmet/Rric00/control-plane/cmd/rico)).
- **Çapraz Platform C Ephemeral Runner HAL:**
  - Saf C11 ile yazılmış, Linux (x86_64, aarch64 musl-static) ve Windows (MSVC `/MT` / MinGW) donanım soyutlama katmanı ([`runner/include/hal/`](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md)).
  - Windows NT Kernel **Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)** ile sıfır yetim süreç (zero orphan process) garantisi.
  - Bellek içi çalışma, güvenli sıfırlama (`explicit_bzero` / `SecureZeroMemory`) ve arena bellek yöneticisi.
  - Yerel Ağ Arayüzü (NIC IP) doğrulama motoru (`getifaddrs` / `GetAdaptersAddresses`).
- **Wire Protocol v3 E2EE ve Kriptografik Doğrulama:**
  - Ephemeral X25519 ECDH el sıkışması ve HKDF-SHA256 ile bağımsız istemci/sunucu anahtarları.
  - RFC 8439 ChaCha20-Poly1305 AEAD şifrelemesinde **20 baytlık ikili başlığın zorunlu AAD (Additional Authenticated Data)** olarak MAC etiketine dahil edilmesi.
  - Her kanıt gönderimi için Runner tarafında geçici Ed25519 dijital imza üretimi ve inkâr edilemezlik doğrulaması.
  - RFC 6479 kayar pencereli anti-replay savunması.
- **Ayrıştırılmış Hibrit Veri ve Kanıt Katmanı:**
  - **PostgreSQL 16+ (Zorunlu Port: 5099):** Kampanya, iş kuyruğu, token, metadata ve SHA-256 hash zincirli kurcalanamaz denetim defteri (`audit_ledger`).
  - **WORM Object Storage (MinIO / AWS S3):** S3 Object Lock `COMPLIANCE` modunda saklanan ham kanıtlar (stdout, stderr, pcap, bellek dökümleri). Yasal saklama (Legal Hold) desteği.
- **Genişletilmiş Eklenti Sistemi ve MITRE ATT&CK Matrisi:**
  - YAML Manifest + Sandboxed Python SDK ([`rico_validation_sdk`](file:///home/mehmet/Rric00/plugins/sdk/python/)).
  - Yüksek etkili, deterministik, kanıt üreten ve %100 geri alınabilir (reversible) 11 yeni kurumsal teknik (Credential Access, Lateral Movement, Persistence, C2 & Exfiltration).
- **Sertleştirilmiş Bellek Güvenliği ve CI/CD Pipeline:**
  - `runner/Makefile` içerisindeki sessiz yedeklemelerin (silent fallback) kaldırılarak fail-fast katı kurala geçirilmesi.
  - Valgrind XML rapor eşik denetleyicisi (`scripts/valgrind_threshold_gate.py`) ile 0 bayt sızıntı kapısı.
  - GitHub Actions üzerinde C Valgrind/ASan/UBSan, Go Race Detector, Python pytest ve canlı PostgreSQL 5099 test matrisi.

### Kapsam Dışı (Out-of-Scope)
- Hedef sistemde test tamamlandıktan sonra çalışan servis, cronjob, daemon veya registry run key bırakmak (Sıfır Kalıntı ilkesine aykırıdır).
- Çekirdek (kernel) modülleri veya rootkit gizlenme mekanizmaları kullanmak.
- Geri alınamayan (non-reversible) veya veri kaybına yol açan yıkıcı zararlı yazılım fonksiyonları (disk wipe, ransomware şifreleme, vb.).
- Onaylı kapsam (CIDR/IP) dışına çıkan yetkisiz ağ trafiği oluşturmak.
- Standart PostgreSQL portu 5432'ye sessiz geri düşüş (silent fallback) yapmak; port her zaman açıkça **5099** olmalıdır.

---

## 3. Faz Bazlı Geliştirme Yol Haritası (Phased Roadmap)

```mermaid
gantt
    title Rric00 Kurumsal Üretim Seviyesi Yol Haritası
    dateFormat  YYYY-MM-DD
    section Faz 1: Temel Mimari
    Modüler Dizin ve Go İskeleti        :done, 2026-10-09, 2026-10-16
    C Ephemeral Runner Çekirdeği        :done, 2026-10-10, 2026-10-11
    section Faz 2: Veri Katmanı
    PostgreSQL 5099 DDL & Migrations    :done, 2026-10-12, 2026-10-20
    Kriptografik Kanıt Defteri          :done, 2026-10-21, 2026-10-28
    section Faz 3: Ağ & Protokol
    Wire Protocol v3 & AEAD             :done, 2026-10-29, 2026-11-08
    Replay & Framing Testleri           :done, 2026-11-05, 2026-11-12
    section Faz 4: Orkestrasyon
    Go FSM & Scope Gatekeeper           :done, 2026-11-13, 2026-11-24
    Job Queue & Rate Limiter            :done, 2026-11-20, 2026-12-01
    section Faz 5: Eklenti Sistemi
    YAML Manifest Şeması                :done, 2026-12-02, 2026-12-12
    Python Sandbox & SDK                :done, 2026-12-10, 2026-12-22
    Temel MITRE ATT&CK Eklentileri      :done, 2026-12-18, 2026-12-30
    section Faz 6: Doğrulama
    Valgrind / ASan Bellek Denetimleri  :done, 2027-01-02, 2027-01-14
    Uçtan Uca Entegrasyon & Stres Testi :done, 2027-01-10, 2027-01-22
    section Faz 7: DevEx & Entegrasyon
    v2 İzolasyonu & cmd/rico CLI        :done, 2027-01-23, 2027-02-05
    PostgreSQL 5099 Fix & Zero-DB Dev   :done, 2027-01-28, 2027-02-10
    section Faz 8: Kurumsal Üretim
    E2EE 20B AAD & Ephemeral Attestation:active, 2027-02-11, 2027-02-22
    WORM Object Storage & DB Decoupling :active, 2027-02-15, 2027-02-28
    Fail-Closed Gatekeeper & NIC Match  :active, 2027-02-20, 2027-03-05
    Cross-Platform Runner HAL (Linux/Win):active, 2027-02-25, 2027-03-12
    Strict Valgrind Gate & ASan CI      :active, 2027-03-01, 2027-03-15
    Genişletilmiş MITRE ATT&CK Matrisi  :active, 2027-03-08, 2027-03-22
```

---

## 4. Faz 8: Kurumsal Üretime Geçiş Kapsamı ve Şartnameler

Faz 8; platformu izole laboratuvar prototipinden uluslararası regülasyonlara (SEC Rule 17a-4, RFC 8439, MITRE ATT&CK Enterprise) tam uyumlu, kurumsal seviyede güvenilir bir doğrulama platformuna taşır:

| Modül | Şartname Dokümanı | Kapsam ve Mühendislik Güvencesi |
| :--- | :--- | :--- |
| **1. E2EE & AAD Bütünlüğü** | [`plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md`](file:///home/mehmet/Rric00/plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md) | Wire Protocol v3 20 baytlık ikili başlığın AAD olarak Poly1305 MAC doğrulamasına dahil edilmesi (başlık manipülasyonu ve çerçeve sahteciliğinin engellenmesi) + Runner geçici Ed25519 kanıt inkâr edilemezlik imzası. |
| **2. WORM Nesne Depolama** | [`plan/ENTERPRISE_WORM_OBJECT_STORAGE.md`](file:///home/mehmet/Rric00/plan/ENTERPRISE_WORM_OBJECT_STORAGE.md) | PostgreSQL 5099 üzerindeki `raw_output TEXT` BLOB yükünün kaldırılarak S3/MinIO Object Lock `COMPLIANCE` modunda saklanması; WAL amplifikasyonu ve TOAST şişmesinin sonlandırılması. |
| **3. Fail-Closed Kapsam & NIC Doğrulama** | [`plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md) | Runner tarafında token `target_ip` adresinin yerel makinenin NIC IP'leri ile (`getifaddrs` / `GetAdaptersAddresses`) zorunlu eşleştirilmesi; DNS Rebinding engellemesi ve Port 5099 güvencesi. |
| **4. Çapraz Platform Runner HAL** | [`plan/CROSS_PLATFORM_RUNNER_HAL.md`](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md) | Saf C11 HAL katmanı: Linux (musl-static) ve Windows (Win32 Job Objects `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` ile sıfır yetim süreç, Winsock2, `SecureZeroMemory`). |
| **5. Katı Bellek Güvenliği & CI/CD** | [`plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md`](file:///home/mehmet/Rric00/plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md) | `runner/Makefile` sessiz fallback zafiyetinin kaldırılarak katı fail-fast derlemeye geçilmesi; `valgrind_strict` XML eşik kapısı (`valgrind_threshold_gate.py`) ile 0 bayt sızıntı dayatması. |
| **6. Genişletilmiş MITRE ATT&CK** | [`plan/EXTENDED_MITRE_ATTACK_MATRIX.md`](file:///home/mehmet/Rric00/plan/EXTENDED_MITRE_ATTACK_MATRIX.md) | 11 yeni yüksek etkili kurumsal teknik (T1003.001 LSASS tanıtıcı erişimi [diske döküm yok], T1003.008, T1555.003, T1021 RDP/SMB/SSH, T1543.002, T1547.001, T1071.004, T1048); %100 geri alınabilir temizlik. |

Uygulama Planı: [`plan/PHASE8_IMPLEMENTATION_PLAN.md`](file:///home/mehmet/Rric00/plan/PHASE8_IMPLEMENTATION_PLAN.md).

---

## 5. Ölçülebilir Başarı Kriterleri ve KPI'lar

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) dürüstlük prensiplerine uygun olarak başarı kriterleri matematiksel, somut ve ampirik testlerle doğrulanabilir niteliktedir:

| Metrik | Hedef Değer | Doğrulama Yöntemi | İlgili Faz / Şartname |
| :--- | :--- | :--- | :--- |
| **Kapsam İhlali (Scope Violation)** | **%0.00 (Sıfır Tolerans)** | Kapsam dışı IP/CIDR isteklerinin anında `SCOPE_VIOLATION` ile reddedilmesi | Faz 4 & Faz 8 (`FAIL_CLOSED_SCOPE_SPECIFICATION.md`) |
| **Host NIC IP Uyuşmazlığı Reddi** | **%100 Başarı** | Token IP'si yerel NIC ile uyuşmadığında ajanın derhal `RICO_SCOPE_ERR_HOST_MISMATCH` ile kapanması | Faz 8 (`FAIL_CLOSED_SCOPE_SPECIFICATION.md`) |
| **AAD Çerçeve Bütünlüğü** | **%100 MAC Doğrulaması** | Başlıkta 1 bit manipüle edildiğinde paketin Poly1305 MAC hatasıyla düşmesi | Faz 8 (`END_TO_END_ENCRYPTION_AND_INTEGRITY.md`) |
| **Kanıt İnkâr Edilemezliği** | **%100 İmza Doğrulaması** | Runner geçici Ed25519 imzasının Control Plane tarafında eksiksiz doğrulanması | Faz 8 (`END_TO_END_ENCRYPTION_AND_INTEGRITY.md`) |
| **Bellek Sızıntısı (Memory Leak)** | **0 bayt (Kesin Sıfır)** | `valgrind_strict` XML analizinde definitely/indirectly lost = 0 bayt ve ASan sıfır hata | Faz 6 & Faz 8 (`MEMORY_SAFETY_AND_ASAN_PIPELINE.md`) |
| **Kalıntı Bırakmama (Zero Residue)** | **%100 Başarı** | Test sonrası hedef dosya sistemi, süreç tablosu ve registry tam diff denetimi | [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) Madde 5.3 |
| **Windows Yetim Süreç Sayısı** | **0 Yetim Süreç** | Runner beklenmedik şekilde kapandığında Win32 Job Object ile tüm alt süreçlerin imhası | Faz 8 (`CROSS_PLATFORM_RUNNER_HAL.md`) |
| **WORM Kanıt Değiştirilemezliği** | **%100 Değiştirilemez** | S3 Object Lock COMPLIANCE modundaki kanıtı silme/değiştirme denemesinde 403 Forbidden | Faz 8 (`ENTERPRISE_WORM_OBJECT_STORAGE.md`) |
| **PostgreSQL 5099 BLOB Yükü** | **0 bayt raw_output BLOB** | Ham kanıtların S3'e yönlendirilmesi; DB'de yalnızca metadata, SHA-256 ve S3 URI kalması | Faz 8 (`ENTERPRISE_WORM_OBJECT_STORAGE.md`) |
| **Veritabanı Port Uyumu** | **Kesinlikle 5099** | Kod, konfigürasyon, Docker ve runtime bağlantılarında 5099 dışı port bulunmaması | [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) Madde 4.1 |
| **Görev Başına Ek Yük (Overhead)**| **< 15 ms (Runner Başlatma)**| In-memory runner'ın yüklenme ve işe başlama süresinin mikrosaniye profili | Faz 1 & Faz 7 CLI |

---

## 6. Mühendislik Çözüm Özeti

Bu kapsam belgesi, Rric00 platformunu geleneksel bir laboratuvar projesinden; yüksek güvenlik gerektiren kurumsal ortamlarda (Finans, Savunma, Kritik Altyapılar) adli standartlarda doğrulama icra edebilen, kanıt zinciri kriptografik olarak kilitli, hedef sistemlerde kesinlikle kalıntı ve yetim süreç bırakmayan, fail-closed güvenlik sınırlarına ve [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) dürüstlük prensiplerine tam sadakat gösteren modern bir **Evidence-Driven Security Validation Platform** olarak mühürlemektedir.

---

## 7. Tarihsel v1/v2 Kapsam Dokümanı (Eski PoC Arşivi)
*(Aşağıdaki bölüm geriye dönük inceleme ve portföy takibi amacıyla saklanmaktadır; aktif geliştirme yukarıdaki Faz 8 ve [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md) kapsamındadır.)*

# 🐚 Rric00 — Proje Kapsam Dokümanı (Tarihsel Arşiv)

> **Proje:** Gelişmiş Ters Kabuk (Advanced Reverse Shell - Eski Sürüm)  
> **Dil:** C  
> **Amaç:** Eğitim & Portföy (Eski Hedef)  
> **Tarih:** 2026-07-26  
> **Durum:** 🔴 Kullanımdan Kaldırıldı (Superseded by `plan/SCOPE.md`)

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

Generator, mevcut Rric00 reposunun kök dizininde `generator/` klasörü altında yaşayacak.

**Dosya & Klasörler:**
- [x] `generator/` — Ana generator klasörü
- [x] `generator/builder.py` — Ana giriş noktası (entry point)
- [x] `generator/core/` — İş mantığı modülleri
- [x] `generator/core/__init__.py`
- [x] `generator/core/compiler.py` — Derleme (gcc/mingw) işlemleri (Single-Source)
- [x] `generator/core/config_patcher.py` — Dinamik preprocessor bayrakları (-D) üretici
- [x] `generator/core/obfuscator.py` — Kod ve string gizleme (XOR C array generator)
- [x] `generator/output/` — Üretilen payload dosyaları (gitignore korumalı)
- [x] `generator/output/.gitkeep`
- [x] `generator/requirements.txt` — Python bağımlılıkları (rich, colorama)
- [x] `generator/README.md` — Generator kullanım kılavuzu

**Görevler:**

- [x] **V2-2.1.1** `generator/` klasör yapısını oluştur
  - Çekirdek modülleri ve dizin iskeletini oluştur
  - `__init__.py` dosyalarını ekle

- [x] **V2-2.1.2** `requirements.txt` dosyasını hazırla
  - `rich` — Renkli ve zengin terminal çıktıları (progress bar, tablo, panel)
  - `colorama` — Cross-platform ANSI terminal renk desteği

- [x] **V2-2.1.3** `.gitignore`'a generator çıktılarını ekle
  - `generator/output/*` (output klasörünü ignore et, sadece `.gitkeep` kalsın)
  - `generator/.build_tmp/`, `__pycache__/`, `*.py[cod]`

- [x] **V2-2.1.4** Hedef dosya yapısı doğrulama (Single-Source of Truth)
  ```text
  Rric00/
  ├── include/          ← Orijinal C header'lar (#ifndef ile -D ezilebilir)
  ├── src/              ← Orijinal C kaynak kodları (doğrudan derlenir)
  ├── generator/        ← ✨ Payload Builder
  │   ├── builder.py
  │   ├── core/
  │   │   ├── __init__.py
  │   │   ├── compiler.py
  │   │   ├── config_patcher.py
  │   │   └── obfuscator.py
  │   ├── output/
  │   │   └── .gitkeep
  │   ├── requirements.txt
  │   └── README.md
  ├── Makefile
  └── ...
  ```

---

### V2-2.2 — Mimari Karar: Tek Kaynak (Single Source of Truth)

> [!NOTE]
> Başlangıçta planlanan statik şablon kopyalama (`templates/config_template.h`, `%%LHOST%%`, `.build_tmp`) yaklaşımı yerine, kod drift'ini önlemek ve C kodlarını tekilleştirmek amacıyla **GCC/MinGW Preprocessor (`-D`) bayrakları** mimarisi benimsenmiştir. `include/config.h` içerisindeki tüm dinamik ayarlar `#ifndef` bloklarına alınarak harici şablon dosyası bağımlılığı ortadan kaldırılmıştır.

- [x] **V2-2.2.1** `include/config.h` makrolarını `#ifndef` ile sar (DEFAULT_HOST, DEFAULT_PORT, ENABLE_* bayrakları)
- [x] **V2-2.2.2** Tek kaynak prensibi ile `src/` dosyalarını doğrudan derleyiciye girdi olarak bağla
- [x] **V2-2.2.3** Kod drift riskini sıfırla (şablon senkronizasyonuna gerek kalmadı)

---

### V2-2.3 — Config Patcher Modülü (`config_patcher.py`)

C kaynak kodlarını fiziksel olarak değiştirmeden, preprocessor bayrakları (-D) üreten ve girdi güvenliğini denetleyen modül.

**Görevler:**

- [x] **V2-2.3.1** `ConfigPatcher` sınıfını yaz
  - `build_compiler_defines()` ile `-DDEFAULT_HOST="xxx"`, `-DDEFAULT_PORT=yyy`, `-DSILENT_MODE` üret
  - `ENABLE_CRYPTO`, `ENABLE_STEALTH`, `ENABLE_FILETRANSFER`, `ENABLE_PERSISTENCE`, `ENABLE_COMMANDS` desteği
  - `HEARTBEAT_INTERVAL` ve `MAX_RECONNECT_ATTEMPTS` makro bayrakları

- [x] **V2-2.3.2** Girdi Güvenliği ve Doğrulama
  - Port denetimi: 1-65535 aralık ve tip kontrolü
  - Host denetimi: IPv4, IPv6 veya RFC-1123 hostname doğrulaması
  - Preprocessor/kabuk enjeksiyonuna karşı karakter filtreleme

- [x] **V2-2.3.3** Dinamik Preprocessor Enjeksiyonu
  - Diskte geçici dosya oluşturmadan doğrudan derleyici argümanlarına makroları enjekte et

---

#### V2-2.4 — Compiler Modülü (`compiler.py`)

Orijinal C kaynak kodlarını (-D makrolarıyla) hedef platforma göre doğrudan derleyen modül.

**Görevler:**

- [x] **V2-2.4.1** `PayloadCompiler` sınıfını yaz
  - Single-Source: `src/` dosyalarını doğrudan girdi alır
  - `check_dependencies()` ile sistemdeki derleyicileri kontrol eder

- [x] **V2-2.4.2** Linux derleme desteği
  - Derleyici: `gcc`
  - Optimizasyon: `-O2 -s`
  - Çıktı formatı: ELF binary

- [x] **V2-2.4.3** Windows çapraz derleme desteği
  - Derleyici: `x86_64-w64-mingw32-gcc` (MinGW-w64)
  - Çıktı formatı: PE executable (.exe)

- [x] **V2-2.4.4** Derleme bayrak ve sembol yönetimi
  - `strip_binary()` ile güvenli sembol sıyırma
  - `-s` derleyici bayrağı entegrasyonu

- [x] **V2-2.4.5** `subprocess` ile derleme çağrısı ve hata yakalama
  - Hata durumunda derleyici stderr çıktısını raporlama

- [x] **V2-2.4.6** Bağımlılık kontrolü (gcc, mingw, strip)

---

### V2-2.5 — Obfuscator Modülü (`obfuscator.py`)

C dizgileri için statik analiz zorlaştırıcı modül.

**Görevler:**

- [x] **V2-2.5.1** String XOR karıştırma ve C dizi kodu üreteci
  - `PayloadObfuscator` sınıfı ile dinamik XOR şifreleme
  - Kriptografik rastgele anahtar üretimi (`secrets.randbelow`)
  - C tarafı `crypto_xor_string` için güvenli null-terminator garantisi

- [x] **V2-2.5.2** Değişken isim randomizasyonu (ileri seviye, opsiyonel)
  - `VariableRandomizer` sınıfı ile `#define` tabanlı sembol yeniden adlandırma
  - GCC/MinGW `-include` bayrağı ile kaynak koda dokunmadan enjeksiyon
  - Kritik C sembolleri (`start_client`, `perform_key_exchange` vb.) için rastgele sembol haritalama

- [x] **V2-2.5.3** Junk code injection (ileri seviye, opsiyonel)
  - `JunkCodeInjector` sınıfı ile polimorfik C fonksiyon şablonları
  - `__attribute__((used))` ile derleyici ölü kod elemesini (DCE) engelleme
  - Sahte ağ/protokol dizgileri enjeksiyonu ve her derlemede benzersiz binary imzası

---

### V2-2.6 — CLI Arayüzü (`builder.py`)

Kullanıcının Generator ile etkileşim kurduğu ana giriş noktası.

**Görevler:**

- [x] **V2-2.6.1** ASCII Art banner tasarla
- [x] **V2-2.6.2** İnteraktif menü sistemi (`rich` tabanlı)
  - `rich.console`, `rich.panel`, `rich.prompt` bileşenleri ile TUI menü döngüsü
  - Menü üzerinden Linux ELF / Windows EXE platform seçimi ve ayar görüntüleme
- [x] **V2-2.6.3** Kullanıcıdan bilgi alma akışı
  - `interactive_build()` ile adım adım parametre ve özellik bayrağı alımı
  - `ConfigPatcher.validate_config()` ile anlık girdi doğrulama
- [x] **V2-2.6.4** Komut satırı argüman desteği (non-interactive mod)
  - `--lhost`, `--lport`, `--os`, `--output`
  - `--silent` / `--no-silent` çift yönlü bayrak yönetimi
  - `--crypto`, `--stealth`, `--persistence`, `--filetransfer`, `--commands`
  - `--heartbeat`, `--reconnect`, `--no-strip`
  - `--randomize-vars`, `--junk-code`, `--junk-count`
- [x] **V2-2.6.5** İlerleme göstergesi (Progress Bar)
  - `rich.progress.Progress` ile 5 adımlı görsel derleme pipeline'ı
  - Canlı spinner, yüzde çubuğu ve tamamlanma özeti
- [x] **V2-2.6.6** Mevcut ayarları gösterme tablosu
  - `rich.Table` ile renkli ve hizalı yapılandırma durum tablosu
  - Derleme öncesi onay ve özet sunumu (`show_build_summary`)

---

### V2-2.7 — Derleme Pipeline'ı (Uçtan Uca Akış)

- [x] **V2-2.7.1** Ana derleme akışını (`build_payload()`) tamamla (Argümanlar -> Doğrulama -> Defines -> Compiler -> Strip -> Çıktı)
- [x] **V2-2.7.2** Çıktı doğrulama ve dosya boyutu raporlama
- [x] **V2-2.7.3** Kapsamlı hata yönetimi ve raporlama (eksik kaynak, derleyici hataları, strip durumu)

---

### V2-2.8 — Entegrasyon & Test

Generator'ın mevcut Rric00 C koduyla doğru çalıştığını test etme.

**Görevler:**

- [x] **V2-2.8.1** Linux payload üretim testi
  - Generator ile bir Linux payload üret
  - Üretilen binary'yi çalıştır
  - Sunucuya bağlanıp session oluşturduğunu doğrula
  - `sessions` komutu ile listede göründüğünü kontrol et

- [x] **V2-2.8.2** Windows payload üretim testi (cross-compile)
  - Generator ile bir Windows payload üret (mingw ile)
  - Üretilen `.exe`'nin geçerli bir PE dosyası olduğunu doğrula (`file` komutu)
  - (Windows ortamı varsa) çalıştırıp test et

- [x] **V2-2.8.3** Farklı konfigürasyon kombinasyonları testi
  - Farklı IP/Port değerleriyle payload üret
  - SILENT_MODE aktif/pasif → log çıktılarının durumunu doğrula
  - Strip aktif/pasif → binary boyut farkını kontrol et

- [x] **V2-2.8.4** Hata senaryoları testi
  - Geçersiz IP formatı girişi → hata mesajı gösterilmeli
  - Geçersiz port numarası (0, 99999) → hata mesajı gösterilmeli
  - Derleyici kurulu değilken → anlamlı hata mesajı gösterilmeli
  - Kaynak dosyalar eksikken → anlamlı hata mesajı gösterilmeli

- [x] **V2-2.8.5** `README.md` dokümantasyonu
  - Generator nedir, ne yapar
  - Kurulum talimatları (`pip install -r requirements.txt`)
  - Kullanım örnekleri (interaktif ve CLI modları)
  - Gereksinimler (gcc, mingw-w64, Python 3.8+)

---

### 📁 V2 Adım 2 Sonrası Dosya Yapısı (Mevcut Durum)

```text
Rric00/
├── include/                ← C başlık dosyaları (#ifndef korumalı)
├── src/                    ← Orijinal C kaynak kodları (Single-Source)
├── generator/              ← ✨ Payload Builder
│   ├── __init__.py         ← Paket tanımlayıcısı
│   ├── builder.py          ← CLI giriş noktası
│   ├── core/
│   │   ├── __init__.py
│   │   ├── compiler.py     ← gcc/mingw Single-Source derleyici
│   │   ├── config_patcher.py ← -D bayrakları üreticisi & doğrulayıcı
│   │   └── obfuscator.py   ← XOR maskeleme sınıfı
│   ├── output/             ← Üretilen payload'lar (gitignore korumalı)
│   │   └── .gitkeep
│   ├── requirements.txt    ← Python bağımlılıkları (rich, colorama)
│   └── README.md           ← Generator dokümantasyonu
├── tests/                  ← Test süiti (test_generator.py dahil)
├── Makefile                ← C derleme hedefleri
├── SCOPE.md
└── .gitignore
```
