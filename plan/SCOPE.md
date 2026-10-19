# 🎯 Rric00 (Rico) — Proje Kapsam Dokümanı (Scope v3)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Mimari Sürüm:** v3.1-Enterprise-Readiness  
> **Tarih:** 2026-10-19  
> **Durum:** 🟢 Aktif Mimari ve Kurumsal Yol Haritası (Faz 8 Aktif)  
> **Önceki Sürüm:** Kök dizindeki [DEPRECATED SCOPE.md](file:///home/mehmet/Rric00/SCOPE.md) tarihsel arşive kaldırılmıştır.  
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

### Faz 1: Modüler İskelet ve Ephemeral Runner Temeli (Tamamlandı)
- Go Control Plane modüler paket iskeletinin (`cmd/`, `internal/`) kurulması.
- C Ephemeral Runner arena bellek yöneticisi, `explicit_bzero` ve `memfd_create` RAM yürütme kovanı.
- Paylaşılan Protobuf v3 sözleşmeleri ve Go kod üretimi (`pkg/proto/v3`, `pkg/protocol`).

### Faz 2: Veritabanı ve Kriptografik Kanıt Modeli (Port 5099) (Tamamlandı)
- PostgreSQL Docker ve bağlantı havuzu konfigürasyonunun kesinlikle `5099` portunda ayağa kaldırılması.
- DDL tablolarının (Workspaces, Scopes, Targets, Campaigns, Validations, EvidenceArtifacts, AuditLedger) oluşturulması.
- SHA-256 hash zinciri ile kurcalanamaz denetim defteri mekanizmasının kodlanması.

### Faz 3: Wire Protocol v3 ve Güvenli Taşıma Katmanı (Tamamlandı)
- İkili çerçeve ayrıştırıcı (binary frame parser) ve doğrulayıcıları.
- Ed25519 el sıkışması ve ChaCha20-Poly1305 simetrik şifreleme motorunun Go ve C tarafında eşleştirilmesi.
- Kayar pencereli anti-replay ve zaman damgası doğrulaması.

### Faz 4: Orkestrasyon, Kapsam Denetimi ve Sonlu Durum Makinesi (Tamamlandı)
- Fail-Closed Scope Gatekeeper implementasyonu (CIDR, IP, Regex, Time-Window denetimi).
- Görev yaşam döngüsü FSM'si (`PENDING` -> `SCOPE_VERIFIED` -> `DISPATCHED` -> `RUNNING` -> `EVIDENCE_COLLECTED` -> `CLEANED_UP` -> `COMPLETED`).
- Token Bucket algoritmasıyla hedef başına hız sınırlama.

### Faz 5: YAML + Python Eklenti Motoru (Tamamlandı)
- YAML manifest JSON şema doğrulayıcısının hazırlanması.
- Python SDK (`rico_validation_sdk`) temel sınıfları ve sandboxed execution ortamı.
- Temel MITRE ATT&CK test senaryolarının (Discovery, Execution, Defense Evasion kontrolleri) kodlanması.

### Faz 6: Üretim Seviyesi Doğrulama, Bellek Güvenliği ve CI/CD (Tamamlandı)
- Valgrind ve AddressSanitizer ile sıfır sızıntı doğrulaması.
- İzole ağ ortamlarında (Docker + Linux netns) eşzamanlı yük ve hata enjeksiyonu testleri.
- Otomatik CI/CD test pipeline'ının tamamlanması.

### Faz 7: Mimari Ayrım (v2/v3), Birleşik DevEx (CLI) ve Fiziksel Üretim Entegrasyonu (Tamamlandı)
- Tarihsel v1/v2 C2 kod tabanının ve testlerinin [`legacy/v2/`](file:///home/mehmet/Rric00/legacy/v2/) altına izole edilmesi; kök dizinin saf v3 mimarisine kavuşturulması.
- PostgreSQL 5099 `CHAR(64)` blank-padding hatasının `VARCHAR(64)` ve `strings.TrimSpace` ile giderilmesi; canlı veritabanında Genesis ve WORM defter açılış testlerinin doğrulanması.
- Birleşik Go Operatör CLI aracının ([`cmd/rico`](file:///home/mehmet/Rric00/control-plane/cmd/rico)) geliştirilmesi (`rico server`, `rico runner`, `rico test run`, `rico db`, `rico plugin`).
- Zero-DB Local Dev modunun (`--dev` / in-memory WORM ledger) geliştirilmesi.
- GitHub Actions CI/CD iş akışının saf v3 ve canlı PostgreSQL 5099 matrisine yükseltilmesi.

---

### Faz 8: Kurumsal Üretime Geçiş, E2EE AAD Bütünlüğü, WORM Depolama, Çapraz Platform HAL, Bellek Güvenliği ve Genişletilmiş ATT&CK (Aktif)

Faz 8; platformu izole prototip aşamasından uluslararası standartlara (SEC Rule 17a-4, RFC 8439, MITRE ATT&CK Enterprise) tam uyumlu, kurumsal seviyede dayanıklı ve denetlenebilir bir ürüne yükseltir:

1. **Wire Protocol v3 Uçtan Uca Şifreleme (E2EE) & AAD Doğrulaması:**
   - 20 baytlık ikili başlığın (Header) ChaCha20-Poly1305 MAC etiketine zorunlu AAD (Additional Authenticated Data) olarak dahil edilmesi; başlık manipülasyonu ve çerçeve tipi sahteciliğinin (frame spoofing) engellenmesi.
   - Her kanıt nesnesi için Runner tarafından üretilen geçici (ephemeral) Ed25519 anahtar çifti ile dijital imzalama (attestation) ve inkâr edilemezlik.
   - Şartname: [`plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md`](file:///home/mehmet/Rric00/plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md).
2. **Kurumsal WORM Nesne Depolama & PostgreSQL BLOB Ayrıştırması:**
   - PostgreSQL 5099 üzerindeki `raw_output TEXT` sütun yükünün kaldırılarak WAL çarpanı ve TOAST şişmesinin sonlandırılması.
   - S3/MinIO Object Lock `COMPLIANCE` modunda çalışan WORM kanıt kasası; yasal saklama (Legal Hold) desteği.
   - Go `io.Pipe` tabanlı sıfır kopyalamalı (zero-copy) veri akışı ve transfer esnasında in-flight SHA-256 hesaplaması.
   - Şartname: [`plan/ENTERPRISE_WORM_OBJECT_STORAGE.md`](file:///home/mehmet/Rric00/plan/ENTERPRISE_WORM_OBJECT_STORAGE.md).
3. **İki Aşamalı Fail-Closed Kapsam Doğrulama & Yerel NIC IP Eşleme:**
   - Ephemeral Runner'ın çalıştığı yerel makinenin fiziksel/sanal ağ arayüzlerini (`getifaddrs` / `GetAdaptersAddresses`) tarayarak token hedef IP'si ile zorunlu eşleştirmesi; yabancı host üzerinde test icrasının imkansız kılınması.
   - IP sabitleme (IP pinning) ile DNS Rebinding vektörlerinin yok edilmesi; 60 saniyelik zaman sapması (clock drift) koruması.
   - Veritabanı port sanitizer ile 5099 dışı portların derhal engellenmesi.
   - Şartname: [`plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md).
4. **Çapraz Platform Ephemeral C Runner HAL (Linux & Windows):**
   - Donanım ve İşletim Sistemi Soyutlama Katmanı ([`runner/include/hal/`](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md)): Süreç, ağ, bellek, zaman ve arayüz arayüzleri.
   - Linux: musl-static, `memfd_create`, `fork/execve`, `prctl`, `explicit_bzero`.
   - Windows: MSVC `/MT` / MinGW, Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) ile sıfır yetim süreç, Winsock2, `SecureZeroMemory`.
   - Şartname: [`plan/CROSS_PLATFORM_RUNNER_HAL.md`](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md).
5. **Bellek Güvenliği, Valgrind XML Eşik Kapısı & CI/CD Boru Hattı:**
   - Makefile içerisindeki sessiz ASan yedeklemelerinin (silent fallback) kaldırılarak katı fail-fast derleme kuralına geçilmesi.
   - Valgrind XML çıktısını ayrıştıran ve sıfır bayt sızıntı eşiği dayatan Python CI denetleyicisi (`scripts/valgrind_threshold_gate.py`).
   - GitHub Actions üzerinde Linux ASan/UBSan ve Windows MSVC sanitizers matrisi.
   - Şartname: [`plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md`](file:///home/mehmet/Rric00/plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md).
6. **Genişletilmiş Kurumsal MITRE ATT&CK Matrisi:**
   - Yüksek etkili ancak kesinlikle tahribatsız, diske bellek dökümü yazmayan ve %100 geri alınabilir kurumsal teknikler:
     - Credential Access: `T1003.001` (LSASS bellek tanıtıcı denetimi — diske `.dmp` dökümü kesinlikle yok), `T1003.008` (`/etc/shadow` okuma denetimi), `T1555.003` (DPAPI / Web vault erişim denetimi).
     - Lateral Movement: `T1021.001` (RDP TCP handshake & RST probu), `T1021.002` (SMB Paylaşım denetimi), `T1021.004` (SSH probu).
     - Persistence: `T1543.002` (Systemd geçici servis ve anında temizlik), `T1547.001` (Registry Run key yazma ve anında geri alma), `T1053.005` (Windows Scheduled Task denetimi).
     - Command & Control / Exfiltration: `T1071.004` (DNS tünelleme entropi probu), `T1048` (ICMP egress sızıntı probu).
   - Şartname: [`plan/EXTENDED_MITRE_ATTACK_MATRIX.md`](file:///home/mehmet/Rric00/plan/EXTENDED_MITRE_ATTACK_MATRIX.md).

Uygulama Planı: [`plan/PHASE8_IMPLEMENTATION_PLAN.md`](file:///home/mehmet/Rric00/plan/PHASE8_IMPLEMENTATION_PLAN.md).

---

## 4. Ölçülebilir Başarı Kriterleri ve KPI'lar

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

## 5. Mühendislik Çözüm Özeti

Bu kapsam belgesi, Rric00 platformunu geleneksel bir laboratuvar projesinden; yüksek güvenlik gerektiren kurumsal ortamlarda (Finans, Savunma, Kritik Altyapılar) adli standartlarda doğrulama icra edebilen, kanıt zinciri kriptografik olarak kilitli, hedef sistemlerde kesinlikle kalıntı ve yetim süreç bırakmayan, fail-closed güvenlik sınırlarına ve [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) dürüstlük prensiplerine tam sadakat gösteren modern bir **Evidence-Driven Security Validation Platform** olarak mühürlemektedir.
