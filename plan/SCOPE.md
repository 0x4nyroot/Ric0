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
    title Rric00 Kurumsal Üretim Seviyesi Yol Haritası (Faz 1 - Faz 13)
    dateFormat  YYYY-MM-DD
    section Tamamlanan Temel Fazlar
    Faz 1: Temel Mimari & Runner       :done, 2026-10-09, 2026-10-16
    Faz 2: PostgreSQL 5099 & Defter    :done, 2026-10-12, 2026-10-28
    Faz 3: Wire Protocol v3            :done, 2026-10-29, 2026-11-12
    Faz 4: FSM & Scope Gatekeeper      :done, 2026-11-13, 2026-12-01
    Faz 5: YAML+Python Eklenti SDK     :done, 2026-12-02, 2026-12-30
    Faz 6: ASan & CI/CD Doğrulama      :done, 2027-01-02, 2027-01-22
    Faz 7: DevEx, CLI & v2 İzolasyonu  :done, 2027-01-23, 2027-02-10
    section Kurumsal Üretime Geçiş Fazları (Aktif & Planlanan)
    Faz 8: Wire v3 E2EE & 20B AAD Bütünlüğü       :active, 2027-02-11, 2027-02-24
    Faz 9: WORM Nesne Depolama & DB Decoupling    :2027-02-25, 2027-03-10
    Faz 10: İki Aşamalı Fail-Closed & NIC Bind    :2027-03-11, 2027-03-24
    Faz 11: Çapraz Platform Runner HAL (Win/Linux):2027-03-25, 2027-04-10
    Faz 12: Katı Valgrind XML & ASan CI Kapısı    :2027-04-11, 2027-04-24
    Faz 13: Genişletilmiş Kurumsal ATT&CK Matrisi :2027-04-25, 2027-05-15
```

### Faz 14–15.1 Planlanan Genişleme

- **Faz 14:** Mevcut 19 eklentiye 50 kontrollü doğrulama probu ekleyerek katalog hedefini 69 eklentiye ve çift-döngü kabul kapısını 138 koşuma çıkarır. Şartname: [`PHASE14_IMPLEMENTATION_PLAN.md`](PHASE14_IMPLEMENTATION_PLAN.md).
- **Faz 15:** Faz 14 kabulünden sonra 69 eklentilik kataloğa bağlı AI skill, manifest doğrulama ve güvenli eklenti geliştirme ekosistemini kurar. Şartname: [`PHASE15_IMPLEMENTATION_PLAN.md`](PHASE15_IMPLEMENTATION_PLAN.md).
- **Faz 15.1:** Hedef ortamın yetkili pasif snapshot'ını analiz eden, onaylı katalogdan öneri sıralayan ve yalnız açık insan onayından sonra mevcut pipeline'a geçebilen policy-enforced karar ajanını kurar. Şartname: [`PHASE15_1_RL_AGENT_ARCHITECTURE.md`](PHASE15_1_RL_AGENT_ARCHITECTURE.md). Serbest komut ya da payload yürütmesi kapsam dışıdır.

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

### Kurumsal Üretime Geçiş Modüler Fazları (Faz 8 - Faz 13)

#### Faz 8: Wire Protocol v3 E2EE, AAD Çerçeve Bütünlüğü & Ephemeral Ed25519 Kanıt İmzalaması (Aktif)
- **Amaç:** Ağ üzerinden aktarılan çerçevelerin başlık manipülasyonuna (Frame Type / Stream ID sahteciliği) karşı mühürlenmesi ve toplanan kanıtların adli inkâr edilemezliğinin garanti altına alınması.
- **Kapsam:**
  - ChaCha20-Poly1305 AEAD şifrelemesinde 20 baytlık ikili başlığın (Header) Go ve C tarafında zorunlu AAD olarak MAC'e bağlanması (`nil`/`NULL` açığının kapatılması).
  - RFC 5869 HKDF-SHA256 (`salt=client_nonce`, `info="rico-v3-wire-key"`) oturum anahtarı türetimi standardizasyonu.
  - Runner tarafında tek kullanımlık Ed25519 anahtar çifti ile kanıt tasdik imzası (evidence attestation) ve inkâr edilemezlik.
  - RFC 6479 64-bit kayar pencereli anti-replay savunması.
- **Şartname:** [`plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md`](file:///home/mehmet/Rric00/plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md)
- **Uygulama Planı:** [`plan/PHASE8_IMPLEMENTATION_PLAN.md`](file:///home/mehmet/Rric00/plan/PHASE8_IMPLEMENTATION_PLAN.md) (16 Atomik Commit / 8 Blok / %50-%50 Dağılım).

#### Faz 9: Kurumsal WORM Nesne Depolama & PostgreSQL 5099 BLOB Ayrıştırması (Planlanan)
- **Amaç:** PostgreSQL 5099 üzerindeki yıkıcı WAL amplifikasyonu ve TOAST şişmesini sonlandırarak adli kanıtları yasal standartlarda kurcalanamaz kılmak.
- **Kapsam:**
  - PostgreSQL 5099 üzerindeki `raw_output TEXT` ve `payload_data TEXT` sütunlarının şemadan temizlenmesi (006_worm_storage_migration).
  - MinIO / AWS S3 **Object Lock `COMPLIANCE`** modu entegrasyonu (365 gün yasal saklama / silinemezlik).
  - Go Control Plane Ingester'da `io.Pipe()` ve streaming multipart upload ile $O(1)$ sıfır-kopyalama (zero-copy) kanıt işleme hattı.
  - `deployments/docker/docker-compose.yml` içine MinIO (Port 9000/9001) entegrasyonu ve canlı PostgreSQL 5099 + WORM testleri.
- **Şartname:** [`plan/ENTERPRISE_WORM_OBJECT_STORAGE.md`](file:///home/mehmet/Rric00/plan/ENTERPRISE_WORM_OBJECT_STORAGE.md).
- **Uygulama Planı:** [`plan/PHASE9_IMPLEMENTATION_PLAN.md`](file:///home/mehmet/Rric00/plan/PHASE9_IMPLEMENTATION_PLAN.md) (16 Atomik Commit / 8 Blok / %50-%50 Dağılım).

#### Faz 10: İki Aşamalı Fail-Closed Kapsam Motoru, Yerel NIC IP Eşleme & Ağ Sınırları (Planlanan)
- **Amaç:** Yetkisiz makinede test icrasını ve DNS Rebinding üzerinden kapsam ihlallerini matematiksel kesinlikle engellemek.
- **Kapsam:**
  - Ephemeral Runner'ın çalıştığı yerel makinenin fiziksel/sanal ağ adaptörlerini (`getifaddrs` / `GetAdaptersAddresses`) tarayarak token hedef IP'si ile zorunlu eşleştirmesi (`RICO_SCOPE_ERR_HOST_MISMATCH`).
  - IP sabitleme (IP pinning) ile DNS Rebinding vektörlerinin yok edilmesi; 60 saniyelik zaman sapması (clock drift) koruması.
  - Control Plane seviyesinde PostgreSQL **Port 5099** katı DSN sanitizer'ı (5432 bağlantılarını sertçe reddetme).
  - Acil durum görev iptal listesi (CRL / SRL) yayını ve SCADA/AD port kısıtlama kuralları.
- **Şartname:** [`plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md).
- **Uygulama Planı:** [`plan/PHASE10_IMPLEMENTATION_PLAN.md`](file:///home/mehmet/Rric00/plan/PHASE10_IMPLEMENTATION_PLAN.md) (18 Atomik Commit / 9 Blok / %50-%50 Dağılım).

#### Faz 11: Çapraz Platform Ephemeral C Runner HAL (Linux musl & Windows Win32) (Planlanan)
- **Amaç:** Kurumsal ortamlarda hedef sistem bağımsız (Linux & Windows) sıfır harici bağımlılıkla ve sıfır yetim süreçle çalışabilmek.
- **Kapsam:**
  - C11 Donanım/İşletim Sistemi Soyutlama Katmanı ([`runner/include/hal/`](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md)): Süreç, soket, bellek ve temizleme arayüzleri.
  - Linux HAL: musl-static, `memfd_create`, `fork/execve`, `prctl`, `explicit_bzero`.
  - Windows HAL: MSVC `/MT` / MinGW, Win32 **Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)** ile yetim süreç kalmasının fiziksel olarak engellenmesi.
  - Anonymous Pipe tampon tıkanması (deadlock) önleme döngüsü (`PeekNamedPipe` / non-blocking poll) ve `SecureZeroMemory`.
- **Şartname:** [`plan/CROSS_PLATFORM_RUNNER_HAL.md`](file:///home/ghost/Masaüstü/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md).
- **Uygulama Planı:** [`plan/PHASE11_IMPLEMENTATION_PLAN.md`](file:///home/ghost/Masaüstü/Rric00/plan/PHASE11_IMPLEMENTATION_PLAN.md) (18 Atomik Commit / 9 Blok / %50-%50 Dağılım).

#### Faz 12: Bellek Güvenliği Sertleştirmesi, Valgrind XML Eşik Kapısı & CI/CD (Planlanan)
- **Amaç:** CI/CD sürecinde sahte güvenlik algısını yok ederek sıfır sızıntı garantisini otomatik kapılara bağlamak.
- **Kapsam:**
  - `runner/Makefile` içerisindeki sessiz ASan yedeklemelerinin (silent fallback) kaldırılarak katı fail-fast derleme kuralına geçilmesi.
  - [`scripts/valgrind_threshold_gate.py`](file:///home/mehmet/Rric00/scripts/valgrind_threshold_gate.py) ile XML raporlarında `definitely_lost`, `indirectly_lost`, `possibly_lost` için mutlak 0-tolerans eşik kapısı.
  - GitHub Actions üzerinde `windows-latest` MSVC AddressSanitizer ve Linux GCC ASan/UBSan test matrisi.
  - Network chaos (TCP drop / RST injection) ve çöküş dayanıklılık testlerinin CI'ya bağlanması.
- **Şartname:** [`plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md`](file:///home/mehmet/Rric00/plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md).

#### Faz 13: Genişletilmiş Kurumsal MITRE ATT&CK Matrisi & Geri Alınabilir Eklenti Süiti (Tamamlandı)
- **Amaç:** Kurumsal EDR/SIEM/SOC kontrollerini yüksek etkili ancak tahribatsız ve kesinlikle geri alınabilir tekniklerle denetlemek.
- **Kapsam:**
  - Credential Access: `T1003.001` LSASS bellek okuma erişim testi (kesinlikle diske `.dmp` dökümü alınmaz; sadece tanıtıcı erişimi denetlenir), `T1003.008` `/etc/shadow` denetimi, `T1555.003` DPAPI/Vault denetimi.
  - Lateral Movement: `T1021.001` RDP banner & TCP el sıkışma probu, `T1021.002` SMB Paylaşım denetimi, `T1021.004` SSH yetkili anahtar denetimi.
  - Persistence: `T1543.002` Systemd, `T1547.001` Registry Run Key, `T1053.005` Windows Task Scheduler — %100 iki katmanlı cleanup ve anında geri alma.
  - C2 & Exfiltration: `T1071.004` DNS tünelleme telemetri probu, `T1048` yetkisiz port egress sızıntı probu.
  - Uçtan uca duman kabul testi (`scripts/phase13_acceptance_smoke_test.sh`).
- **Şartname:** [`plan/EXTENDED_MITRE_ATTACK_MATRIX.md`](file:///home/mehmet/Rric00/plan/EXTENDED_MITRE_ATTACK_MATRIX.md).
- **Uygulama Planı:** [`plan/phase13_implementation_plan.md`](file:///home/mehmet/Rric00/plan/phase13_implementation_plan.md) (28 Atomik Commit / 14 Blok / %50-%50 Dağılım).

#### Faz 14: Kurumsal Bütünleşik MITRE ATT&CK Güvenlik Doğrulama Matrisi (69 Eklenti / 138 İdempotent Koşum) (Tamamlandı)
- **Amaç:** Kurumsal savunma altyapısını 69 atomik teknik, çoklu taktik kanarya probları, sıfır kalıntı ve WORM kanıt mühürleme ile uçtan uca doğrulamak.
- **Kapsam:**
  - 50 Yeni Kurumsal Teknik ile Katalog Genişletme (Toplam 69 Eklenti): Privilege Escalation (8), Container & K8s (4), Active Directory & Identity (9), Cloud Identity & Surface (4), Defense Evasion (8), Persistence & Execution (6), Lateral Movement & Network Discovery (5), Collection, C2 & Exfiltration (6).
  - İki Katmanlı Cleanup ve Çift Döngülü İdempotency (138/138 PASS): `cleanup_success == True` ve `system_residue_detected == False` tam garantisi.
  - 0-Bayt Döküm Güvenliği: LSASS, SAM, Kerberos biletlerinde diske sıfır bayt yazım ve in-situ bellek sıfırlama (`in-situ memory wipe`).
  - PostgreSQL Port 5099 ve S3 WORM Kanıt Kasası: SHA-256 dijital özetleriyle mühürlü kriptografik kanıt defteri.
  - Go Control Plane & CLI (`cmd/rico`): `plugin list --summary`, `plugin validate`, `test run` 69 eklenti entegrasyonu.
  - Uçtan Uca Duman Kabul Testleri: `scripts/phase14a_smoke_test.sh` (44 eklenti) ve `scripts/phase14b_smoke_test.sh` (69 eklenti) 8 kabul kapısı geçişi.
- **Uygulama Planı:** [`plan/PHASE14_IMPLEMENTATION_PLAN.md`](file:///home/ghost/Masaüstü/Rric00/plan/PHASE14_IMPLEMENTATION_PLAN.md) (64 Atomik Commit / 32 Blok / %50-%50 Dağılım: Mehmet8-Dev Commit 1 - 32, 0x4nyroot Commit 33 - 64).

#### Faz 15: 69 Eklentilik AI Model Yetenek Mimarisi & Claude Red Köprüsü (Tamamlandı)
- **Amaç:** 69 eklentilik portföyü yönetmek, yeni eklenti üretmek ve ofansif kırmızı takım taktiklerini zararsız güvenlik problarına dönüştürmek üzere yapay zeka modellerine (Antigravity, Gemini, Claude, Cursor) yönelik güvenli ve deterministik skill ekosistemi kurmak.
- **Kapsam:**
  - Üç Katmanlı AI Model Skill Suite (`skills/`): `rric00-security-operator`, `rric00-plugin-developer`, `rric00-claude-red-bridge`.
  - 4 Güvenli Dönüşüm Aksiyomu ve 78 Ofansif Tekniğin Bütünleşik Eşleme Matrisi (`offensive_to_validation_matrix.md`).
  - Otonom Eklenti İskeleti (`scaffold_plugin.py`) ve Katı Şema v3.0 Doğrulayıcı (`validate_plugin_manifest.py`).
  - Çoklu Platform AI Yetenek Yükleyicisi (`scripts/install_ai_skills.sh`).
  - Antigravity 2.0 & Multi-Engine Yetenek Manifestosu (`skills/skills.yaml`).
  - AI Ajan Eklenti Üretim ve Çift Döngülü İdempotency Simülasyon Testi (`test_ai_agent_simulation.py`).
  - Uçtan Uca Duman Kabul Testi (`scripts/phase15_ai_skills_smoke_test.sh` / 9 kabul kapısı).
- **Uygulama Planı:** [`plan/PHASE15_IMPLEMENTATION_PLAN.md`](file:///home/ghost/Masaüstü/Rric00/plan/PHASE15_IMPLEMENTATION_PLAN.md) (28 Atomik Commit / 14 Blok / %50-%50 Dağılım: Mehmet8-Dev Commit 1 - 14, 0x4nyroot Commit 15 - 28).

#### Faz 15.1: Çok Adımlı POMDP Doğrulama Yörüngesi ve RL Ajanı (Tamamlandı)
- **Amaç:** Güvenlik doğrulama sürecini kısmi gözlemlenebilir Markov karar süreci (POMDP) olarak modelleyip; kural tabanlı, haydut tabanlı (bandit) ve PyTorch MaskablePPO ajanlarını karşılaştırmalı benchmark harness'ında değerlendirmek; insan onaylı Ed25519 imzalı ExecutionIntent ve PostgreSQL 5099 güvencesiyle otonom karar mimarisini kurmak.
- **Kapsam:**
  - 36-boyutlu normalize POMDP gözlem uzayı ve 75-boyutlu eylem yaşam döngüsü (`spaces.py`).
  - Yerel, deterministik SQLite tehdit istihbaratı önbelleği (NVD, EPSS, MITRE ATT&CK) (`intel.py`).
  - 69 eklentilik Gymnasium POMDP simülasyon ortamı (`Rric00ValidationEnv-v0`).
  - %0.0 geçersiz eylem garantisi sağlayan dinamik Action Masking motoru (`masking.py`).
  - Model A (Rule-Based Deterministik Heuristic) ve Model B (Contextual Bandit LinUCB) baselineları (`baselines/`).
  - Model C (PyTorch `MaskableActorCritic`, GAE `RolloutBuffer`, `UncertaintyEstimator` ve fail-closed `ABSTAIN`) mimarisi (`recommender/rl/`).
  - 7 temel metriği ölçen Üç Modelli Karşılaştırmalı Değerlendirme Harness'ı (`benchmark_harness.py`).
  - İnsan operatör onayı, Ed25519 dijital imzası ve PostgreSQL Port 5099 uyumlu `ExecutionIntent` politika kapısı (`intent.py`).
  - 11 kabul kapısını işleten uçtan uca kabul duman testi (`scripts/phase15_1_rl_acceptance_smoke_test.sh`).
- **Uygulama Planı:** [`plan/PHASE15_1_RL_AGENT_ARCHITECTURE.md`](file:///home/mehmet/Rric00/plan/PHASE15_1_RL_AGENT_ARCHITECTURE.md) (24 Atomik Commit / 12 Blok / Ortak Geliştirme: Mehmet8-Dev & 0x4nyroot).
- **Kabul Raporu:** [`plan/PHASE15_1_ACCEPTANCE_REPORT.md`](file:///home/mehmet/Rric00/plan/PHASE15_1_ACCEPTANCE_REPORT.md).

---

## 4. Ölçülebilir Başarı Kriterleri ve KPI'lar

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) dürüstlük prensiplerine uygun olarak başarı kriterleri matematiksel, somut ve ampirik testlerle doğrulanabilir niteliktedir:

| Metrik | Hedef Değer | Doğrulama Yöntemi | İlgili Faz / Şartname |
| :--- | :--- | :--- | :--- |
| **Kapsam İhlali (Scope Violation)** | **%0.00 (Sıfır Tolerans)** | Kapsam dışı IP/CIDR isteklerinin anında `SCOPE_VIOLATION` ile reddedilmesi | Faz 4 & Faz 10 (`FAIL_CLOSED_SCOPE_SPECIFICATION.md`) |
| **Host NIC IP Uyuşmazlığı Reddi** | **%100 Başarı** | Token IP'si yerel NIC ile uyuşmadığında ajanın derhal `RICO_SCOPE_ERR_HOST_MISMATCH` ile kapanması | Faz 10 (`FAIL_CLOSED_SCOPE_SPECIFICATION.md`) |
| **AAD Çerçeve Bütünlüğü** | **%100 MAC Doğrulaması** | Başlıkta 1 bit manipüle edildiğinde paketin Poly1305 MAC hatasıyla düşmesi | Faz 8 (`END_TO_END_ENCRYPTION_AND_INTEGRITY.md`) |
| **Kanıt İnkâr Edilemezliği** | **%100 İmza Doğrulaması** | Runner geçici Ed25519 imzasının Control Plane tarafında eksiksiz doğrulanması | Faz 8 (`END_TO_END_ENCRYPTION_AND_INTEGRITY.md`) |
| **Bellek Sızıntısı (Memory Leak)** | **0 bayt (Kesin Sıfır)** | `valgrind_strict` XML analizinde definitely/indirectly lost = 0 bayt ve ASan sıfır hata | Faz 6 & Faz 12 (`MEMORY_SAFETY_AND_ASAN_PIPELINE.md`) |
| **Kalıntı Bırakmama (Zero Residue)** | **%100 Başarı** | Test sonrası hedef dosya sistemi, süreç tablosu ve registry tam diff denetimi | [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) & Faz 11 / Faz 13 |
| **Windows Yetim Süreç Sayısı** | **0 Yetim Süreç** | Runner beklenmedik şekilde kapandığında Win32 Job Object ile tüm alt süreçlerin imhası | Faz 11 (`CROSS_PLATFORM_RUNNER_HAL.md`) |
| **WORM Kanıt Değiştirilemezliği** | **%100 Değiştirilemez** | S3 Object Lock COMPLIANCE modundaki kanıtı silme/değiştirme denemesinde 403 Forbidden | Faz 9 (`ENTERPRISE_WORM_OBJECT_STORAGE.md`) |
| **PostgreSQL 5099 BLOB Yükü** | **0 bayt raw_output BLOB** | Ham kanıtların S3'e yönlendirilmesi; DB'de yalnızca metadata, SHA-256 ve S3 URI kalması | Faz 9 (`ENTERPRISE_WORM_OBJECT_STORAGE.md`) |
| **Veritabanı Port Uyumu** | **Kesinlikle 5099** | Kod, konfigürasyon, Docker ve runtime bağlantılarında 5099 dışı port bulunmaması | [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) & Faz 10 |
| **Görev Başına Ek Yük (Overhead)**| **< 15 ms (Runner Başlatma)**| In-memory runner'ın yüklenme ve işe başlama süresinin mikrosaniye profili | Faz 1 & Faz 7 CLI |

---

## 5. Mühendislik Çözüm Özeti

Bu kapsam belgesi, Rric00 platformunu geleneksel bir laboratuvar projesinden; yüksek güvenlik gerektiren kurumsal ortamlarda (Finans, Savunma, Kritik Altyapılar) adli standartlarda doğrulama icra edebilen, kanıt zinciri kriptografik olarak kilitli, hedef sistemlerde kesinlikle kalıntı ve yetim süreç bırakmayan, fail-closed güvenlik sınırlarına ve [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) dürüstlük prensiplerine tam sadakat gösteren modern bir **Evidence-Driven Security Validation Platform** olarak mühürlemektedir.

