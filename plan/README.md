# 🧭 Rric00 (Rico) — Architecture & Production-Readiness Master Blueprint

> **Platform:** Evidence-Driven Security Validation Platform (Kanıta Dayalı Güvenlik Doğrulama Platformu)  
> **Status:** Production-Readiness Refactor & Modular Architecture Specifications  
> **Branch:** `refactor/production-readiness`  
> **Compliance & Engineering Rules:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. Executive Summary & Paradigm Shift

Rric00 (Rico), geleneksel monolitik C tabanlı bir Ters Kabuk / C2 (Command & Control) PoC çerçevesinden, kurumsal standartlarda **"Evidence-Driven Security Validation Platform" (Kanıta Dayalı Güvenlik Doğrulama Platformu)** mimarisine dönüştürülmektedir.

### Mimari Dönüşüm Karşılaştırması

| Boyut | Eski Yapı (Legacy v1/v2) | Yeni Mimari (v3 Production-Ready) |
| :--- | :--- | :--- |
| **Rol & Amaç** | Ters kabuk yönetimi, C2 komut icrası | Kurumsal güvenlik kontrollerini (EDR, SIEM, WAF, DLP) test eden, kanıt üreten doğrulama platformu |
| **Control Plane** | C ile yazılmış monolitik TCP listener (`src/server/`) | **Go** tabanlı; modüler, yüksek eşzamanlılıklı (goroutines), FSM orkestratör, gRPC/REST API |
| **Agent / Probe** | Kalıcı (persistent) bağlantı bekleyen C istemcisi | **C Ephemeral Runner (HAL)**; in-memory/in-situ, sıfır harici bağımlılık, Linux (musl-static) ve Windows (Win32 Job Objects) desteği |
| **Eklenti Sistemi** | C koduna gömülü hardcoded komutlar | **YAML Manifest** (şema, yetki, MITRE ATT&CK) + **Python Execution** (kapsamlı doğrulama ve %100 geri alınabilir cleanup mantığı) |
| **Veri & Kanıt Depolama** | Bellek içi dizi / Doğrudan DB BLOB | **Ayrıştırılmış Hibrit Katman**: PostgreSQL 16+ (**Port: 5099** [ACID Durum & WORM Hash Zinciri]) + MinIO/S3 (**WORM Object Lock Compliance Mode** [Tamper-Proof Kanıt Kasası]) |
| **Kapsam Güvenliği** | Yok (bağlanan her makinede tam komut icrası) | **Fail-Closed Scope Gatekeeper**; yerel NIC arayüzü IP eşleme (`getifaddrs` / `GetAdaptersAddresses`), IP sabitleme (DNS Rebinding önleme), acil iptal listesi (CRL) |
| **Protokol & Kripto** | Özel paket (`0xGH`) + AES-CBC (Pre-shared key) | **Wire Protocol v3 E2EE**; Ephemeral X25519 el sıkışması, Ed25519 kanıt inkâr edilemezliği, ChaCha20-Poly1305 AEAD (20-baytlık ikili başlık AAD doğrulaması), RFC 6479 anti-replay |
| **Kalıntı Politikası** | Hedefte süreç ve soket açık kalır | **Zero-Residue Policy**; çekirdek düzeyinde bellek silme (`explicit_bzero` / `SecureZeroMemory`), sıfır disk izi, zorunlu idempotent cleanup |

---

## 2. Modüler Dokümantasyon İndeksi (`plan/`)

Aşağıda, sistemin tüm katmanlarını bilgisayar, ağ ve red team mühendisliği derinliğinde ele alan modüler dokümantasyon planı yer almaktadır:

```
plan/
├── README.md                              # Bu dosya: Master Mimari ve Dizin Haritası
│
├── [TEMEL MİMARİ VE PROTOKOL ŞARTNAMELERİ]
├── SCOPE.md                               # Kapsam Tanımı, Kabul Kriterleri ve Metrik Standartları
├── ARCHITECTURE.md                        # Genel Sistem Mimarisi, C4 Şemaları, Ağ Topolojisi
├── CONTROL_PLANE.md                       # Go Control Plane: Paket yapısı, FSM, Orchestrator, Job Queue, API
├── EPHEMERAL_RUNNER.md                    # C Ephemeral Runner: Sıfır bağımlılık, bellek güvenliği, yaşam döngüsü
├── PLUGIN_SPECIFICATION.md                # Eklenti Sözleşmesi: YAML Manifest Şeması + Python Execution SDK
├── WIRE_PROTOCOL.md                       # Wire Protocol v3: İkili çerçeve düzeni, el sıkışma, AEAD, anti-replay
├── THREAT_MODEL.md                        # Tehdit Modeli: STRIDE analizi, Scope Enforcement, Fail-closed prensipleri
├── STORAGE_AND_EVIDENCE.md                # PostgreSQL (Port 5099) Şeması, DDL, Kriptografik Kanıt Zinciri
├── TESTING_AND_VERIFICATION.md            # Çok Katmanlı Test Stratejisi: Birim, Entegrasyon, Valgrind/ASan, Fuzzing
├── DIRECTORY_STRUCTURE.md                 # Hedef Kod Tabanı Modüler Dizin ve Dosya Hiyerarşisi
│
├── [MODÜLER ÜRETİME GEÇİŞ ŞARTNAMELERİ (PRODUCTION-READINESS MODULES)]
├── ENTERPRISE_WORM_OBJECT_STORAGE.md     # WORM Nesne Depolama (MinIO/S3 Compliance) & DB BLOB Ayrıştırma
├── FAIL_CLOSED_SCOPE_SPECIFICATION.md    # Fail-Closed Kapsam Motoru, NIC IP Eşleşmesi ve Port 5099 Güvencesi
├── CROSS_PLATFORM_RUNNER_HAL.md          # Çapraz Platform Ephemeral Runner HAL (Linux musl & Windows Win32 Jobs)
├── MEMORY_SAFETY_AND_ASAN_PIPELINE.md    # Valgrind XML Eşik Kapısı, ASan/UBSan ve Makefile Sertleştirme
├── EXTENDED_MITRE_ATTACK_MATRIX.md       # Genişletilmiş Kurumsal MITRE ATT&CK Matrisi ve Geri Alınabilir Problar
├── END_TO_END_ENCRYPTION_AND_INTEGRITY.md # Uçtan Uca Şifreleme (E2EE), 20B AAD Bütünlüğü ve Ephemeral Attestation
│
├── [KURUMSAL ÜRETİME GEÇİŞ UYGULAMA VE YOL HARİTASI (FAZ 8 - FAZ 15.1)]
│   ├── PHASE8_IMPLEMENTATION_PLAN.md      # Faz 8 (Tamamlandı): Wire Protocol v3 E2EE, 20B AAD Mühürleme ve Kanıt Tasdik İmzası
│   ├── PHASE9_IMPLEMENTATION_PLAN.md      # Faz 9 (Tamamlandı): Kurumsal WORM Nesne Depolama & DB Decoupling (16 Commit / 8 Blok)
│   ├── PHASE10_IMPLEMENTATION_PLAN.md     # Faz 10 (Tamamlandı): İki Aşamalı Fail-Closed Kapsam & NIC Bind (18 Commit / 9 Blok)
│   ├── PHASE11_IMPLEMENTATION_PLAN.md     # Faz 11 (Tamamlandı): Çapraz Platform Runner HAL (Linux musl & Windows Jobs) (18 Commit / 9 Blok)
│   ├── PHASE12_IMPLEMENTATION_PLAN.md     # Faz 12 (Tamamlandı): Bellek Güvenliği, Valgrind XML Eşik Kapısı, ASan CI, Fuzzing & Lint (24 Commit / 12 Blok)
│   ├── phase13_implementation_plan.md     # Faz 13 (Tamamlandı): Genişletilmiş Kurumsal ATT&CK Matrisi, İki Katmanlı Cleanup & Duman Kabul Testi (28 Commit / 14 Blok)
│   ├── PHASE14_IMPLEMENTATION_PLAN.md     # Faz 14 (Tamamlandı): 50 yeni doğrulama probu, 69 eklentilik katalog ve 138 koşum (64 Commit / 32 Blok)
│   ├── phase15_implementation_plan.md     # Faz 15 (Tamamlandı): 69 eklentilik katalog için AI skill ve güvenlik bekçisi mimarisi (28 Commit / 14 Blok)
│   ├── phase15_1_rl_agent_architecture.md # Faz 15.1 (Tamamlandı): Çok Adımlı POMDP Doğrulama, MaskablePPO & Benchmark Harness (24 Commit / 12 Blok)
│   └── PHASE15_1_ACCEPTANCE_REPORT.md     # Faz 15.1 (Kabul Raporu): 3 Modelli Karşılaştırmalı Değerlendirme ve Sürüm Kabul Raporu
│
└── [TAMAMLANAN FAZ PLANLARI (HISTORICAL PHASE ROADMAPS)]
    ├── PHASE3_IMPLEMENTATION_PLAN.md      # Faz 3: Wire Protocol v3 Eşit Görev Dağılımı ve Mühendislik Planı
    ├── PHASE4_IMPLEMENTATION_PLAN.md      # Faz 4: Orkestrasyon, Kapsam ve FSM Eşit Görev Dağılım Planı
    ├── PHASE5_IMPLEMENTATION_PLAN.md      # Faz 5: YAML + Python Eklenti Motoru ve MITRE ATT&CK Planı
    ├── PHASE6_IMPLEMENTATION_PLAN.md      # Faz 6: Üretim Seviyesi Doğrulama ve CI/CD Sertleştirme Planı
    └── PHASE7_IMPLEMENTATION_PLAN.md      # Faz 7: Mimari Ayrım (v2/v3), Birleşik DevEx (CLI) ve Fiziksel Üretim Entegrasyonu
```

---

### Modüler Üretime Geçiş Belgeleri (Production-Readiness Modules)

1. 🔒 [**`plan/ENTERPRISE_WORM_OBJECT_STORAGE.md`**](file:///home/mehmet/Rric00/plan/ENTERPRISE_WORM_OBJECT_STORAGE.md):
   - PostgreSQL (Port 5099) üzerindeki `raw_output TEXT` BLOB yükünün kaldırılarak WAL amplifikasyonunun ve TOAST şişmesinin önlenmesi.
   - S3/MinIO Object Lock `COMPLIANCE` modu ile SEC 17a-4 uyumlu adli kanıt kasası.
   - Go `io.Pipe` ve streaming multipart upload ile sıfır kopyalamalı (zero-copy) kanıt işleme hattı.
2. 🛡️ [**`plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md`**](file:///home/mehmet/Rric00/plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md):
   - Runner tarafında `target_ip` adresinin yerel makine arayüzleri ile (`getifaddrs` / `GetAdaptersAddresses`) zorunlu eşleştirilmesi.
   - Token'da IP sabitleme (IP pinning) ile DNS Rebinding saldırı vektörlerinin yok edilmesi.
   - Control Plane bağlantı sanitizer'ı ile [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) kuralı olan PostgreSQL **Port 5099** mutlak güvencesi.
   - Acil durum kapsam iptal listesi (CRL / SRL) protokolü.
3. ⚡ [**`plan/CROSS_PLATFORM_RUNNER_HAL.md`**](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md):
   - Linux (`fork/execve/memfd_create/prctl`) ve Windows (`CreateProcessA`, Win32 Job Objects) donanım/işletim sistemi soyutlama katmanı (HAL).
   - Windows üzerinde `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` ile yetim süreç kalmasının fiziksel olarak engellenmesi.
   - `SecureZeroMemory` ve `explicit_bzero` ile garantili bellek temizliği.
   - Linux musl-static ve Windows `/MT` ile sıfır harici bağımlılık garantisi.
4. 🧪 [**`plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md`**](file:///home/mehmet/Rric00/plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md):
   - `runner/Makefile` içerisindeki sessiz yedeklemelerin (silent fallback) kaldırılarak katı hata moduna (`fail-fast`) geçilmesi.
   - Valgrind XML raporlarını ayrıştıran ve sıfır bayt sızıntı eşiği dayatan otomatik CI bekçisi (`valgrind_threshold_gate.py`).
   - GitHub Actions üzerinde Linux GCC ASan/UBSan ve Windows MSVC AddressSanitizer boru hattı.
5. 🎯 [**`plan/EXTENDED_MITRE_ATTACK_MATRIX.md`**](file:///home/mehmet/Rric00/plan/EXTENDED_MITRE_ATTACK_MATRIX.md):
   - Credential Access (T1003.001 LSASS bellek erişim denetimi [diske döküm kesinlikle yok], T1003.008, T1555.003).
   - Lateral Movement (T1021.001 RDP, T1021.002 SMB Admin Shares, T1021.004 SSH).
   - Persistence (T1543.002 Systemd, T1547.001 Registry Run Keys, T1053.005 Scheduled Tasks).
   - Command and Control / Exfiltration (T1071.004 DNS Tünelleme telemetri probu, T1048 ICMP sızıntı probu).
   - %100 geri alınabilirlik (rollback) ve iki katmanlı cleanup garantisi.
6. 🔐 [**`plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md`**](file:///home/mehmet/Rric00/plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md):
   - ChaCha20-Poly1305 AEAD şifrelemesinde 20 baytlık ikili başlığın (Header) AAD olarak doğrulanması (Header Bit-Flipping ve Frame Type sahteciliği açığının kapatılması).
   - Karşılıklı X25519 ECDH el sıkışması ve HKDF-SHA256 ile bağımsız C2S / S2C yön anahtarları türetimi.
   - Deterministik 96-bit RFC 8439 nonce düzeni ile nonce-reuse zafiyetinin imkansız kılınması.
   - Runner geçici Ed25519 anahtar çifti ile kanıt inkâr edilemezliği (attestation) imzası.
   - RFC 6479 64-bit kayar pencereli anti-replay savunması.

---

## 3. Sistem Bileşenlerinin Yüksek Düzey Etkileşim Şeması

```mermaid
flowchart TB
    subgraph ManagementTier ["1. Operasyon & Kontrol Katmanı"]
        Operator["🧑‍💻 Güvenlik Mühendisi / Denetçi"]
        CLI_UI["Rico CLI & REST Konsolu"]
        Operator --> CLI_UI
    end

    subgraph ControlPlaneTier ["2. Go Control Plane (Merkezi Orkestratör)"]
        APIGateway["API Gateway (REST & gRPC / Auth)"]
        ScopeEngine["Scope Gatekeeper (Fail-Closed & CRL)"]
        JobQueue["Priority Job Queue & Rate Limiter"]
        FSM["Validation State Machine"]
        StreamingIngest["Streaming Evidence Ingester (Zero-Copy)"]
        LedgerChainer["Audit Ledger Chainer (SHA-256)"]

        CLI_UI --> APIGateway
        APIGateway --> ScopeEngine
        ScopeEngine -->|"Onaylı ve İmzalı Görevler"| JobQueue
        JobQueue --> FSM
    end

    subgraph DataStoreTier ["3. Ayrıştırılmış Veri ve Kanıt Katmanı"]
        PostgresDB[("🗄️ PostgreSQL 16+ (Port: 5099)<br/>ACID Durum, Kapsam, Kampanyalar,<br/>WORM Referansları & Audit Ledger")]
        WORMVault[("🔒 MinIO / S3 WORM Vault<br/>S3 Object Lock (Compliance Mode)<br/>Ham Kanıtlar: pcap, stdout, loglar")]

        FSM <-->|"State Okuma/Yazma"| PostgresDB
        StreamingIngest ==>|"Zero-Copy Streaming Multipart"| WORMVault
        StreamingIngest -->|"Digest & Key Referansı"| LedgerChainer
        LedgerChainer -->|"WORM Blok Kaydı"| PostgresDB
    end

    subgraph ExecutionTier ["4. Hedef Ortam & Doğrulama (Target Host)"]
        RunnerHAL["C Ephemeral Runner (HAL)<br/>Linux musl / Windows Win32 Jobs"]
        NICVerify["Yerel NIC IP Doğrulayıcı<br/>(getifaddrs / GetAdaptersAddresses)"]
        PluginRuntime["Python Plugin Engine (Sandbox SDK)"]
        Defenses["🛡️ Kurumsal Savunmalar<br/>(EDR / SIEM / Firewall)"]

        RunnerHAL --> NICVerify
        NICVerify -->|"Kapsam Onayı"| PluginRuntime
        PluginRuntime -->|"Geri Alınabilir Atomik Teknik"| Defenses
    end

    FSM ==>|"Wire Protocol v3 E2EE (X25519 + ChaCha20/20B AAD)"| RunnerHAL
    PluginRuntime -->|"Toplanan Kanıt Çıktıları"| RunnerHAL
    RunnerHAL ==>|"Ed25519 İmzalı Kanıt Akışı"| StreamingIngest
```

---

## 4. Mühendislik ve Benchmark Dürüstlük Taahhüdü

Bu mimari şartnameler ve kod tabanına uygulanacak tüm geliştirmeler, kök dizinde bulunan [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) ilkelerine %100 riayet eder:
1. **Prod-Grade İddiası Şartı:** Tüm bileşenler uçtan uca ağ testlerinden, Linux netns izole ortamlarından, Valgrind XML sıfır kaçak eşik kapılarından ve fuzzing testlerinden sıfır hata ile geçmeden asla "production-grade" ilan edilmeyecektir.
2. **PostgreSQL 5099:** Tüm Docker, servis, migrasyon ve bağlantı havuzu konfigürasyonlarında veritabanı portu istisnasız `5099` olarak doğrulanacaktır.
3. **Zararsızlık ve Kalıntısızlık:** Kurumsal ortamlarda çalıştırılan hiçbir doğrulama testi arkasında yetim süreç, servis veya kayıt defteri kalıntısı bırakamaz; başarısız testler dahi zorunlu geri alma (cleanup) protokolüne tabidir.
