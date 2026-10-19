# 🚀 Rric00 (Rico) — Faz 8: Kurumsal Üretime Geçiş, E2EE AAD Bütünlüğü, WORM Nesne Depolama, Çapraz Platform HAL, Bellek Güvenliği Kapıları ve Genişletilmiş ATT&CK Matrisi

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (24 Atomik Commit / 12 Blok / %50 - %50)

> **Tarih:** 2026-10-19  
> **Branch:** `feature/phase8-enterprise-readiness` (veya `refactor/production-readiness`)  
> **Aşama:** Faz 8 — Wire Protocol v3 E2EE AAD Çerçeve Bütünlüğü & Ephemeral Ed25519 Kanıt İmzalaması, S3/MinIO WORM Nesne Depolama & PostgreSQL BLOB Ayrıştırması, İki Aşamalı Fail-Closed Kapsam & Yerel NIC IP Doğrulaması, Çapraz Platform C Ephemeral Runner HAL (Linux musl & Windows Win32 Job Objects), Sertleştirilmiş Bellek Güvenliği (Valgrind XML Eşik Kapısı & ASan CI/CD) ve Genişletilmiş Kurumsal MITRE ATT&CK Doğrulama Süiti  
> **Geliştirici Ekip:**  
>
> - **Geliştirici 1 (0x4nyroot):** 1. ile 12. commit arası (Wire Protocol v3 AAD Go CP Uygulaması, Ephemeral Ed25519 İmza Doğrulama, MinIO/S3 S3-Compatible WORM İstemcisi, 006 DB Göçü & BLOB Ayrıştırma, Fail-Closed IP Sabitleme & DNS Rebinding Engelleme, Scope İptal Listesi [CRL], C11 Runner HAL Başlık İskeleti, Linux HAL İmplementasyonu [memfd/getifaddrs], Sertleştirilmiş Makefile [fail-fast], Valgrind XML Eşik Doğrulama Kapısı [`valgrind_threshold_gate.py`], T1003.001 LSASS Erişim Denetimi [Diske döküm yok], T1003.008 & T1555.003 Credential Access Probları)  
> - **Geliştirici 2 (Mehmet8-Dev):** 13. ile 24. commit arası (C Runner AAD Çözümleme & MAC Doğrulaması, Runner Ephemeral Ed25519 İmza Motoru, Zero-Copy `io.Pipe` Streaming Kanıt Aktarımı, Canlı MinIO S3 Object Lock Compliance Entegrasyon Testi, Runner NIC IP Eşleme Motoru [`runner_verify_local_interface_ip`], Host Uyuşmazlığı & Zaman Sapması [Clock Drift] Testleri, Windows HAL Win32 Job Objects [`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`], Windows Yetim Süreç ve Çöküş İzolasyon Testleri, GitHub Actions Katı Valgrind & Çapraz Platform CI/CD Matrisi, Birleşik CLI `rico evidence inspect` & `rico scope verify` Araçları, Genişletilmiş MITRE Probları [T1021 RDP/SMB, T1543, T1547, T1071, T1048], Faz 8 Uçtan Uca Fiziksel Kabul Duman Testi [`phase8_acceptance_smoke_test.sh`])  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Meşru Operasyonel Kaybı Başarı Göstermeme, Mühendislik Dürüstlüğü)  
> **Referans Şartnameler:**  
> - [`plan/README.md`](file:///home/mehmet/Rric00/plan/README.md)  
> - [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md)  
> - [`plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md`](file:///home/mehmet/Rric00/plan/END_TO_END_ENCRYPTION_AND_INTEGRITY.md)  
> - [`plan/ENTERPRISE_WORM_OBJECT_STORAGE.md`](file:///home/mehmet/Rric00/plan/ENTERPRISE_WORM_OBJECT_STORAGE.md)  
> - [`plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/FAIL_CLOSED_SCOPE_SPECIFICATION.md)  
> - [`plan/CROSS_PLATFORM_RUNNER_HAL.md`](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md)  
> - [`plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md`](file:///home/mehmet/Rric00/plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md)  
> - [`plan/EXTENDED_MITRE_ATTACK_MATRIX.md`](file:///home/mehmet/Rric00/plan/EXTENDED_MITRE_ATTACK_MATRIX.md)  
> - [`plan/ARCHITECTURE.md`](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md)  
> - [`plan/CONTROL_PLANE.md`](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md)  
> - [`plan/EPHEMERAL_RUNNER.md`](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md)  
> - [`plan/WIRE_PROTOCOL.md`](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md)  
> - [`plan/STORAGE_AND_EVIDENCE.md`](file:///home/mehmet/Rric00/plan/STORAGE_AND_EVIDENCE.md)

---

## 1. Faz 8 Kapsamının Gerekçesi ve Mimari Zorunluluklar

Faz 1 ile Faz 7 arasında Rric00 platformunun v2 legacy kod tabanı izole edilmiş, PostgreSQL 5099 `CHAR(64)` blank-padding hatası çözülmüş, birleşik `cmd/rico` Go CLI aracı ve zero-db local dev modu hayata geçirilmiştir. Ancak sistemin gerçek kurumsal üretim ortamlarında (Active Directory, kurumsal ağlar, finansal/kamusal regülasyonlar) güvenilir bir **Kanıta Dayalı Güvenlik Doğrulama Platformu** olarak çalışabilmesi için 6 kritik mimari darboğazın giderilmesi zorunludur:

1. **Wire Protocol v3 AAD Boşluğu ve Başlık Manipülasyon Riski:**
   - Mevcut kodda (`runner/src/session.c#L426` ve `control-plane/pkg/protocol/events.go#L140`), ChaCha20-Poly1305 AEAD fonksiyonlarına ek kimlik doğrulama verisi (`aad`) `NULL` / `nil` olarak geçilmektedir.
   - Bu durum, ağdaki yetkisiz bir aktörün 20 baytlık ikili başlığı (Header) manipüle ederek çerçeve tipini (`FrameType`) veya akış kimliğini (`StreamID`) değiştirmesine olanak tanır. Başlık verisi MAC etiketine dahil edilmediği için Poly1305 bu manipülasyonu yakalayamaz. 20 baytlık başlık zorunlu AAD yapılmalı ve her kanıt nesnesi geçici Ed25519 ile imzalanmalıdır.
2. **PostgreSQL 5099 Üzerindeki Yıkıcı BLOB Yükü:**
   - Çoklu megabaytlık kanıtlar (`stdout`, `stderr`, `pcap`, bellek haritaları) doğrudan veritabanındaki `evidence_artifacts.raw_output TEXT` sütununa yazılmaktadır.
   - Bu durum PostgreSQL üzerinde ciddi WAL amplifikasyonuna (2x-3x disk yazma), TOAST şişmesine ve `shared_buffers` kirlenmesine sebep olmaktadır. Ayrıca veritabanı yöneticisi SQL ile kanıtı değiştirebilir. Ham kanıtlar S3/MinIO Object Lock `COMPLIANCE` modundaki WORM kasasına taşınmalı; PostgreSQL 5099'da yalnızca metadata ve SHA-256 zinciri tutulmalıdır.
3. **Hedef Yerel Ağ Arayüzü (NIC IP) Doğrulama Boşluğu:**
   - Runner, kapsam token'ı içerisindeki `target_ip` adresinin imzasını doğrulamakta ancak bu IP'nin üzerinde çalıştığı makinenin yerel ağ arayüzlerinden birine (NIC) ait olup olmadığını denetlememektedir.
   - Yanlışlıkla başka bir sunucuda çalıştırılan token yetkisiz icraya sebep olabilir. Runner, `getifaddrs` / `GetAdaptersAddresses` ile yerel IP'leri tarayarak hedef IP eşleşmiyorsa derhal fail-closed olarak sonlanmalıdır (`RICO_SCOPE_ERR_HOST_MISMATCH`).
4. **POSIX/Linux Kilitlenmesi ve Windows Yetim Süreç Tehlikesi:**
   - Mevcut Runner yalnızca Linux sistem çağrılarına (`fork`, `execve`, `memfd_create`) bağımlıdır.
   - Windows üzerinde güvenli doğrulama için ANSI C11 Donanım Soyutlama Katmanı (HAL) kurulmalı ve alt süreçlerin askıda kalmasını önlemek için Windows NT Kernel **Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)** zorunlu kılınmalıdır.
5. **Makefile Sessiz Yedekleme (Silent Fallback) Zafiyeti:**
   - `runner/Makefile` içinde `valgrind` bulunamadığında kural sessizce ASan'a düşmektedir. Bu durum sahte güvenlik hissi yaratır ve [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) kurallarını çiğner.
   - Derleme süreci fail-fast olmalı, Valgrind XML çıktıları otomatik Python kapısı (`valgrind_threshold_gate.py`) ile 0-byte sızıntı garantisine bağlanmalıdır.
6. **Dar Kapsamlı ATT&CK Matrisi ve Yüksek Etkili Teknik İhtiyacı:**
   - Mevcut eklentiler temel keşif ve yürütme ile sınırlıdır. Kurumsal EDR/SIEM denetimi için LSASS bellek erişim kontrolü (`T1003.001` — diske döküm kesinlikle yok), `/etc/shadow` denetimi (`T1003.008`), RDP TCP el sıkışma probu (`T1021.001`), DNS tünelleme ve ICMP sızıntı probları eklenmelidir. Tüm teknikler %100 geri alınabilir temizlik içermelidir.

---

## 2. Hedef Mimari ve Birleşik Çalışma Akışı

```mermaid
flowchart TB
    subgraph OperatorLayer ["1. Operatör & Kontrol Arayüzü"]
        CLI["Birleşik Go CLI: bin/rico<br/>(rico server, rico runner, rico test run, rico evidence inspect)"]
    end

    subgraph ControlPlaneLayer ["2. Go Control Plane (Merkezi Orkestratör)"]
        TCPHandler["Wire Protocol v3 Alıcı<br/>(X25519 ECDH + ChaCha20/20B AAD)"]
        ScopeGate["Fail-Closed Scope Gatekeeper<br/>(IP Sabitleme, Anti-Rebinding, CRL, Port 5099)"]
        StreamEngine["Streaming Evidence Ingester<br/>(io.Pipe & In-Flight SHA-256)"]
        AttestationVerifier["Ed25519 Attestation Doğrulayıcı"]
        LedgerService["WORM Audit Ledger Motoru<br/>(SHA-256 Hash Chain)"]
    end

    subgraph DataStorageLayer ["3. Ayrıştırılmış Veri ve Kanıt Katmanı"]
        PostgresDB[("🗄️ PostgreSQL 16+ (Port: 5099)<br/>• Kampanyalar & Kapsamlar<br/>• FSM Doğrulama Durumları<br/>• Kanıt Metadata & S3 ETag/Key<br/>• audit_ledger (ACID Zincir)")]
        WORMVault[("🔒 MinIO / AWS S3 WORM Vault<br/>• Object Lock (COMPLIANCE Modu)<br/>• Legal Hold Desteği<br/>• Ham pcap, stdout, loglar")]
    end

    subgraph ExecutionLayer ["4. Hedef Sistem & Çapraz Platform Ephemeral Runner (HAL)"]
        RunnerCore["Saf C11 Ephemeral Runner"]
        subgraph HAL ["Donanım Soyutlama Katmanı (HAL)"]
            LinuxHAL["Linux HAL: memfd_create / explicit_bzero / getifaddrs"]
            WinHAL["Windows HAL: Win32 Job Objects / Winsock2 / SecureZeroMemory"]
        end
        NICCheck{"Yerel NIC IP<br/>Eşleşmesi"}
        PluginRunner["Python Sandbox SDK<br/>(Genişletilmiş ATT&CK Probları)"]
        TargetDefenses["Kurumsal Savunmalar<br/>(EDR / SIEM / NDR)"]
    end

    CLI --> TCPHandler
    TCPHandler <-->|"Wire Protocol v3 (20B AAD Bütünlüğü)"| RunnerCore
    RunnerCore --> HAL
    HAL --> NICCheck
    NICCheck -- "Eşleşme Sağlandı" --> PluginRunner
    NICCheck -- "Uyuşmazlık" --> AbortExit["🛑 RICO_SCOPE_ERR_HOST_MISMATCH (Anında Çıkış)"]
    PluginRunner --> TargetDefenses
    PluginRunner -->|"Geri Alınabilir Kanıt"| RunnerCore
    RunnerCore ==>|"Ed25519 İmzalı Akış"| StreamEngine
    StreamEngine --> AttestationVerifier
    StreamEngine ==>|"Zero-Copy S3 Multipart Upload"| WORMVault
    StreamEngine -->|"Metadata & Digest"| LedgerService
    LedgerService -->|"WORM Blok Kaydı"| PostgresDB
    ScopeGate -->|"Port 5099 Güvencesi"| PostgresDB
```

---

## 3. Mühendisler Arası Eşit Görev Dağılım Matrisi (24 Commit / 12 Blok / %50 - %50)

| 0x4nyroot (1. - 12. commitler) | Mehmet8-Dev (13. - 24. commitler) |
| :--- | :--- |
| **1.** `feat(protocol/aad): implement 20-byte binary header AAD construction and Poly1305 verification in Go Control Plane` | **13.** `feat(runner/crypto): implement 20-byte binary header AAD decryption and verification in C Runner session` |
| **2.** `feat(control-plane/attestation): integrate ephemeral Ed25519 signature verification for incoming evidence frames` | **14.** `feat(runner/attestation): generate per-session ephemeral Ed25519 keypair and sign evidence chunks` |
| **3.** `feat(store/worm): implement MinIO/S3 WORM object storage client with Object Lock Compliance mode` | **15.** `feat(control-plane/streaming): implement zero-copy io.Pipe evidence ingestion with in-flight SHA-256 calculation` |
| **4.** `refactor(store/migrations): add 006_worm_object_storage schema migration and decouple raw_output BLOB` | **16.** `test(store/worm-integration): implement live MinIO S3 Object Lock compliance retention integration tests` |
| **5.** `feat(control-plane/scope): enhance Scope Gatekeeper with strict IP pinning, anti-DNS rebinding and port 5099 sanitizer` | **17.** `feat(runner/scope): implement runner_verify_local_interface_ip host gatekeeper using HAL` |
| **6.** `feat(control-plane/crl): implement in-memory and SQL-backed Scope Token Revocation List (CRL / SRL)` | **18.** `test(scope/dual-gate): implement end-to-end negative host spoofing and clock drift test harness` |
| **7.** `feat(runner/hal): scaffold C11 Hardware Abstraction Layer headers and interfaces` | **19.** `feat(runner/hal-windows): implement Windows HAL backend with Win32 Job Objects process containment` |
| **8.** `feat(runner/hal-linux): implement Linux POSIX HAL backend with memfd_create and explicit_bzero` | **20.** `test(runner/win32-jobs): implement crash and orphan process containment test harness on Windows` |
| **9.** `refactor(build/makefile): eliminate silent fallbacks in runner/Makefile and enforce fail-fast memory rules` | **21.** `ci(pipeline): integrate strict Valgrind XML gate, ASan/UBSan and PostgreSQL 5099 matrix into GitHub Actions` |
| **10.** `feat(scripts/valgrind): implement automated Valgrind XML threshold verification gate` | **22.** `feat(cli/inspect): add 'rico evidence inspect' and 'rico scope verify' subcommands to unified CLI` |
| **11.** `feat(plugins/credential-access): implement T1003.001 LSASS Memory Handle Audit without disk dumping` | **23.** `feat(plugins/extended): implement Lateral Movement (T1021), Persistence (T1543/T1547/T1053) and C2/Exfiltration (T1071/T1048) probes` |
| **12.** `feat(plugins/credential-access): implement T1003.008 /etc/shadow read audit and T1555.003 Web Vault audit` | **24.** `test(smoke): implement Phase 8 physical acceptance smoke test script and sign off enterprise readiness` |

---

## 4. 24 Atomik Commit Ayrıntılı Mühendislik Şartnamesi

### [BLOK 1] Wire Protocol v3 E2EE AAD Çerçeve Bütünlüğü & Go Control Plane Doğrulayıcısı

#### Commit 1: `feat(protocol/aad): implement 20-byte binary header AAD construction and Poly1305 verification in Go Control Plane` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/pkg/protocol/events.go`
  - `control-plane/pkg/protocol/crypto.go`
  - `control-plane/pkg/protocol/frame.go`
  - `control-plane/pkg/protocol/crypto_test.go`
- **Mühendislik Sorumluluğu:**
  - `ConstructHeaderAAD` fonksiyonunu eklemek: Magic (4B), Version (1B), FrameType (1B), Flags (1B), Reserved (1B), StreamID (2B), Padding (2B), SequenceNumber (4B), PayloadLength (4B) alanlarını 20 baytlık big-endian bayt dizisi olarak serileştirmek.
  - `EncryptPayload` ve `DecryptPayload` fonksiyonlarındaki `nil` AAD kullanımını kaldırarak 20 baytlık AAD tamponunu zorunlu kılmak.
  - `crypto_test.go` içine test eklemek: 20 baytlık başlıkta 1 bit değiştirildiğinde (`bit-flipping`) Poly1305 MAC doğrulamasının `ErrMacMismatch` ile başarısız olduğunu kanıtlamak.
- **Doğrulama:** `go test -v -race ./control-plane/pkg/protocol/...` sıfır hata ile geçmelidir.

#### Commit 2: `feat(control-plane/attestation): integrate ephemeral Ed25519 signature verification for incoming evidence frames` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/evidence/attestation.go`
  - `control-plane/internal/evidence/attestation_test.go`
  - `control-plane/pkg/protocol/events.go`
- **Mühendislik Sorumluluğu:**
  - `FRAME_EVIDENCE_STREAM` çerçeveleri içerisindeki 64 baytlık geçici Ed25519 imzasını ve 32 baytlık geçici açık anahtarı ayrıştıran `VerifyEvidenceAttestation` servisini geliştirmek.
  - İmzalanan verinin deterministik yapısını doğrulamak: `SHA256(artifact_sha || stream_id || sequence_number || task_id)`.
  - Geçersiz imza veya değiştirilmiş yük tespit edildiğinde görevi `EVIDENCE_TAMPERED` durumuna alıp deftere alarm kaydetmek.
- **Doğrulama:** `go test -v -race ./control-plane/internal/evidence/...`

---

### [BLOK 2] Kurumsal WORM Nesne Depolama Mimarisi & PostgreSQL BLOB Ayrıştırması

#### Commit 3: `feat(store/worm): implement MinIO/S3 WORM object storage client with Object Lock Compliance mode` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/store/worm/client.go`
  - `control-plane/internal/store/worm/config.go`
  - `control-plane/internal/store/worm/client_test.go`
- **Mühendislik Sorumluluğu:**
  - AWS SDK Go v2 kullanarak S3/MinIO uyumlu `WORMObjectStorage` istemcisini geliştirmek.
  - `PutEvidenceObject` metodunda S3 Object Lock başlıklarını eklemek:
    - `x-amz-object-lock-mode: COMPLIANCE`
    - `x-amz-object-lock-retain-until-date: <timestamp>` (ör. `now + 90 days`)
    - `x-amz-object-lock-legal-hold: ON`
  - Test ortamları veya S3 erişimi olmayan durumlar için `worm.Config` üzerinden in-memory dev mock desteği sağlamak.
- **Doğrulama:** `go test -v -race ./control-plane/internal/store/worm/...`

#### Commit 4: `refactor(store/migrations): add 006_worm_object_storage schema migration and decouple raw_output BLOB` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `deployments/migrations/006_worm_object_storage.up.sql`
  - `deployments/migrations/006_worm_object_storage.down.sql`
  - `control-plane/internal/store/repository/evidence_artifact.go`
  - `control-plane/internal/store/models.go`
- **Mühendislik Sorumluluğu:**
  - `evidence_artifacts` tablosuna şu sütunları ekleyen SQL göçünü yazmak:
    - `storage_backend VARCHAR(16) NOT NULL DEFAULT 's3'`
    - `s3_bucket VARCHAR(64)`
    - `s3_key VARCHAR(256)`
    - `s3_etag VARCHAR(64)`
    - `object_lock_retain_until TIMESTAMPTZ`
  - `raw_output TEXT` sütununu geriye dönük uyumluluk için `NULL` kabul edecek şekilde güncellemek; 64 KB'tan büyük kanıtların kesinlikle S3'e yazılmasını ve DB'de yalnızca S3 URI ve SHA-256'nın tutulmasını sağlamak.
  - Tüm SQL scriptlerinde ve testlerde PostgreSQL portunun kesinlikle `5099` olduğunu doğrulamak ([`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)).
- **Doğrulama:** `rico db migrate` testi ve şema incelemesi.

---

### [BLOK 3] İki Aşamalı Fail-Closed Kapsam Motoru & IP Sabitleme (Control Plane)

#### Commit 5: `feat(control-plane/scope): enhance Scope Gatekeeper with strict IP pinning, anti-DNS rebinding and port 5099 sanitizer` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/scope/gatekeeper.go`
  - `control-plane/internal/scope/sanitizer.go`
  - `control-plane/internal/scope/gatekeeper_test.go`
- **Mühendislik Sorumluluğu:**
  - Token üretiminde literal IP zorunluluğu getirmek: Alan adları (hostname) kesinlikle reddedilmeli; DNS Rebinding riskine karşı literal IPv4 veya IPv6 zorunlu tutulmalıdır.
  - Zaman penceresi sapma koruması (Clock Drift Guard): Sistem saati ile token zamanı arasında azami 60 saniye sapmaya izin vermek (`|t_sys - t_tok| <= 60s`).
  - Veritabanı port kontrolcüsü (`SanitizeDatabasePort`): Bağlantı dizesinde port eksik veya `5099` harici bir değer (özellikle varsayılan 5432) ise `PANIC` vererek sunucunun ayağa kalkmasını engellemek ([`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)).
- **Doğrulama:** `go test -v -race ./control-plane/internal/scope/...`

#### Commit 6: `feat(control-plane/crl): implement in-memory and SQL-backed Scope Token Revocation List (CRL / SRL)` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/scope/revocation.go`
  - `control-plane/internal/scope/revocation_test.go`
  - `deployments/migrations/007_scope_revocation.up.sql`
  - `deployments/migrations/007_scope_revocation.down.sql`
- **Mühendislik Sorumluluğu:**
  - Acil durum kapsam iptal listesini (Certificate/Scope Revocation List) kodlamak.
  - İptal edilen token'lar için bellek içi hızlı Roaring Bitmap / hash-set araması (`IsRevoked(tokenID uint64) bool`).
  - PostgreSQL 5099 tabanlı `scope_revocations` tablosunu oluşturan 007 numaralı göç dosyasını hazırlamak.
- **Doğrulama:** İptal edilen bir token ile görev başlatma denemesinde `RICO_SCOPE_ERR_REVOKED` hatasının döndüğünü birim testle doğrulamak.

---

### [BLOK 4] Çapraz Platform Ephemeral C Runner HAL İskeleti & Linux İmplementasyonu

#### Commit 7: `feat(runner/hal): scaffold C11 Hardware Abstraction Layer headers and interfaces` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `runner/include/hal/rico_hal.h`
  - `runner/include/hal/rico_hal_process.h`
  - `runner/include/hal/rico_hal_net.h`
  - `runner/include/hal/rico_hal_memory.h`
  - `runner/include/hal/rico_hal_time.h`
  - `runner/include/hal/rico_hal_interface.h`
- **Mühendislik Sorumluluğu:**
  - ANSI C11 standardında, işletim sistemi bağımsız HAL fonksiyon prototiplerini ve veri yapılarını oluşturmak:
    - Süreç Yönetimi: `hal_process_spawn`, `hal_process_wait`, `hal_process_terminate`.
    - Ağ Arayüzleri: `hal_interface_get_local_ips`, `hal_interface_free_ips`.
    - Soket I/O: `hal_net_socket_create`, `hal_net_connect`, `hal_net_set_nonblocking`, `hal_net_close`.
    - Bellek: `hal_memory_secure_zero` (`explicit_bzero` / `SecureZeroMemory` köprüsü).
    - Zaman: `hal_time_monotonic_ns`.
- **Doğrulama:** Header sözdizimi ve pedantik C11 derleme kontrolü.

#### Commit 8: `feat(runner/hal-linux): implement Linux POSIX HAL backend with memfd_create and explicit_bzero` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `runner/src/hal/linux/hal_linux_process.c`
  - `runner/src/hal/linux/hal_linux_net.c`
  - `runner/src/hal/linux/hal_linux_memory.c`
  - `runner/src/hal/linux/hal_linux_time.c`
  - `runner/src/hal/linux/hal_linux_interface.c`
  - `runner/Makefile`
- **Mühendislik Sorumluluğu:**
  - Linux POSIX sistem çağrılarını HAL fonksiyonlarına bağlamak.
  - `hal_linux_interface.c` içinde `getifaddrs` ve `inet_ntop` kullanarak yerel IPv4/IPv6 adreslerini listeleyen motoru yazmak.
  - `hal_linux_process.c` içinde `memfd_create` + `fexecve` (veya `fork/execve`) ve `prctl(PR_SET_PDEATHSIG, SIGKILL)` izolasyonunu sağlamak.
  - `hal_linux_memory.c` içinde `explicit_bzero` ile bellek sıfırlamayı garanti altına almak.
- **Doğrulama:** `make -C runner test` ile Linux HAL testlerinin koşulması.

---

### [BLOK 5] Bellek Güvenliği: Sertleştirilmiş Makefile & Valgrind XML Eşik Kapısı

#### Commit 9: `refactor(build/makefile): eliminate silent fallbacks in runner/Makefile and enforce fail-fast memory rules` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `runner/Makefile`
  - `Makefile` (kök)
- **Mühendislik Sorumluluğu:**
  - `runner/Makefile` içerisindeki sessiz ASan geri düşüşünü (silent fallback) kaldırmak.
  - `valgrind_strict` kuralını eklemek: `which valgrind` başarısız olursa derhal `exit 1` ile durmalı ve sahte başarı üretmemelidir.
  - `test_asan_strict` kuralını eklemek: `-fsanitize=address,undefined -fno-omit-frame-pointer` ve `halt_on_error=1` bayraklarını zorunlu kılmak.
  - Kök `Makefile` içerisindeki `make test` hedefini bu sertleştirilmiş kurallarla güncellemek.
- **Doğrulama:** `make -C runner valgrind_strict` ve `make -C runner test_asan_strict`.

#### Commit 10: `feat(scripts/valgrind): implement automated Valgrind XML threshold verification gate` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `scripts/valgrind_threshold_gate.py`
  - `scripts/valgrind_threshold_gate_test.py`
- **Mühendislik Sorumluluğu:**
  - Valgrind `--xml=yes --xml-file=...` raporlarını ayrıştıran Python eşik kapısını yazmak:
    - `<definitelylost>0</definitelylost>` zorunluluğu (1 bayt bile varsa exit 1).
    - `<indirectlylost>0</indirectlylost>` zorunluluğu.
    - `<uninit_reads>0</uninit_reads>` veya tanımsız bellek erişim hatası olmaması zorunluluğu.
  - CI ve yerel testlerde ayrıntılı, renkli terminal raporu üretmek.
- **Doğrulama:** `python3 -m unittest scripts/valgrind_threshold_gate_test.py`.

---

### [BLOK 6] Genişletilmiş Kurumsal MITRE ATT&CK: Credential Access Probları

#### Commit 11: `feat(plugins/credential-access): implement T1003.001 LSASS Memory Handle Audit without disk dumping` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `plugins/credential_access/t1003_001_lsass_read/manifest.yaml`
  - `plugins/credential_access/t1003_001_lsass_read/entrypoint.py`
  - `plugins/credential_access/t1003_001_lsass_read/test_t1003_001.py`
- **Mühendislik Sorumluluğu:**
  - EDR ve Sysmon Event 10 telemetrisini denetleyen ampirik probu geliştirmek.
  - `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, lsass_pid)` çağrısı ile handle denetimi yapmak.
  - [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) kuralı uyarınca **diske asla `.dmp` dosyası yazmamak (`MiniDumpWriteDump` kesinlikle yasaktır)** ve elde edilen handle'ı derhal `CloseHandle` ile kapatmak.
  - Yapılandırılmış JSON kanıt şeması üretmek (`handle_acquired`, `edr_blocked`, `os_error_code`).
- **Doğrulama:** `python3 -m pytest plugins/credential_access/t1003_001_lsass_read/`.

#### Commit 12: `feat(plugins/credential-access): implement T1003.008 /etc/shadow read audit and T1555.003 Web Vault audit` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `plugins/credential_access/t1003_008_shadow_audit/manifest.yaml`
  - `plugins/credential_access/t1003_008_shadow_audit/entrypoint.py`
  - `plugins/credential_access/t1555_003_web_vault/manifest.yaml`
  - `plugins/credential_access/t1555_003_web_vault/entrypoint.py`
- **Mühendislik Sorumluluğu:**
  - `T1003.008`: Linux auditd açık kapılarını denetlemek amacıyla `/etc/shadow` dosyasına salt-okunur `openat` erişimi denemek; diskte hiçbir geçici dosya oluşturmamak ve içeriği loglara dökmemek.
  - `T1555.003`: Windows DPAPI MasterKey ve Web Tarayıcı şifre kasası erişilebilirliğini bellek içi sorgulamak; parolaları asla ağa veya diske çıkarmamak.
- **Doğrulama:** `pytest` ile her iki eklentinin simülasyon testlerinin koşturulması.

---

### [BLOK 7] C Runner AAD Çözümleme & Ephemeral Ed25519 Kanıt İmzalaması

#### Commit 13: `feat(runner/crypto): implement 20-byte binary header AAD decryption and verification in C Runner session` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `runner/src/session.c`
  - `runner/src/crypto.c`
  - `runner/include/crypto.h`
  - `runner/tests/test_crypto_aad.c`
- **Mühendislik Sorumluluğu:**
  - `runner/src/session.c#L426` satırındaki hatalı `NULL` AAD parametresini düzeltmek.
  - Gelen `rx_frame` başlığından 20 baytlık `aad_header` tamponunu serileştirmek ve `crypto_aead_decrypt` fonksiyonuna AAD olarak aktarmak.
  - Poly1305 MAC etiketi veya başlık verisi manipüle edilmişse paketi derhal düşürmek ve bağlantıyı güvenli şekilde sonlandırmak.
  - Birim testte: Başlık baytları bozulduğunda çözmenin başarısız olduğunu kanıtlamak.
- **Doğrulama:** `make -C runner test` altında `test_crypto_aad` testi.

#### Commit 14: `feat(runner/attestation): generate per-session ephemeral Ed25519 keypair and sign evidence chunks` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `runner/src/attestation.c`
  - `runner/include/attestation.h`
  - `runner/src/main.c`
  - `runner/tests/test_attestation.c`
- **Mühendislik Sorumluluğu:**
  - Runner başlangıcında geçici bir Ed25519 anahtar çifti türetmek (`crypto_sign_keypair`).
  - Toplanan kanıt bloklarının SHA-256 özeti üzerine dijital imza basmak: `crypto_sign(...)`.
  - Kanıt çerçevesine açık anahtarı ve 64 baytlık imzayı ekleyerek inkâr edilemez adli kanıt üretmek.
  - Görev bittiğinde veya Runner kapandığında özel anahtarı `explicit_bzero` / `SecureZeroMemory` ile bellekten temizlemek.
- **Doğrulama:** `test_attestation` birim testi ile imza doğrulamasının teyit edilmesi.

---

### [BLOK 8] Zero-Copy Kanıt Streaming Motoru & MinIO Entegrasyon Testleri

#### Commit 15: `feat(control-plane/streaming): implement zero-copy io.Pipe evidence ingestion with in-flight SHA-256 calculation` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/evidence/streaming_ingest.go`
  - `control-plane/internal/evidence/streaming_ingest_test.go`
  - `control-plane/internal/orchestrator/runner_session.go`
- **Mühendislik Sorumluluğu:**
  - Runner'dan gelen parçalı `FRAME_EVIDENCE_STREAM` çerçevelerini doğrudan bir `io.PipeReader/PipeWriter` hattına bağlamak.
  - `io.TeeReader` kullanarak veriyi bellekte tamponlamadan aynı anda hem `sha256.New()` özetleyicisine hem de S3 Multipart Upload akışına beslemek.
  - Transfer bittiğinde hesaplanan SHA-256 ile Runner'ın gönderdiği imzayı ve ETag değerini karşılaştırmak.
- **Doğrulama:** `go test -v -race ./control-plane/internal/evidence -run TestStreamingIngest`.

#### Commit 16: `test(store/worm-integration): implement live MinIO S3 Object Lock compliance retention integration tests` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/store/worm/integration_test.go`
  - `deployments/docker/docker-compose.yml`
- **Mühendislik Sorumluluğu:**
  - `docker-compose.yml` dosyasına Object Lock özellikli MinIO servisi eklemek (`MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`, `--object-lock-enabled-for-bucket`).
  - Canlı entegrasyon testini kodlamak:
    - Kanıt nesnesi COMPLIANCE kilidiyle yüklenir.
    - Aynı nesneyi silme (`DeleteObject`) veya üzerine yazma (`PutObject`) denemesi yapılır.
    - S3 API'sinin `AccessDenied` (403) hatası döndürdüğü ve nesnenin bozulmadığı doğrulanır.
- **Doğrulama:** Canlı Docker MinIO konteyneri üzerinde entegrasyon testinin sıfır hata ile geçmesi.

---

### [BLOK 9] Runner NIC IP Eşleme Motoru & Fail-Closed Host Testleri

#### Commit 17: `feat(runner/scope): implement runner_verify_local_interface_ip host gatekeeper using HAL` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `runner/src/scope.c`
  - `runner/include/scope.h`
  - `runner/tests/test_scope_host_mismatch.c`
- **Mühendislik Sorumluluğu:**
  - `runner_scope_verify_and_parse_at_time` fonksiyonuna HAL arayüz doğrulamasını entegre etmek.
  - `hal_interface_get_local_ips` çağrısıyla makinenin tüm aktif IPv4/IPv6 adreslerini almak ve token'daki `target_ip` ile karşılaştırmak.
  - Eğer token'daki IP yerel NIC'lerden hiçbirine ait değilse:
    - Anında `RICO_SCOPE_ERR_HOST_MISMATCH` (-9) hatası döndürmek.
    - Tüm görev verilerini ve hassas anahtarları bellekten sıfırlamak.
    - Alt süreç veya komut başlatmadan `exit(2)` ile derhal sonlanmak.
- **Doğrulama:** `make -C runner test` altında `test_scope_host_mismatch`.

#### Commit 18: `test(scope/dual-gate): implement end-to-end negative host spoofing and clock drift test harness` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/tests/integration/dual_gate_scope_test.go`
  - `runner/tests/test_clock_drift.c`
- **Mühendislik Sorumluluğu:**
  - Negatif güvenlik test süiti:
    - Hedef IP'si `10.0.1.5` olarak imzalanmış geçerli bir token'ı `192.168.1.50` arayüzlü bir Runner'a göndermek; icranın durdurulduğunu (%100 engelleme) kanıtlamak.
    - Sistem saatinden 120 saniye eski veya ileri bir zaman damgasına sahip token göndermek; `RICO_SCOPE_ERR_CLOCK_DRIFT` ile reddedildiğini teyit etmek.
- **Doğrulama:** `go test -v ./control-plane/tests/integration -run TestDualGateScope`.

---

### [BLOK 10] Windows HAL: Win32 Job Objects & Winsock2 Güvenli Yürütücü

#### Commit 19: `feat(runner/hal-windows): implement Windows HAL backend with Win32 Job Objects process containment` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `runner/src/hal/windows/hal_windows_process.c`
  - `runner/src/hal/windows/hal_windows_net.c`
  - `runner/src/hal/windows/hal_windows_memory.c`
  - `runner/src/hal/windows/hal_windows_time.c`
  - `runner/src/hal/windows/hal_windows_interface.c`
- **Mühendislik Sorumluluğu:**
  - Windows platformu için HAL implementasyonunu tamamlamak:
    - Süreç Güvenliği: `CreateJobObjectA` ile iş nesnesi oluşturmak, `SetInformationJobObject` ile `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` bayrağını atamak; alt süreci `CreateProcessA(CREATE_SUSPENDED)` ile başlatıp Job Object'e bağladıktan sonra `ResumeThread` ile yürütmek.
    - Bellek: `SecureZeroMemory` çağrısıyla bellek sıfırlama.
    - Ağ: Winsock2 (`WSAStartup`, `WSASocket`, non-blocking I/O).
    - Ağ Arayüzü: `GetAdaptersAddresses` API'si ile IP listeleme.
- **Doğrulama:** MSVC / MinGW ile derleme sözdizimi doğrulaması.

#### Commit 20: `test(runner/win32-jobs): implement crash and orphan process containment test harness on Windows` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `runner/tests/test_hal_windows_jobs.c`
  - `runner/Makefile.win`
- **Mühendislik Sorumluluğu:**
  - Win32 Job Objects izolasyonunun fiziksel kanıt testi:
    - Runner bir alt süreç başlatır (ör. uzun süreli sleep veya test işlemi).
    - Runner süreci kasıtlı olarak `TerminateProcess` / `abort()` ile öldürülür.
    - Windows çekirdeğinin alt süreci anında yok ettiği (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) ve sistemde sıfır yetim süreç (0 orphan processes) kaldığı doğrulanır.
- **Doğrulama:** `test_hal_windows_jobs.exe` testi ile yetim süreç kontrolü.

---

### [BLOK 11] CI/CD Pipeline: Valgrind XML Gate & Cross-Platform Matrix

#### Commit 21: `ci(pipeline): integrate strict Valgrind XML gate, ASan/UBSan and PostgreSQL 5099 matrix into GitHub Actions` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `.github/workflows/ci.yml`
  - `.github/workflows/valgrind_matrix.yml`
- **Mühendislik Sorumluluğu:**
  - GitHub Actions iş akışına katı bellek denetimi ve çapraz platform matrisini entegre etmek:
    - Adım 1: Linux derlemesi, `make valgrind_strict` ve `python3 scripts/valgrind_threshold_gate.py` ile XML doğrulaması.
    - Adım 2: AddressSanitizer + UndefinedBehaviorSanitizer (`make test_asan_strict`).
    - Adım 3: Windows (`windows-latest`) üzerinde MSVC ile C Runner derlemesi ve Win32 Job Object testleri.
    - Adım 4: Canlı PostgreSQL 5099 ve MinIO servisleri ile E2E entegrasyon testi.
- **Doğrulama:** GitHub Actions YAML sözdizimi ve yerel `act` / runner testi.

#### Commit 22: `feat(cli/inspect): add 'rico evidence inspect' and 'rico scope verify' subcommands to unified CLI` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/cmd/rico/evidence.go`
  - `control-plane/cmd/rico/scope.go`
  - `control-plane/cmd/rico/evidence_test.go`
- **Mühendislik Sorumluluğu:**
  - `rico evidence inspect <artifact-id>`: PostgreSQL 5099'dan metadata çeker, MinIO/S3'ten kanıt akışını okur, SHA-256 ve Ed25519 imzasını doğrular, ekrana adli bütünlük raporu basar.
  - `rico scope verify <token-file>`: Token'ın imzasını, süresini, IP kısıtını ve yerel makine arayüzleriyle uyumunu denetler; operatöre kapsam geçerliliğini raporlar.
- **Doğrulama:** `go test -v ./control-plane/cmd/rico/...`

---

### [BLOK 12] Genişletilmiş MITRE ATT&CK: Lateral Movement, Persistence, C2/Exfiltration & E2E Smoke Test

#### Commit 23: `feat(plugins/extended): implement Lateral Movement (T1021), Persistence (T1543/T1547/T1053) and C2/Exfiltration (T1071/T1048) probes` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `plugins/lateral_movement/t1021_001_rdp/manifest.yaml`
  - `plugins/lateral_movement/t1021_001_rdp/entrypoint.py`
  - `plugins/lateral_movement/t1021_002_smb/manifest.yaml`
  - `plugins/lateral_movement/t1021_002_smb/entrypoint.py`
  - `plugins/persistence/t1543_002_systemd/manifest.yaml`
  - `plugins/persistence/t1543_002_systemd/entrypoint.py`
  - `plugins/persistence/t1547_001_registry_run/manifest.yaml`
  - `plugins/persistence/t1547_001_registry_run/entrypoint.py`
  - `plugins/c2_exfiltration/t1071_004_dns_tunnel/manifest.yaml`
  - `plugins/c2_exfiltration/t1071_004_dns_tunnel/entrypoint.py`
  - `plugins/c2_exfiltration/t1048_icmp_exfil/manifest.yaml`
  - `plugins/c2_exfiltration/t1048_icmp_exfil/entrypoint.py`
- **Mühendislik Sorumluluğu:**
  - Kurumsal doğrulama için 6 adet yüksek etkili, ampirik ve deterministik eklenti yazmak:
    - `T1021.001`: Hedef RDP portuna TCP el sıkışması yapar, yanıtı kanıtlar ve oturum açmadan anında TCP RST basar.
    - `T1021.002`: SMB paylaşım listeleme probu (`NetShareEnum`); dosya kopyalamaz.
    - `T1543.002`: Geçici bir Systemd unit dosyası oluşturur, servis yükleme telemetrisini doğrular ve `cleanup` adımında `systemctl stop`, `disable`, `unlink` çağrılarıyla sıfır kalıntı bırakır.
    - `T1547.001`: Windows Registry Run key altına geçici test değeri yazar, Sysmon Event 13'ü kanıtlar ve `RegDeleteValueA` ile derhal siler.
    - `T1071.004`: Güvenli test domainine 3 adet sentetik TXT/A sorgusu atarak NDR/DNS tespitini doğrular.
    - `T1048`: 32 baytlık sentetik kanarya yükü ile ICMP egress probu icra eder.
  - Her eklentide `register_cleanup` ile zorunlu ve idempotent temizlik mekanizması kurmak.
- **Doğrulama:** `pytest plugins/` süiti ile tüm eklentilerin yaşam döngüsü testlerinin geçmesi.

#### Commit 24: `test(smoke): implement Phase 8 physical acceptance smoke test script and sign off enterprise readiness` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `scripts/phase8_acceptance_smoke_test.sh`
  - `CHANGELOG.md`
- **Mühendislik Sorumluluğu:**
  - Faz 8'in tüm gereksinimlerini tek komutta doğrulayan fiziksel kabul betiğini yazmak:
    1. `make clean && make all` (Go CP, C Runner HAL, Birleşik CLI derlemesi).
    2. `rico db up && rico db migrate` (PostgreSQL 5099 ve MinIO servislerinin başlatılması).
    3. `make -C runner valgrind_strict` (Valgrind XML kapısından 0 bayt sızıntı ile geçiş).
    4. Negatif Kapsam Testi: Yabancı IP'ye sahip token ile Runner başlatılması ve `RICO_SCOPE_ERR_HOST_MISMATCH` ile derhal reddedilmesi.
    5. AAD Testi: 20 baytlık ikili başlık manipülasyonunun Poly1305 tarafından anında düşürülmesi.
    6. Eklenti Yürütme: `rico test run --plugin t1003.001` (LSASS erişim probu icrası, sıfır disk dökümü, geçerli kanıt üretimi).
    7. WORM Kilit Testi: MinIO S3 Object Lock uyumluluğu (silme denemesinde 403 Forbidden).
    8. Sıfır Kalıntı & Çıkış: Servislerin durdurulması, süreç tablosunun ve dosya sisteminin temizliği.
- **Doğrulama:** `./scripts/phase8_acceptance_smoke_test.sh` çıktısının `ALL PHASE 8 TESTS PASSED WITH ZERO LEAKS AND ZERO RESIDUE` ile tamamlanması.

---

## 5. Fiziksel Doğrulama ve Kabul Kriterleri (Definition of Done)

Faz 8 tamamlandığında projenin karşılaması gereken kesin ve matematiksel kabul kriterleri:

1. **AAD Başlık Bütünlüğü:** Wire Protocol v3 paket başlığındaki 1 bit dahi manipüle edildiğinde çerçevenin Poly1305 MAC hatasıyla reddedilmesi (%100 tespit, 0 bypass).
2. **Kanıt İnkâr Edilemezliği:** Toplanan her adli kanıtın Runner geçici Ed25519 anahtarıyla imzalanması ve Control Plane'de bu imzanın doğrulanması (%100 imza uyumu).
3. **WORM Nesne Depolama Güvencesi:** S3/MinIO Object Lock COMPLIANCE modundaki kanıt nesnesinin saklama süresi dolmadan hiçbir kullanıcı tarafından silinememesi (silme denemelerinde kesinlikle 403 Forbidden).
4. **PostgreSQL 5099 BLOB Yüksüzlüğü:** `evidence_artifacts` tablosuna 64 KB'tan büyük kanıtların BLOB olarak yazılmaması; veritabanında yalnızca metadata, SHA-256 digest ve S3 referansının saklanması.
5. **Host NIC IP Eşleşmesi:** Runner'ın, üzerinde çalıştığı makinenin yerel ağ arayüzlerine ait olmayan bir hedef IP içeren token aldığında testi derhal durdurması (`RICO_SCOPE_ERR_HOST_MISMATCH` ile exit).
6. **Windows Sıfır Yetim Süreç:** Windows üzerinde çalışan Runner çöktüğünde veya sonlandığında Win32 Job Object sayesinde hiçbir alt sürecin askıda kalmaması (kesinlikle 0 orphan processes).
7. **Bellek Sızıntısı:** `valgrind_strict` XML analizinde `definitely lost: 0`, `indirectly lost: 0` ve ASan/UBSan kontrollerinde sıfır hata (kesin 0 bayt kaçak; sessiz test atlama yok).
8. **Veritabanı Port Uyumu:** Tüm bağlantı, konfigürasyon, Docker ve migrasyon süreçlerinde PostgreSQL portunun kesinlikle `5099` olması ([`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)).
9. **Mühendislik Dürüstlüğü:** Meşru operasyonel kayıpların veya savunma engellemelerinin başarı gibi gösterilmemesi; tüm metriklerin ampirik kanıtlarla doğrulanması.
