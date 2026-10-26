# 🎯 Rric00 (Rico) — Faz 13: Genişletilmiş Kurumsal MITRE ATT&CK Matrisi, Geri Alınabilir Kanıt Probları, İki Katmanlı Cleanup ve Uçtan Uca Duman Kabul Testi

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (28 Atomik Commit / 14 Blok / %50 - %50)

> **Tarih:** 2026-10-26  
> **Branch:** `feature/phase8-enterprise-readiness`  
> **Aşama:** Faz 13 — Genişletilmiş Kurumsal MITRE ATT&CK Doğrulama Matrisi (11 Yeni Yüksek Etkili Teknik), Credential Access (T1003.001 LSASS Handle Denetimi [Diske Döküm Yok], T1003.008 /etc/shadow Okuma Denetimi, T1555.003 Web Tarayıcı / DPAPI Vault Denetimi), Lateral Movement (T1021.001 RDP TCP 3389 Sentetik El Sıkışma & Anında RST, T1021.002 SMB/IPC$ TreeConnect Ağ Probu, T1021.004 SSH Port 22 Servis & Ajan Probu), Persistence (T1543.002 Systemd Geçici Servis Birimi, T1547.001 Windows Registry Run Key Canary & Anında Rollback, T1053.005 Windows Zamanlanmış Görev / schtasks), Command & Control (T1071.004 DNS Tünelleme Yüksek Entropi Telemetri Probu [$N=3$ Tavanı]), Exfiltration (T1048 Alternatif Protokol Sentetik 32-Bayt RICO_EVIDENCE_CANARY ICMP/UDP Egress Probu), İki Katmanlı Zorunlu Cleanup ve Geri Alma (Rollback) Mimarisi (Python SDK `finally` + C Runner HAL `cleanup_commands` Fallback), Go Control Plane & CLI `cmd/rico` Eklenti Entegrasyonu (19 Eklentilik Genişletilmiş Katalog), WORM Nesne Depolama Hash Mühürleme, Bütünleşik Pytest Regresyon Matrisi (19 Eklenti x 2 Döngü = 38 İdempotent Koşum) ve 8 Adımlı Uçtan Uca Duman Kabul Testi (`scripts/phase13_acceptance_smoke_test.sh`).  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (Mehmet8-Dev):** 1. ile 14. commit arası (Blok 1 - 7: Mimari Planlama & Master Dokümantasyon Senkronizasyonu, Python SDK İki Katmanlı Cleanup Altyapısı ve Manifest Şema Genişletmesi, Credential Access Süiti — T1003.001 LSASS & T1003.008 /etc/shadow, Credential Access Süiti — T1555.003 DPAPI Vault & Birim Testleri, Lateral Movement Süiti — T1021.001 RDP & T1021.002 SMB/IPC$, Lateral Movement Süiti — T1021.004 SSH & Yanal Hareket Testleri, Persistence Süiti — T1543.002 Systemd Geçici Servis Birimi & İki Katmanlı Temizlik).  
> - **Geliştirici 2 (0x4nyroot):** 15. ile 28. commit arası (Blok 8 - 14: Persistence Süiti — T1547.001 Registry Run Key Canary & Anında Rollback, Persistence Süiti — T1053.005 Windows Zamanlanmış Görev / schtasks, Command & Control Süiti — T1071.004 DNS Tünelleme Yüksek Entropi Probu [$N=3$], Exfiltration Süiti — T1048 Alternatif Protokol Sentetik Canary Egress Probu, Go Control Plane & CLI `cmd/rico` Eklenti Entegrasyonu [19 Eklentilik Katalog, REST API & Validatör], Bütünleşik Pytest Regresyon Matrisi [19 Eklenti x 2 Döngü = 38 İdempotent Koşum], Uçtan Uca Duman Kabul Testi `scripts/phase13_acceptance_smoke_test.sh` ve Sürüm Onayı).  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Mühendislik Dürüstlüğü, Asla Gerçek Zararlı Yazılım Gibi Davranmama, Diske Döküm / MiniDump Kesinlikle Yok, %100 Geri Alınabilirlik, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam Sınırları, PostgreSQL Port 5099 Kuralı)  
> **Referans Şartnameler:** [`plan/EXTENDED_MITRE_ATTACK_MATRIX.md`](file:///home/mehmet/Rric00/plan/EXTENDED_MITRE_ATTACK_MATRIX.md), [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md), [`plan/PLUGIN_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/PLUGIN_SPECIFICATION.md) ve [`plan/CROSS_PLATFORM_RUNNER_HAL.md`](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md)

---

## 1. Faz 13 Kapsamının Gerekçesi ve Çözülen 6 Kritik Sistemik İhtiyaç

Rric00 platformu, Faz 5 ile 8 adet temel Discovery (Keşif), Execution (Yürütme) ve Defense Evasion (Savunma Atlama) eklentisini tamamlamış; Faz 11 ve 12 ile C Ephemeral Runner'ın Linux ve Windows donanım soyutlama katmanlarını (HAL) ve katı bellek güvenliği kapılarını (Valgrind XML 0-byte leak, ASan/UBSan, MSVC ASan) devreye almıştır.

Ancak platformun kurumsal savunma katmanlarını (CrowdStrike Falcon, Microsoft Defender for Endpoint, SentinelOne, Palo Alto Cortex, Fortinet, Zeek/Suricata, Active Directory ve SIEM/SOC) ampirik olarak doğrulayabilmesi için **Genişletilmiş MITRE ATT&CK Matrisi** hayata geçirilmelidir. Faz 13, aşağıdaki 6 kritik sistemik ihtiyacı tavizsiz çözer:

1. **Temel Keşif Ötesi Kurumsal Tehdit Simülasyonu:**  
   Yalnızca sistem bilgisi veya süreç listesi toplamak modern EDR/SIEM motorlarının davranışsal algılama kurallarını tetiklemek için yetersizdir. Kurumsal ortamların en çok hedef alınan taktik alanları (Kimlik Bilgisi Erişimi, Yanal Hareket, Kalıcılık, C2 ve Veri Sızıntısı) ampirik olarak test edilmelidir.
2. **LSASS Bellek Döküm Zafiyetinin ve Operasyonel Riskin Önlenmesi:**  
   Geleneksel sızma testi araçlarının `lsass.exe` sürecini diske dökmesi (`MiniDumpWriteDump`), hassas parolaların diske saçılmasına ve hedef sistemin çökmesine yol açar. [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) gereğince Rric00 **kesinlikle diske döküm almaz**; yalnızca `OpenProcess` API'si ile tanıtıcı erişim yetkisini (Handle Access) ve Sysmon Event 10 / EDR engelleme telemetrisini denetler, tanıtıcıyı anında kapatır.
3. **İki Katmanlı Zorunlu Cleanup ve Kesin Sıfır Kalıntı Garantisi:**  
   Kalıcılık (Persistence) eklentileri (Systemd servis birimi, Registry Run key, Scheduled Task) hedef sistemde asılı kalırsa kurumsal sistemlerde operasyonel kirlilik ve güvenlik açığı oluşur. Faz 13, **1. Katman (Python SDK `finally` ve atexit geri alma kancaları)** ve **2. Katman (C Runner HAL `cleanup_commands` OS-seviyesi fallback infazcısı)** mimarisiyle test çökse veya zaman aşımına uğrasa dahi %100 temizliği garanti eder.
4. **Yanal Hareket Ağ Problarında Zararsızlık ve Segmentasyon Tespiti:**  
   RDP (Port 3389), SMB (Port 445) ve SSH (Port 22) servislerine yönelik kaba kuvvet (brute-force) veya yetkisiz oturum açma girişimleri hesap kilitlenmelerine yol açar. Rric00, protokol seviyesinde sentetik el sıkışma paketleri gönderir, telemetriyi kaydeder ve derhal TCP RST basarak oturum açmadan bağlantıyı keser.
5. **C2 ve Sızıntı Problarında DoS ve Ağ Amplifikasyonunun Engellenmesi:**  
   DNS tünelleme testleri kontrolsüz yapıldığında iç DNS sunucularını kilitleyebilir. Rric00, sabit bir tavan ($N=3$ paket) ve Base32 yüksek entropili sentetik kanaryalar kullanarak ağda hiçbir döngü veya DoS oluşturmadan NDR/DNS telemetrisini ölçer.
6. **WORM Denetim Defteri ve 19 Eklentilik Birleşik Katalog:**  
   Mevcut 8 eklenti 11 yeni kurumsal teknik ile birleştirilerek toplam katalog boyutu **19 eklentiye** çıkarılır; tüm kanıt çıktıları Go Control Plane üzerinden SHA-256 zinciriyle WORM denetim defterine mühürlenir ve birleşik `cmd/rico` CLI aracıyla tek satırda icra edilebilir hale getirilir.

---

## 2. Faz 13 Mimari Şemaları ve Akış Diyagramları

### 2.1 19 Eklentilik Bütünleşik Kurumsal MITRE ATT&CK Doğrulama Matrisi

```mermaid
flowchart TD
    subgraph Catalog ["Rric00 Kurumsal Eklenti Kataloğu (19 MITRE ATT&CK Tekniği)"]
        direction TB
        
        subgraph Discovery ["1. Discovery (Keşif — 4 Eklenti)"]
            T1082["T1082: System Information Discovery"]
            T1057["T1057: Process Discovery"]
            T1016["T1016: Network Configuration Discovery"]
            T1083["T1083: File and Directory Discovery"]
        end

        subgraph Execution ["2. Execution (Yürütme — 2 Eklenti)"]
            T1059["T1059.004: Unix Shell Execution"]
            T1053_Cron["T1053.003: Cron Scheduled Task"]
        end

        subgraph DefenseEvasion ["3. Defense Evasion (Savunma Atlama — 2 Eklenti)"]
            T1070["T1070.004: File Deletion"]
            T1562["T1562.001: Impair Defenses (Auditctl)"]
        end

        subgraph CredAccess ["4. Credential Access (Kimlik Erişimi — 3 YENİ Eklenti)"]
            T1003_001["T1003.001: LSASS Memory Handle Audit (Diske Döküm Yok)"]
            T1003_008["T1003.008: /etc/shadow & PAM Access Audit (Linux)"]
            T1555_003["T1555.003: Web Browser Vault / DPAPI Audit (Windows)"]
        end

        subgraph LateralMove ["5. Lateral Movement (Yanal Hareket — 3 YENİ Eklenti)"]
            T1021_001["T1021.001: RDP Port 3389 Synthetic Probe (TCP RST)"]
            T1021_002["T1021.002: SMB / IPC$ Admin Share Audit"]
            T1021_004["T1021.004: SSH Port 22 Service & Agent Probe"]
        end

        subgraph Persistence ["6. Persistence (Kalıcılık — 3 YENİ Eklenti)"]
            T1543_002["T1543.002: Systemd Ephemeral Service Unit (Linux)"]
            T1547_001["T1547.001: Registry Run Key Canary & Rollback (Windows)"]
            T1053_005["T1053.005: Scheduled Task Audit (Windows schtasks)"]
        end

        subgraph C2Exfil ["7. C2 & Exfiltration (Komuta & Sızıntı — 2 YENİ Eklenti)"]
            T1071_004["T1071.004: High-Entropy DNS Tunneling Probe (N=3)"]
            T1048["T1048: Alternative Protocol 32B Canary Egress Probe"]
        end
    end

    subgraph CoreEngine ["Rric00 Çekirdek Güvenlik Motoru"]
        ScopeCheck["Fail-Closed Scope Gatekeeper (Port 5099 / NIC Match)"]
        RunnerSandbox["C Ephemeral Runner & memfd RAM İnfazı"]
        TwoLayerClean["İki Katmanlı Cleanup & Kesin Rollback"]
        EvidenceWORM["WORM S3 Vault + PostgreSQL 5099 SHA-256 Defteri"]
    end

    Catalog --> ScopeCheck --> RunnerSandbox --> TwoLayerClean --> EvidenceWORM
```

### 2.2 İki Katmanlı Zorunlu Cleanup ve Geri Alma (Rollback) Sıra Diyagramı

```mermaid
sequenceDiagram
    autonumber
    participant CP as Go Control Plane (Orchestrator)
    participant Runner as C Ephemeral Runner HAL
    participant PySDK as Python Validation Engine (rico_validation_sdk)
    participant TargetOS as Hedef İşletim Sistemi (Linux / Windows)
    participant WORM as WORM Denetim Defteri (PostgreSQL 5099)

    CP->>Runner: Görev ve İmzalı ScopeToken İletimi (Wire Protocol v3)
    Runner->>Runner: Kapsam Doğrulama & Yerel NIC IP Eşleme
    Runner->>PySDK: Python Betiğini Bellekten (memfd) Yürüt
    PySDK->>TargetOS: Canary İşlemi İcra Et (Örn: Registry Run / Systemd Unit)
    TargetOS-->>PySDK: İşlem Sonucu & Telemetri Çıktısı
    PySDK->>PySDK: Adli Kanıt Nesnesini Oluştur (SHA-256 Hash)

    Note over PySDK,TargetOS: 1. KATMAN CLEANUP (Python In-Situ Rollback)
    PySDK->>TargetOS: finally / atexit: Canary Değerini Derhal Sil (RegDelete / unlink)
    TargetOS-->>PySDK: Silme Başarılı (Zero Residue)
    PySDK-->>Runner: Kanıt JSON ve Cleanup Başarı Bildirimi

    alt Python Çökmesi, Timeout veya Bellek Hatası Durumu
        Note over Runner,TargetOS: 2. KATMAN CLEANUP (C Runner HAL Fallback)
        Runner->>TargetOS: Manifest'teki cleanup_commands Listesini OS Düzeyinde İcra Et
        Runner->>TargetOS: Kalıntı Denetimi (Stat / RegQuery) Yap
        TargetOS-->>Runner: Kalıntı Yok (Pristine State Doğrulandı)
    end

    Runner->>CP: Şifreli Kanıt Çerçevesini Akıt (FRAME_EVIDENCE_STREAM)
    CP->>WORM: Kanıtı Doğrula, SHA-256 Defter Zincirine Mühürle (Port 5099)
    CP-->>Runner: FRAME_EVIDENCE_ACK & FRAME_TERMINATE
    Runner->>Runner: Arenayı ve Bellek Alanlarını Sıfırla (explicit_bzero / SecureZeroMemory)
```

---

## 3. Modüler Dizin ve Dosya Hiyerarşisi

Faz 13 kapsamında eklenti kütüphanesi, Python SDK, Go Control Plane ve test altyapısında oluşturulacak ve güncellenecek dosyalar:

```
Rric00/
├── plugins/
│   ├── credential_access/
│   │   ├── t1003_001_lsass_access/
│   │   │   ├── plugin.yaml                    # [YENİ] T1003.001 LSASS tanıtıcı denetimi manifesti
│   │   │   ├── plugin.py                      # [YENİ] Diske döküm almayan Toolhelp32/OpenProcess motoru
│   │   │   └── test_t1003_001.py              # [YENİ] Birim test ve Windows API mock'ları
│   │   ├── t1003_008_shadow_access/
│   │   │   ├── plugin.yaml                    # [YENİ] T1003.008 /etc/shadow salt-okunur denetim manifesti
│   │   │   ├── plugin.py                      # [YENİ] Salt-okunur openat ve auditd kanıt toplayıcısı
│   │   │   └── test_t1003_008.py              # [YENİ] Linux izin denetimi birim testleri
│   │   └── t1555_003_browser_vault/
│   │       ├── plugin.yaml                    # [YENİ] T1555.003 DPAPI ve tarayıcı kasa denetimi manifesti
│   │       ├── plugin.py                      # [YENİ] Sentetik CryptUnprotectData DPAPI doğrulayıcısı
│   │       └── test_t1555_003.py              # [YENİ] DPAPI bellek içi birim testleri
│   │
│   ├── lateral_movement/
│   │   ├── t1021_001_rdp_probe/
│   │   │   ├── plugin.yaml                    # [YENİ] T1021.001 TCP 3389 RDP probu manifesti
│   │   │   ├── plugin.py                      # [YENİ] X.224 sentetik el sıkışma ve TCP RST motoru
│   │   │   └── test_t1021_001.py              # [YENİ] Mock RDP el sıkışma soket testleri
│   │   ├── t1021_002_smb_share/
│   │   │   ├── plugin.yaml                    # [YENİ] T1021.002 SMB IPC$/C$ probu manifesti
│   │   │   ├── plugin.py                      # [YENİ] SMB2 TreeConnect / NetShareEnum denetim motoru
│   │   │   └── test_t1021_002.py              # [YENİ] Mock SMB soket birim testleri
│   │   └── t1021_004_ssh_probe/
│   │       ├── plugin.yaml                    # [YENİ] T1021.004 SSH servis ve ajan probu manifesti
│   │       ├── plugin.py                      # [YENİ] SSH-2.0 banner ve auth_sock denetim motoru
│   │       └── test_t1021_004.py              # [YENİ] Mock SSH bağlantı birim testleri
│   │
│   ├── persistence/
│   │   ├── t1543_002_systemd_service/
│   │   │   ├── plugin.yaml                    # [YENİ] T1543.002 Systemd servis manifesti & cleanup_commands
│   │   │   ├── plugin.py                      # [YENİ] /run/systemd/ geçici birim ve reload motoru
│   │   │   └── test_t1543_002.py              # [YENİ] İki katmanlı systemd temizlik testleri
│   │   ├── t1547_001_registry_run/
│   │   │   ├── plugin.yaml                    # [YENİ] T1547.001 Registry Run manifesti & rollback
│   │   │   ├── plugin.py                      # [YENİ] winreg SetValueEx ve anında DeleteValue motoru
│   │   │   └── test_t1547_001.py              # [YENİ] Windows Registry rollback birim testleri
│   │   └── t1053_005_scheduled_task/
│   │       ├── plugin.yaml                    # [YENİ] T1053.005 Windows Zamanlanmış Görev manifesti
│   │       ├── plugin.py                      # [YENİ] schtasks /create ve anında /delete motoru
│   │       └── test_t1053_005.py              # [YENİ] Görev kalıntısız silme testleri
│   │
│   ├── c2/
│   │   └── t1071_004_dns_tunneling/
│   │       ├── plugin.yaml                    # [YENİ] T1071.004 Yüksek entropili DNS probu manifesti
│   │       ├── plugin.py                      # [YENİ] Base32 N=3 paket tavanlı DNS entropi motoru
│   │       └── test_t1071_004.py              # [YENİ] Mock DNS çözümleyici testleri
│   │
│   ├── exfiltration/
│   │   └── t1048_alternative_protocol/
│   │       ├── plugin.yaml                    # [YENİ] T1048 ICMP/UDP sentetik sızıntı probu manifesti
│   │       ├── plugin.py                      # [YENİ] 32-bayt RICO_EVIDENCE_CANARY egress motoru
│   │       └── test_t1048.py                  # [YENİ] Mock ICMP/UDP paket denetim testleri
│   │
│   ├── sdk/
│   │   └── python/
│   │       └── rico_validation_sdk/
│   │           ├── cleanup.py                 # [YENİ] İki katmanlı CleanupCoordinator ve rollback kancaları
│   │           └── base.py                    # [GÜNCELLENDİ] cleanup_commands ve verify_zero_residue kancası
│   │
│   └── tests/
│       ├── test_all_plugins.py                # [GÜNCELLENDİ] 19 eklentilik tam regresyon ve çift döngü süiti
│       └── test_cleanup_coordinator.py        # [YENİ] İki katmanlı geri alma koordinatörü birim testleri
│
├── control-plane/
│   ├── internal/
│   │   └── manifest/
│   │       ├── loader.go                      # [GÜNCELLENDİ] 19 eklentilik çoklu taktik dizin tarayıcısı
│   │       └── validator.go                   # [GÜNCELLENDİ] cleanup_commands ve telemetri şema validatörü
│   └── cmd/
│       └── rico/
│           └── main.go                        # [GÜNCELLENDİ] 'rico plugin list' & 'rico test run' zenginleştirmesi
│
├── scripts/
│   └── phase13_acceptance_smoke_test.sh       # [YENİ] 8 adımlı Faz 13 kabul ve duman testi otomasyonu
│
└── plan/
    ├── README.md                              # [GÜNCELLENDİ] Master yol haritası Faz 13 aktif güncellemesi
    └── phase13_implementation_plan.md         # [BU DOSYA] 28 commitlik bütünleşik uygulama şartnamesi
```

---

## 4. Bütünleşik Uygulama ve Atomik Commit Planı (28 Commit / 14 Blok / %50 - %50)

### [BÖLÜM 1: Mehmet8-Dev] Commit 1 - 14: Planlama, SDK İki Katmanlı Cleanup Altyapısı, Credential Access Süiti (T1003.001, T1003.008, T1555.003), Lateral Movement Süiti (T1021.001, T1021.002, T1021.004) ve Persistence T1543.002

#### Blok 1: Mimari Planlama & Master Dokümantasyon Senkronizasyonu
- [x] **Commit 1:** `docs(plan): create phase13_implementation_plan.md with 28 atomic commits and 11 enterprise plugins`
  - `plan/phase13_implementation_plan.md` şartnamesinin oluşturulması: 28 atomik commit, 14 blok, %50-%50 ekip dağılımı.
  - 11 yeni kurumsal tekniğin (Credential Access, Lateral Movement, Persistence, C2 & Exfiltration) deklaratif mimarisi ve iki katmanlı cleanup sözleşmesi.
- [x] **Commit 2:** `docs(plan): synchronize README.md and master roadmap reflecting Phase 13 active state`
  - `plan/README.md` dosyasında Faz 13'ün "Aktif" olarak güncellenmesi, referans şartnamelerin bağlanması ve durum tablolarının senkronizasyonu.

#### Blok 2: Python SDK İki Katmanlı Cleanup Altyapısı ve Manifest Şema Genişletmesi
- [ ] **Commit 3:** `feat(sdk/cleanup): implement two-layer cleanup coordinator and rollback hooks in rico_validation_sdk`
  - `plugins/sdk/python/rico_validation_sdk/cleanup.py`: `CleanupCoordinator` ve `register_rollback_hook` sınıfları; Python içi istisnalarda dahi `finally` garantili temizlik.
  - `plugins/sdk/python/rico_validation_sdk/base.py`: `SecurityValidationPlugin` sınıfına `cleanup_commands` manifest desteği ve `verify_zero_residue()` denetim kancası.
- [ ] **Commit 4:** `test(sdk/cleanup): implement unit tests for SDK two-layer rollback coordinator and fallback hooks`
  - `plugins/tests/test_cleanup_coordinator.py`: SDK seviyesinde istisna simülasyonu, geri alma (rollback) sırası ve sıfır kalıntı doğrulama birim testleri.

#### Blok 3: Credential Access Süiti — T1003.001 (LSASS Handle Audit) & T1003.008 (/etc/shadow Audit)
- [ ] **Commit 5:** `feat(plugins/cred-access): implement T1003.001 LSASS memory handle access audit with zero disk dump`
  - `plugins/credential_access/t1003_001_lsass_access/plugin.yaml`: Windows yetki deklarasyonu (`Local Admin / SYSTEM`), Sysmon Event 10 telemetri beklentileri.
  - `plugins/credential_access/t1003_001_lsass_access/plugin.py`: `CreateToolhelp32Snapshot` ve `OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)` tanıtıcı denetimi. Kesinlikle `MiniDumpWriteDump` çağrılmaz, diske `.dmp` dökümü alınmaz. `CloseHandle` ile derhal temizlenir.
- [ ] **Commit 6:** `feat(plugins/cred-access): implement T1003.008 /etc/shadow and PAM privilege access audit for Linux`
  - `plugins/credential_access/t1003_008_shadow_access/plugin.yaml`: Linux root/unprivileged izin deklarasyonu, auditd telemetrisi.
  - `plugins/credential_access/t1003_008_shadow_access/plugin.py`: Salt-okunur `openat` erişim denetimi; parolasız SHA-256 doğrulama hash'i üretimi; yetkisiz modda `EACCES` tespiti; 0 dosya kalıntısı.

#### Blok 4: Credential Access Süiti — T1555.003 (Web Tarayıcı / DPAPI Vault Denetimi) & Testler
- [ ] **Commit 7:** `feat(plugins/cred-access): implement T1555.003 web browser storage and DPAPI master key audit`
  - `plugins/credential_access/t1555_003_browser_vault/plugin.yaml`: Windows DPAPI ve tarayıcı depolama erişim şeması.
  - `plugins/credential_access/t1555_003_browser_vault/plugin.py`: Tarayıcı SQLite veritabanı kilit denetimi ve sentetik DPAPI `CryptUnprotectData` doğrulaması. Gerçek şifreler asla dökülmez veya ağa aktarılmaz.
- [ ] **Commit 8:** `test(plugins/cred-access): implement unit and regression tests for credential access plugin suite`
  - `plugins/credential_access/tests/test_credential_access.py`: Windows ctypes mock, Linux /etc/shadow sahte ortamı ve DPAPI test senaryoları.

#### Blok 5: Lateral Movement Süiti — T1021.001 (RDP TCP 3389 Probu) & T1021.002 (SMB/IPC$ Ağ Probu)
- [ ] **Commit 9:** `feat(plugins/lateral): implement T1021.001 RDP port 3389 synthetic handshake probe with immediate RST`
  - `plugins/lateral_movement/t1021_001_rdp_probe/plugin.yaml`: Ağ erişim şeması, Event 4624 (Type 10) telemetri beklentisi.
  - `plugins/lateral_movement/t1021_001_rdp_probe/plugin.py`: TCP 3389 X.224 bağlantı isteği PDU el sıkışması; yanıt teyidinden hemen sonra TCP RST ile oturumu sonlandırma; sıfır etkileşimli oturum.
- [ ] **Commit 10:** `feat(plugins/lateral): implement T1021.002 SMB administration shares IPC$ and C$ connectivity probe`
  - `plugins/lateral_movement/t1021_002_smb_share/plugin.yaml`: SMB2/3 TCP 445 erişim şeması, Sysmon Event 3 ve Event 5140 telemetri beklentileri.
  - `plugins/lateral_movement/t1021_002_smb_share/plugin.py`: `TreeConnect` ve `NetShareEnum` soket seviyesi denetimi; sıfır dosya kopyalama, sıfır kimlik bilgisi deneme (brute-force).

#### Blok 6: Lateral Movement Süiti — T1021.004 (SSH Probu) & Yanal Hareket Testleri
- [ ] **Commit 11:** `feat(plugins/lateral): implement T1021.004 SSH remote service and agent forwarding audit for Linux`
  - `plugins/lateral_movement/t1021_004_ssh_probe/plugin.yaml`: SSH port 22 servis denetim manifesti.
  - `plugins/lateral_movement/t1021_004_ssh_probe/plugin.py`: SSH-2.0 protokol banner el sıkışması, `$SSH_AUTH_SOCK` ajan soketi denetimi, yetkisiz oturum açmadan anında soket kapatma.
- [ ] **Commit 12:** `test(plugins/lateral): implement network socket simulation and unit tests for lateral movement suite`
  - `plugins/lateral_movement/tests/test_lateral_movement.py`: Mock TCP sunucuları üzerinden RDP, SMB ve SSH protokol el sıkışmalarının birim testleri.

#### Blok 7: Persistence Süiti — T1543.002 (Systemd Geçici Servis Birimi & İki Katmanlı Cleanup)
- [ ] **Commit 13:** `feat(plugins/persistence): implement T1543.002 ephemeral systemd service unit creation and rollback`
  - `plugins/persistence/t1543_002_systemd_service/plugin.yaml`: Linux Root servis manifesti; `cleanup_commands` (`systemctl stop`, `disable`, `unlink`, `daemon-reload`).
  - `plugins/persistence/t1543_002_systemd_service/plugin.py`: `/run/systemd/system/rric00-canary.service` birim dosyasının oluşturulması, `systemctl daemon-reload` doğrulaması ve anında iki katmanlı silinmesi.
- [ ] **Commit 14:** `test(plugins/persistence): verify T1543.002 systemd service unit lifecycle and zero-residue cleanup`
  - `plugins/persistence/tests/test_t1543_002.py`: Mock systemd dosya sistemi ve gerçek Linux ortamında geçici servis biriminin kalıntısız temizlik doğrulaması.

---

### [BÖLÜM 2: 0x4nyroot] Commit 15 - 28: Persistence Süiti (T1547.001, T1053.005), Command & Control (T1071.004), Exfiltration (T1048), Go Control Plane / CLI Entegrasyonu, Pytest Regresyon Matrisi ve Duman Kabul Testi

#### Blok 8: Persistence Süiti — T1547.001 (Windows Registry Run Key & Anında Rollback)
- [ ] **Commit 15:** `feat(plugins/persistence): implement T1547.001 Windows registry run key canary with instant rollback`
  - `plugins/persistence/t1547_001_registry_run/plugin.yaml`: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Rric00Canary` hedefi, Sysmon Event 13 beklentisi.
  - `plugins/persistence/t1547_001_registry_run/plugin.py`: `winreg.SetValueEx` ile zararsız canary yazımı, okuma doğrulaması ve `finally` bloğunda `winreg.DeleteValue` ile anında geri alma.
- [ ] **Commit 16:** `test(plugins/persistence): implement mock registry unit tests for T1547.001 run key modification`
  - `plugins/persistence/tests/test_t1547_001.py`: Windows winreg mock altyapısı, anında silme (rollback) ve hata anında temizleme doğrulaması.

#### Blok 9: Persistence Süiti — T1053.005 (Windows Zamanlanmış Görev / schtasks)
- [ ] **Commit 17:** `feat(plugins/persistence): implement T1053.005 Windows scheduled task creation and immediate deletion`
  - `plugins/persistence/t1053_005_scheduled_task/plugin.yaml`: `Rric00CanaryTask` manifesti, Event 106 ve Event 4698/4699 beklentileri.
  - `plugins/persistence/t1053_005_scheduled_task/plugin.py`: `schtasks /create` ile geçici canary görev kaydı ve anında `schtasks /delete /f` ile kaldırılması; adli kanıt üretimi.
- [ ] **Commit 18:** `test(plugins/persistence): implement unit tests and residue verification for scheduled task plugin`
  - `plugins/persistence/tests/test_t1053_005.py`: Görev oluşturma, silme ve `schtasks /query` ile sistemde hiçbir kalıntı kalmadığının testi.

#### Blok 10: Command & Control (C2) Süiti — T1071.004 (DNS Tünelleme Telemetri Probu)
- [ ] **Commit 19:** `feat(plugins/c2): implement T1071.004 high-entropy DNS tunneling telemetry probe with N=3 cap`
  - `plugins/c2/t1071_004_dns_tunneling/plugin.yaml`: Çapraz platform DNS sorgu manifesti, NDR ve DNS sunucu telemetri beklentileri.
  - `plugins/c2/t1071_004_dns_tunneling/plugin.py`: 32-bayt Base32 yüksek entropili canary alt etki alanı sorguları ($N=3$), RTT ve DNS yanıt kodu kaydı; DoS korumalı sabit sorgu tavanı.
- [ ] **Commit 20:** `test(plugins/c2): implement DNS packet interception and latency verification unit tests`
  - `plugins/c2/tests/test_t1071_004.py`: Mock DNS sunucusu üzerinde Base32 entropi ayrıştırma, yanıt süresi ve paket tavanı doğrulaması.

#### Blok 11: Exfiltration Süiti — T1048 (Alternatif Protokol ICMP Egress Probu)
- [ ] **Commit 21:** `feat(plugins/exfiltration): implement T1048 alternative protocol ICMP/UDP canary egress probe`
  - `plugins/exfiltration/t1048_alternative_protocol/plugin.yaml`: Ağ egress manifesti, Firewall/EDR payload telemetri beklentisi.
  - `plugins/exfiltration/t1048_alternative_protocol/plugin.py`: Sentetik 32-bayt `RICO_EVIDENCE_CANARY` ICMP Echo / UDP egress paketi gönderimi; gerçek veri sızdırmama garantisi.
- [ ] **Commit 22:** `test(plugins/exfiltration): implement packet inspection and network boundary tests for T1048`
  - `plugins/exfiltration/tests/test_t1048.py`: ICMP/UDP soket simülasyonu, sabit canary yükü ve izin verilen kapsam sınırları birim testleri.

#### Blok 12: Go Control Plane & CLI `cmd/rico` Eklenti Entegrasyonu (19 Eklentilik Genişletilmiş Katalog)
- [ ] **Commit 23:** `feat(control-plane/catalog): update plugin catalog parser and REST API for 19 enterprise plugins`
  - `control-plane/internal/manifest/loader.go`: `credential_access`, `lateral_movement`, `persistence`, `c2`, `exfiltration` dizinlerinin taranması ve doğrulanması.
  - `control-plane/internal/manifest/validator.go`: İki katmanlı `cleanup_commands` ve güvenlik şemasının JSON şema validatörüne eklenmesi.
- [ ] **Commit 24:** `feat(cli/plugin): update 'rico plugin list' and 'rico test run' CLI commands for new ATT&CK tactics`
  - `control-plane/cmd/rico/`: Yeni taktik kategorilerinin (TA0006, TA0008, TA0003, TA0011, TA0010) renkli CLI çıktılarında listelenmesi ve tek satırda icra edilmesi.

#### Blok 13: Bütünleşik Pytest Regresyon Matrisi (19 Eklenti x 2 Döngü = 38 İdempotent Koşum)
- [ ] **Commit 25:** `test(plugins/regression): expand PLUGINS_METADATA to include all 19 enterprise plugins in test_all_plugins.py`
  - `plugins/tests/test_all_plugins.py`: 11 yeni eklentinin meta verilerinin eklenmesi, yaşam döngüsü ve SHA-256 kanıt bütünlüğü doğrulaması.
- [ ] **Commit 26:** `test(plugins/regression): verify double-cycle idempotent execution and zero-residue across 19 plugins`
  - `plugins/tests/test_all_plugins.py`: 19 eklentinin ardışık iki kez çalıştırılarak hedef sistem durumunda hiçbir mutasyon ve kalıntı bırakmadığının teyidi.

#### Blok 14: Uçtan Uca Duman Kabul Testi, Sürüm Onayı ve CHANGELOG Güncellemesi
- [ ] **Commit 27:** `test(smoke): implement comprehensive scripts/phase13_acceptance_smoke_test.sh automation`
  - `scripts/phase13_acceptance_smoke_test.sh`: 19 eklentinin katalog taraması, CLI validasyonu, dry-run, iki katmanlı cleanup testi, WORM kanıt doğrulama ve PostgreSQL 5099 ACID defter denetimini tek komutta icra eden 8 adımlı kabul betiği.
- [ ] **Commit 28:** `docs(release): compile Phase 13 production readiness sign-off and update CHANGELOG.md`
  - `CHANGELOG.md` güncellemesi, Faz 13 başarı metrikleri ve sürüm kabul mührü.

---

## 5. Doğrulama Ölçütleri ve Başarı Kriterleri (Strict KPIs)

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) ilkeleri gereğince başarı kriterleri tavizsiz, ölçülebilir ve ampirik olacaktır:

| Kontrol Noktası / Kapı | Kabul Kriteri (KPI) | Hata Eşiği | Doğrulama Mekanizması |
| :--- | :--- | :--- | :--- |
| **LSASS Diske Döküm Yasağı** | **0 bayt disk dökümü** | **1 bayt .dmp = ANINDA RET** | `OpenProcess` handle denetimi; dosya sistemi write hook denetimi |
| **Kalıntı Bırakmama (Zero Residue)** | **%100 Sıfır Kalıntı** | **1 adet yetim dosya/kayıt = RET** | Test öncesi ve sonrası OS dosya sistemi ve kayıt defteri diff denetimi |
| **İki Katmanlı Cleanup Güvencesi** | **%100 Başarılı Rollback** | **1 adet başarısız cleanup = RET** | İstisna fırlatılan testlerde dahi `cleanup_commands` OS denetimi |
| **DNS Tünelleme Paket Tavanı** | **En fazla 3 paket ($N=3$)** | **> 3 paket = RET** | Yerel soket ve DNS yakalayıcı sayaç doğrulaması |
| **RDP / SMB Ağ Kirliliği** | **0 oturum / 0 dosya kopyalama** | **1 dosya transferi = RET** | Yalnızca sentetik PDU el sıkışması; anında TCP RST doğrulaması |
| **Eklenti İdempotence Oranı** | **%100 Başarı (38/38 Koşum)** | **1 hata = RET** | 19 eklentinin ardışık 2 kez çalıştırılmasında tam tutarlılık |
| **Kanıt SHA-256 Mühürleme** | **%100 Eşleşme** | **1 hash uyuşmazlığı = RET** | Toplanan JSON kanıtlarının WORM defteri SHA-256 zinciri doğrulaması |
| **PostgreSQL Port Kuralı** | **Port 5099** | **5432 = MUTLAK İHLAL** | CI ve yerel test ortamında veritabanı port doğrulaması |
| **CLI Tek Satır İcra Hızı** | **< 3 saniye / eklenti** | **> 10 saniye = RET** | `rico test run <plugin-id>` komutunun mikrosaniye profili |

---

## 6. Güvenlik, Hata Modları ve Fail-Closed Garantileri

1. **Kesinlikle Yıkıcı Olmayan İcra (Non-Destructive Principle):**  
   Hiçbir eklenti sistemdeki kullanıcı dosyalarını şifreleyemez, silemez, işletim sistemi konfigürasyonunu kalıcı olarak değiştiremez veya çekirdek düzeyinde kanca (kernel hook) atamaz.
2. **Kimlik Bilgisi İzolasyonu:**  
   `T1003.001`, `T1003.008` ve `T1555.003` eklentileri gerçek kullanıcı parolalarını asla bellekten çekip Control Plane'e veya ağa sızdırmaz. Yalnızca erişim yetkisini (Permission / Handle Status) ve güvenlik mekanizmasının (EDR/ACL) yanıtını kanıt olarak raporlar.
3. **Fail-Closed Kapsam ve Zaman Aşımı:**  
   Bir eklenti hedef sisteme erişirken onaylı kapsam (CIDR / IP) dışına çıkamaz. Tanımlanan zaman aşımı (`timeout_seconds`, azami 15 sn) aşıldığında C Runner watchdog'u süreci derhal `SIGKILL` ile sonlandırır ve 2. Katman `cleanup_commands` infazcısını tetikler.
4. **Çift Döngülü Doğrulama (Double-Cycle Idempotence):**  
   Her eklenti art arda iki kez çalıştırıldığında (`Run 1 -> Cleanup 1 -> Run 2 -> Cleanup 2`), sistem durumu ikinci koşumda birinci koşumla %100 özdeş olmalıdır.

---

## 7. Duman Testi Betiği Mimarisi (`scripts/phase13_acceptance_smoke_test.sh`)

Faz 13'ün kabulü için geliştirilecek duman testi betiği aşağıdaki 8 adımı ardışık ve fail-closed olarak icra eder:

```bash
#!/usr/bin/env bash
# scripts/phase13_acceptance_smoke_test.sh
# =============================================================================
# Rric00 (Rico) - Phase 13 Enterprise MITRE ATT&CK Acceptance Smoke Test
# GEMINI.md Compliance: Fail-Closed, Zero-Residue, 100% Reversible, Port 5099
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

echo "========================================================================"
echo "🛡️  STARTING RRICO PHASE 13 EXTENDED MITRE ATT&CK ACCEPTANCE SMOKE TEST"
echo "========================================================================"

echo "=== [STEP 1/8] Verifying Unified CLI and 19-Plugin Catalog Indexing ==="
./bin/rico version
./bin/rico plugin list
PLUGIN_COUNT=$(./bin/rico plugin list | grep -E "T10|T15" | wc -l)
if [ "$PLUGIN_COUNT" -ge 19 ]; then
    echo "✓ 19 enterprise plugins successfully indexed in catalog ($PLUGIN_COUNT detected)."
else
    echo "❌ Expected at least 19 plugins in catalog, found $PLUGIN_COUNT."
    exit 1
fi

echo "=== [STEP 2/8] Validating Declarative YAML Manifests and Safety Contracts ==="
for plugin_dir in plugins/*/*/; do
    if [ -f "${plugin_dir}plugin.yaml" ]; then
        echo "Validating schema: ${plugin_dir}plugin.yaml ..."
        ./bin/rico plugin validate --manifest "${plugin_dir}plugin.yaml"
    fi
done
echo "✓ All plugin manifests passed strict schema and safety contract validation."

echo "=== [STEP 3/8] Executing Two-Layer Cleanup and Rollback Coordinator Unit Tests ==="
pytest plugins/tests/test_cleanup_coordinator.py -v
echo "✓ SDK two-layer rollback coordinator verified under simulated crash conditions."

echo "=== [STEP 4/8] Executing Credential Access Suite (T1003.008 Linux / Mock LSASS) ==="
pytest plugins/credential_access/ -v
echo "✓ Credential access suite passed with 0 disk dump and zero credential leak."

echo "=== [STEP 5/8] Executing Lateral Movement Socket & Handshake Suite ==="
pytest plugins/lateral_movement/ -v
echo "✓ Lateral movement suite passed with immediate TCP RST and zero session leak."

echo "=== [STEP 6/8] Executing Persistence Suite and Rollback Verification ==="
pytest plugins/persistence/ -v
echo "✓ Persistence suite passed with 100% rollback and zero system residual."

echo "=== [STEP 7/8] Executing C2 & Exfiltration Canary Suite (DNS N=3 Cap) ==="
pytest plugins/c2/ plugins/exfiltration/ -v
echo "✓ C2 & Exfiltration suite passed with strict packet cap and zero data leak."

echo "=== [STEP 8/8] Executing Complete 19-Plugin Double-Cycle Idempotency Suite ==="
pytest plugins/tests/test_all_plugins.py -v
echo "✓ All 19 enterprise plugins passed double-cycle idempotent execution (38/38 PASS)."

echo "========================================================================"
echo "🎉 ALL PHASE 13 EXTENDED MITRE ATT&CK GATES VERIFIED SUCCESSFULLY!"
echo "========================================================================"
```

---

## 8. Faz 13 Kabul Beyanı ve Taahhütname

Bu uygulama planında belirtilen tüm teknik şartlar, commit sıralamaları ve kapı kuralları, kök dizindeki [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) belgesine %100 uyumludur. 

Faz 13 tamamlandığında:
1. Rric00 platformu 19 adet kurumsal MITRE ATT&CK doğrulama tekniğine sahip olacaktır.
2. Kimlik erişim denetimlerinde asla diske bellek dökümü (`.dmp`) yazılmayacaktır.
3. İki katmanlı temizlik mekanizmasıyla hedef sistemde sıfır kalıntı bırakılacaktır.
4. Yanal hareket, C2 ve sızıntı testleri ağ segmentasyonu ve EDR telemetrisini zararsız sentetik kanaryalarla ölçecektir.
5. Tüm kanıtlar WORM defteri üzerinde SHA-256 hash zinciriyle mühürlenecektir.
