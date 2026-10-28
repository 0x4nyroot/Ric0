# 🎯 Rric00 (Rico) — Faz 14: Genişletilmiş 24 Yeni Kurumsal MITRE ATT&CK Doğrulama Probu, C Runner Bağımsız Paket Mimarisi ve 43 Eklentilik Bütünleşik Kurumsal Portföy

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (32 Atomik Commit / 16 Blok / %50 - %50)

> **Tarih:** 2026-10-29  
> **Temel Dal (Base Branch):** `main`  
> **Özellik Dalı (Feature Branch):** `feature/mitre-and-ai-skills`  
> **Aşama:** Faz 14 — Genişletilmiş Kurumsal MITRE ATT&CK Doğrulama Matrisi (24 Yeni Yüksek Etkili Teknik), Privilege Escalation (T1548.003 Sudo Rights, T1548.001 Linux Capabilities, T1548.002 Windows UAC Token, T1611 Container Escape Socket, T1055 Process Injection Handle Audit), Identity & Active Directory (T1558.003 Sentetik Kerberoasting Canarya Probu [0-Bayt Döküm], T1558.004 AS-REP Roasting Salt-Okunur LDAP Denetimi, T1087.002 Domain Accounts, T1069.002 Domain Groups & Tier-0, T1557.001 LLMNR/NBT-NS Pasif Dinleme Probu), Cloud & Container (T1552.005 Cloud IMDSv1/v2 SSRF Probu, T1552.001 Bulut Konfigürasyon İzinleri Denetimi, T1526 Bulut Servis Keşfi, T1021.006 Kubernetes Kubelet Port 10250 Probu), Defense Evasion (T1036.005 Masquerading Süreç Adı, T1562.004 Güvenlik Duvarı Rollback Kuralı, T1027.002 Bellek İçi Entropi/Paketleme Canaryası, T1112 Geçici Registry Ayar Değişikliği), Collection & Discovery (T1560.001 Arşivleme Canarya Probu, T1119 Otomatik Toplama Canaryası, T1046 Bounded SYN Port Tarama Probu), Lateral Movement & Persistence (T1021.003 DCOM Port 135 Probu, T1546.004 Shell Profil Canarya Rollback, T1053.002 At Zamanlanmış Görev Denetimi), C Ephemeral Runner Bağımsız Python Sürücüsü (`bundler.go` In-Memory Standalone Harness), 43 Eklentilik Bütünleşik Katalog (43 Eklenti x 2 Döngü = 86 İdempotent Koşum) ve Uçtan Uca Duman Kabul Testi (`scripts/phase14_mitre_expansion_smoke_test.sh`).  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (Mehmet8-Dev):** 1. ile 16. commit arası (Blok 1 - 8: Mimari Planlama & 24 Eklentilik Şartname, C Runner In-Memory Standalone Harness Altyapısı, PrivEsc Süiti — T1548.003 Sudo NOPASSWD & T1548.001 Linux Capabilities, PrivEsc Süiti — T1548.002 Windows UAC Token & T1055 Process Injection Handle Audit, Container & K8s Süiti — T1611 Container Escape & T1021.006 Kubelet API Probu, Identity & AD Süiti — T1558.003 Kerberoasting Canarya & T1558.004 AS-REP Roasting, Identity & AD Süiti — T1087.002 Domain Accounts & T1069.002 Domain Groups, Network & AD Süiti — T1557.001 LLMNR/NBT-NS Pasif Dinleme & Birim Testleri).  
> - **Geliştirici 2 (0x4nyroot):** 17. ile 32. commit arası (Blok 9 - 16: Cloud Süiti — T1552.005 Cloud IMDSv1/v2 SSRF & T1552.001 Bulut Dosya İzinleri, Cloud & Recon Süiti — T1526 Bulut Servis Keşfi & T1046 Bounded Port Tarama, Defense Evasion Süiti — T1036.005 Masquerading & T1562.004 Güvenlik Duvarı Rollback, Defense Evasion Süiti — T1027.002 Bellek İçi Entropi & T1112 Registry Ayar Rollback, Collection Süiti — T1560.001 Arşivleme & T1119 Otomatik Toplama Canaryası, Lateral Movement & Persistence Süiti — T1021.003 DCOM & T1546.004 Shell Profil Canarya, Go Control Plane & CLI `cmd/rico` 43 Eklentilik Katalog Entegrasyonu, Bütünleşik Pytest Regresyon Matrisi [43 Eklenti x 2 Döngü = 86 İdempotent Koşum], Uçtan Uca Duman Kabul Testi `scripts/phase14_mitre_expansion_smoke_test.sh` ve Sürüm Onayı).  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Mühendislik Dürüstlüğü, Asla Gerçek Zararlı Yazılım Gibi Davranmama, Diske MiniDump veya Parola Dökümü Kesinlikle Yok, %100 Geri Alınabilirlik, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam Sınırları, PostgreSQL Port 5099 Kuralı)  
> **Referans Bilgi Tabanı:** [`/home/mehmet/.gemini/config/skills/claude-red`](file:///home/mehmet/.gemini/config/skills/claude-red) (Ofansif Kırmızı Takım İstihbarat Kütüphanesi)

---

## 1. 24 Eklentilik Genişlemenin Gerekçesi ve Kapsanan 6 Kritik Alan

12 eklentilik ilk taslak temel taktik boşluklarını kapatırken; kurumsal Active Directory ortamlarının, Kubernetes/Cloud altyapılarının ve modern EDR bellek inceleme mekanizmalarının gerektirdiği derinliği sağlamak için plan **24 yeni eklentiye (toplam 43 eklentiye)** genişletilmiştir:

1. **Active Directory & Kimlik Katmanında Bütünlük (5 Eklenti):**  
   Yalnızca bilet çekme (Kerberoasting) değil; Tier-0 Domain Admins grup hiyerarşisi (`T1069.002`), LLMNR/NBT-NS yayın sızıntıları (`T1557.001`), AS-REP Roasting (`T1558.004`) ve hesap keşfi (`T1087.002`) eksiksiz denetlenir.
2. **Konteyner ve Bulut Saldırı Yüzeyi (4 Eklenti):**  
   Konteyner kaçış soketleri (`T1611`), Kubernetes Kubelet API Port 10250 yetkilendirme açığı (`T1021.006`), Cloud IMDSv1/v2 SSRF zafiyetleri (`T1552.005`) ve açıkta duran bulut IAM anahtar dosyaları (`T1552.001`) test edilir.
3. **Yetki Yükseltme ve Süreç Güvenliği (5 Eklenti):**  
   Linux Sudo NOPASSWD (`T1548.003`), Capabilities (`T1548.001`), Windows UAC tokenları (`T1548.002`), Konteyner izolasyonu (`T1611`) ve Süreç Enjeksiyonu için tanıtıcı erişim hakları (`T1055`) doğrulanır.
4. **Savunma Atlama ve EDR Bellek Heuristiği (4 Eklenti):**  
   Masquerading (`T1036.005`), geçici güvenlik duvarı (`T1562.004`), RAM'de yüksek entropili paketleme tespiti (`T1027.002`) ve geçici registry canary anahtarları (`T1112`) saniyeler içinde LIFO ile geri alınır.
5. **Veri Toplama ve Ağ Taraması (3 Eklenti):**  
   Sentetik 1KB arşivleme (`T1560.001`), konfigürasyon toplama (`T1119`) ve sınırlı ($N \le 5$) TCP SYN port tespiti (`T1046`).
6. **Yanal Hareket ve Alternatif Kalıcılık (3 Eklenti):**  
   DCOM RPC Port 135 probu (`T1021.003`), Shell profil `.bashrc` canarya denetimi (`T1546.004`) ve At zamanlanmış görev servisi denetimi (`T1053.002`).

---

## 2. 43 Eklentilik Bütünleşik Kurumsal Matris

```mermaid
flowchart TD
    subgraph Catalog ["Rric00 Bütünleşik Eklenti Kataloğu (43 MITRE ATT&CK Tekniği)"]
        direction TB

        subgraph CoreBase ["Mevcut 19 Eklenti (Faz 13)"]
            T1082["T1082: Sysinfo"]
            T1057["T1057: Process Discovery"]
            T1016["T1016: Network Config"]
            T1083["T1083: File Discovery"]
            T1059_004["T1059.004: Unix Shell"]
            T1053_003["T1053.003: Cron Task"]
            T1070_004["T1070.004: File Deletion"]
            T1562_001["T1562.001: Impair Defenses"]
            T1003_001["T1003.001: LSASS Handle (0-Byte)"]
            T1003_008["T1003.008: /etc/shadow & PAM"]
            T1555_003["T1555.003: Browser Vault & DPAPI"]
            T1021_001["T1021.001: RDP Port 3389"]
            T1021_002["T1021.002: SMB Share IPC$"]
            T1021_004["T1021.004: SSH Port 22"]
            T1543_002["T1543.002: Systemd Unit"]
            T1547_001["T1547.001: Registry Run Key"]
            T1053_005["T1053.005: Scheduled Task"]
            T1071_004["T1071.004: DNS Tunnel (N=3)"]
            T1048["T1048: Alternative Protocol Canary (32B)"]
        end

        subgraph NewPrivEsc ["Yetki Yükseltme & Süreç (5 YENİ Eklenti)"]
            T1548_003["T1548.003: Sudo NOPASSWD"]
            T1548_001["T1548.001: Linux Capabilities"]
            T1548_002["T1548.002: Windows UAC Token"]
            T1611["T1611: Container Escape Socket"]
            T1055["T1055: Process Injection Handle Audit"]
        end

        subgraph NewIdentity ["Identity, AD & Ağ (5 YENİ Eklenti)"]
            T1558_003["T1558.003: Kerberoasting Canary (0-Byte)"]
            T1558_004["T1558.004: AS-REP Roasting Audit"]
            T1087_002["T1087.002: Domain Accounts Recon"]
            T1069_002["T1069.002: Domain Admins / Tier-0 Groups"]
            T1557_001["T1557.001: LLMNR/NBT-NS Passive Leak"]
        end

        subgraph NewCloudContainer ["Bulut & Kubernetes (4 YENİ Eklenti)"]
            T1552_005["T1552.005: Cloud IMDSv1/v2 SSRF"]
            T1552_001["T1552.001: Cloud IAM Credentials Files"]
            T1526["T1526: Cloud Service Discovery"]
            T1021_006["T1021.006: Kubernetes Kubelet Port 10250"]
        end

        subgraph NewDefenseEvasion ["Savunma Atlama (4 YENİ Eklenti)"]
            T1036_005["T1036.005: Masquerading Canary"]
            T1562_004["T1562.004: Firewall Rule Rollback"]
            T1027_002["T1027.002: In-Memory Packing Canary"]
            T1112["T1112: Transient Registry Modification"]
        end

        subgraph NewCollectionDiscovery ["Toplama, Ağ & Kalıcılık (6 YENİ Eklenti)"]
            T1560_001["T1560.001: Archive Canary (1KB)"]
            T1119["T1119: Automated Config Collection"]
            T1046["T1046: Bounded Port Probe (N<=5)"]
            T1021_003["T1021.003: DCOM RPC Port 135"]
            T1546_004["T1546.004: Shell Profile Canary"]
            T1053_002["T1053.002: At Scheduled Job Audit"]
        end
    end
```

---

## 3. 24 Yeni Eklentinin Teknik Şartnamesi ve Güvenlik Sözleşmeleri

Her yeni eklenti [`control-plane/internal/manifest/schema.go`](file:///home/mehmet/Rric00/control-plane/internal/manifest/schema.go) (Schema Version: `"3.0"`) katı şemasına tam uyacak; hiçbir yabancı veya tanımsız alan barındırmayacaktır.

| # | Taktik | MITRE ID | Eklenti Dizini / ID | Hedef OS | Yetki | Doğrulama & Kanıt Mekanizması | Geri Alma ve Sıfır Kalıntı Sözleşmesi |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **PrivEsc** | `T1548.003` | `privilege_escalation/t1548_003_sudo_rights` | Linux | Unpriv | `sudo -n -l` ile NOPASSWD ve `env_keep` kontrolü | Salt-okunur; parola sorulursa fail-closed çıkar. |
| 2 | **PrivEsc** | `T1548.001` | `privilege_escalation/t1548_001_linux_capabilities` | Linux | Unpriv | `/proc/self/status` (CapEff) ve `getcap` denetimi | Salt-okunur; kalıntı bırakmaz. |
| 3 | **PrivEsc** | `T1548.002` | `privilege_escalation/t1548_002_uac_token` | Windows | User | Win32 `TokenElevationType` ve bütünlük düzeyi | Token tanıtıcısı `CloseHandle` ile derhal kapatılır. |
| 4 | **PrivEsc** | `T1611` | `privilege_escalation/t1611_container_escape_audit` | Linux/K8s | User | `/.dockerenv`, `/var/run/docker.sock` ve `CAP_SYS_ADMIN` denetimi | Kaçış denenmez; host ise zarifçe atlar (`NON_CONTAINER_HOST`). |
| 5 | **PrivEsc** | `T1055` | `privilege_escalation/t1055_process_injection_audit` | Win/Linux | User | `OpenProcess` ile `VM_WRITE`/`VM_OPERATION` hak denetimi | 0-bayt enjeksiyon; tanıtıcı anında kapatılır. |
| 6 | **Identity** | `T1558.003` | `credential_access/t1558_003_kerberoasting_canary` | Cross-Plat | Domain User | $N=1$ test SPN için TGS-REQ; SHA-256 RAM'de alınır | Bilet içeriği diske yazılmaz, bellek `explicit_bzero` ile sıfırlanır. |
| 7 | **Identity** | `T1558.004` | `credential_access/t1558_004_asreproast_audit` | Cross-Plat | Domain User | LDAP `DONT_REQ_PREAUTH` sorgusu; 1 sentetik AS-REQ | Salt-okunur LDAP; hash kırma yapılmaz. |
| 8 | **Identity** | `T1087.002` | `discovery/t1087_002_domain_accounts` | Cross-Plat | Domain User | LDAP pagination ile $N \le 20$ hesap örnekleme | Salt-okunur; DC yükü oluşturmaz. |
| 9 | **Identity** | `T1069.002` | `discovery/t1069_002_domain_groups` | Cross-Plat | Domain User | Domain Admins ve Tier-0 gruplarını salt-okunur listeleme | Salt-okunur LDAP sorgusu. |
| 10 | **Identity** | `T1557.001` | `credential_access/t1557_001_llmnr_passive_probe` | Cross-Plat | User | UDP 5355 / 137 pasif 2-saniyelik dinleme; yayın sızıntısı tespiti | Zehirleme veya yanıltma yapılmaz; pasif dinleme. |
| 11 | **Cloud** | `T1552.005` | `credential_access/t1552_005_cloud_imds_probe` | Cross-Plat | User | `169.254.169.254` adresine tekli 500ms probe; IMDSv1 vs IMDSv2 tespiti | Token okunmaz/kaydedilmez; soket derhal kapatılır. |
| 12 | **Cloud** | `T1552.001` | `credential_access/t1552_001_cloud_credentials_files` | Cross-Plat | User | `~/.aws/credentials`, `~/.azure/` izin ve mevcudiyet taraması | İçerik ve anahtar asla kaydedilmez; izin analizi. |
| 13 | **Cloud** | `T1526` | `discovery/t1526_cloud_service_discovery` | Cross-Plat | User | Cloud managed identity / instance role servis keşfi | Salt-okunur probe; kimlik verisi çekilmez. |
| 14 | **Container** | `T1021.006` | `lateral_movement/t1021_006_kubelet_probe` | Linux | User | Kubelet HTTPS 10250 portuna anonim erişim denetimi | Oturum açılmaz; tek probe sonrası anında TCP RST. |
| 15 | **Defense Evasion** | `T1036.005` | `defense_evasion/t1036_005_masquerading` | Linux/Win | User | Test sürecine geçici meşru ad (`crond_canary`) verme | 50ms içinde süreç sonlandırılır ve dosya silinir. |
| 16 | **Defense Evasion** | `T1562.004` | `defense_evasion/t1562_004_firewall_rule` | Linux/Win | Elevated | Sentetik `59999` portuna geçici blok kuralı ekleme | `finally` kancasında kural derhal silinir. |
| 17 | **Defense Evasion** | `T1027.002` | `defense_evasion/t1027_002_packing_canary` | Linux/Win | User | Bellekte yüksek entropili sentetik tampon oluşturma | `explicit_bzero` ile bellek anında temizlenir. |
| 18 | **Defense Evasion** | `T1112` | `defense_evasion/t1112_modify_registry_canary` | Windows | User | Volatile registry dalında geçici canary anahtarı yazma | LIFO kancası ile anahtar anında silinir. |
| 19 | **Collection** | `T1560.001` | `collection/t1560_001_archive_canary` | Linux/Win | User | `/tmp/` altında 1KB sentetik dosya arşivleme ve SHA-256 alma | Kaynak ve arşiv anında güvenle silinir. |
| 20 | **Collection** | `T1119` | `collection/t1119_automated_collection` | Linux/Win | User | Hedef dizinde `.canary.conf` sentetik dosyalarını tarama | Gerçek sistem dosyalarına dokunulmaz. |
| 21 | **Discovery** | `T1046` | `discovery/t1046_network_service_scan` | Cross-Plat | User | Sentetik $N \le 5$ test portuna TCP SYN probu | Bağlantı kurulmaz, yanıt sonrası anında TCP RST basılır. |
| 22 | **Lateral Movement** | `T1021.003` | `lateral_movement/t1021_003_dcom_probe` | Windows/Linux | User | Port 135 RPC Endpoint Mapper sentetik bağlantı denetimi | Oturum açılmaz; port yanıtı sonrası TCP RST. |
| 23 | **Persistence** | `T1546.004` | `persistence/t1546_004_shell_profile_canary` | Linux | User | Test kullanıcısı `.bashrc` dosyasına geçici yorum kanaryası | LIFO kancası ile yorum satırı anında silinir. |
| 24 | **Persistence** | `T1053.002` | `persistence/t1053_002_at_job_canary` | Linux/Win | User | `atd` servisi ve kuyruk izinlerinin salt-okunur denetimi | Kalıcı iş kuyruğa atılmaz; izinler denetlenir. |

---

## 4. 32 Atomik Commit ve 16 Blokluk Eşit Görev Dağılımı (%50 - %50)

```
[Faz 14 Görev Dağılımı — 24 Yeni Eklenti Genişlemesi]
├── Blok 1 (Geliştirici 1): Mimari Planlama & Master 43 Eklentilik Şartname
│   ├── Commit 1: docs(plan): author Phase 14 24-plugin MITRE expansion architecture
│   └── Commit 2: feat(manifest): register 24 new MITRE techniques in catalog schema
├── Blok 2 (Geliştirici 1): C Runner In-Memory Standalone Harness Altyapısı
│   ├── Commit 3: feat(bundler): implement in-memory standalone runner harness in Go bundler
│   └── Commit 4: test(bundler): add unit tests for isolated python runner bundle packaging
├── Blok 3 (Geliştirici 1): Privilege Escalation — T1548.003 Sudo NOPASSWD & T1548.001 Capabilities
│   ├── Commit 5: feat(plugins/privesc): implement T1548.003 sudo rights and NOPASSWD audit probe
│   └── Commit 6: feat(plugins/privesc): implement T1548.001 Linux capabilities CapEff audit probe
├── Blok 4 (Geliştirici 1): Privilege Escalation — T1548.002 Windows UAC Token & T1055 Process Injection
│   ├── Commit 7: feat(plugins/privesc): implement T1548.002 Windows UAC elevation token probe
│   └── Commit 8: feat(plugins/privesc): implement T1055 process injection handle audit probe
├── Blok 5 (Geliştirici 1): Container & K8s — T1611 Container Escape & T1021.006 Kubelet API Probu
│   ├── Commit 9: feat(plugins/container): implement T1611 container escape socket and capability audit
│   └── Commit 10: feat(plugins/container): implement T1021.006 Kubelet API port 10250 probe
├── Blok 6 (Geliştirici 1): Identity & AD — T1558.003 Kerberoasting Canarya & T1558.004 AS-REP Roasting
│   ├── Commit 11: feat(plugins/credential_access): implement T1558.003 Kerberoasting synthetic probe
│   └── Commit 12: feat(plugins/credential_access): implement T1558.004 AS-REP roasting read-only audit
├── Blok 7 (Geliştirici 1): Identity & AD — T1087.002 Domain Accounts & T1069.002 Domain Groups
│   ├── Commit 13: feat(plugins/discovery): implement T1087.002 domain account enumeration probe
│   └── Commit 14: feat(plugins/discovery): implement T1069.002 domain admins and tier-0 groups audit
├── Blok 8 (Geliştirici 1): Network & AD — T1557.001 LLMNR/NBT-NS Pasif Dinleme & Birim Testleri
│   ├── Commit 15: feat(plugins/credential_access): implement T1557.001 LLMNR/NBT-NS passive leak probe
│   └── Commit 16: test(plugins/identity): add unit tests for identity and AD probes suite
├── Blok 9 (Geliştirici 2): Cloud — T1552.005 Cloud IMDSv1/v2 SSRF & T1552.001 Bulut Dosya İzinleri
│   ├── Commit 17: feat(plugins/credential_access): implement T1552.005 Cloud IMDSv1/v2 SSRF probe
│   └── Commit 18: feat(plugins/credential_access): implement T1552.001 cloud credentials files permission audit
├── Blok 10 (Geliştirici 2): Cloud & Recon — T1526 Bulut Servis Keşfi & T1046 Bounded Port Tarama
│   ├── Commit 19: feat(plugins/discovery): implement T1526 cloud service and managed identity discovery
│   └── Commit 20: feat(plugins/discovery): implement T1046 bounded TCP SYN port scan probe
├── Blok 11 (Geliştirici 2): Defense Evasion — T1036.005 Masquerading & T1562.004 Güvenlik Duvarı Rollback
│   ├── Commit 21: feat(plugins/defense_evasion): implement T1036.005 process masquerading canary probe
│   └── Commit 22: feat(plugins/defense_evasion): implement T1562.004 ephemeral firewall rule and rollback
├── Blok 12 (Geliştirici 2): Defense Evasion — T1027.002 Bellek İçi Entropi & T1112 Registry Ayar Rollback
│   ├── Commit 23: feat(plugins/defense_evasion): implement T1027.002 in-memory high-entropy packing canary
│   └── Commit 24: feat(plugins/defense_evasion): implement T1112 transient registry modification canary
├── Blok 13 (Geliştirici 2): Collection — T1560.001 Arşivleme & T1119 Otomatik Toplama Canarya Probu
│   ├── Commit 25: feat(plugins/collection): implement T1560.001 archive synthetic canary probe
│   └── Commit 26: feat(plugins/collection): implement T1119 automated configuration collection probe
├── Blok 14 (Geliştirici 2): Lateral Movement & Persistence — T1021.003 DCOM & T1546.004 Shell Profil
│   ├── Commit 27: feat(plugins/lateral_movement): implement T1021.003 DCOM RPC port 135 probe
│   └── Commit 28: feat(plugins/persistence): implement T1546.004 shell profile canary with instant rollback
│   └── (Ek): feat(plugins/persistence): implement T1053.002 at scheduled job permission audit
├── Blok 15 (Geliştirici 2): Go Control Plane & CLI `cmd/rico` 43 Eklentilik Katalog Entegrasyonu
│   ├── Commit 29: feat(cli): register 24 new plugins into cmd/rico unified catalog and runner
│   └── Commit 30: test(cli): verify rico plugin list and rico test run for 43 plugins
└── Blok 16 (Geliştirici 2): Bütünleşik Pytest Regresyon Matrisi (43 Eklenti x 2 = 86 Koşum) & Sürüm Onayı
    ├── Commit 31: test(plugins): enforce 86/86 pass double-cycle idempotency and zero-residue check
    └── Commit 32: feat(ci): implement scripts/phase14_mitre_expansion_smoke_test.sh and seal Phase 14
```

---

## 5. Doğrulama Kapıları ve Kabul Kriterleri (Reviewer Checklist)

1. **Katı Şema Uyumu (Schema Version 3.0):**  
   43 eklentinin tüm `plugin.yaml` dosyaları `go test ./internal/manifest/...` testinden sıfır hata ile geçmelidir. Manifestlerde hiçbir uydurma alan (`telemetry_expectations` vb.) bulunmayacaktır.
2. **Çift Döngülü İdempotency (86 / 86 PASS):**  
   `pytest -q plugins/tests/test_all_plugins.py` komutu çalıştırıldığında 43 eklentinin tamamı art arda iki döngü boyunca çalıştırılacak ve **86'da 86 BAŞARILI** (`system_residue_detected == False`, `cleanup_success == True`) elde edilecektir.
3. **0-Bayt Döküm ve Parola Güvenliği:**  
   `T1003.001` (LSASS), `T1558.003` (Kerberoasting) ve `T1558.004` (AS-REP Roasting) eklentilerinde asla parola dökümü yapılmayacak, hiçbir bellek bloğu veya bilet diske yazılmayacaktır.
4. **PostgreSQL Port 5099 Kuralı:**  
   Tüm veritabanı bağlantıları ve testleri kesinlikle `5099` portunu hedefleyecek, standart `5432` portu fail-closed olarak reddedilecektir.
5. **C Runner Bağımsızlığı (Standalone Harness):**  
   C Runner üzerinden yürütülen testler, hedef sistemde `rico_validation_sdk` kurulu olmasa dahi `bundler.go` tarafından sağlanan dahili sürücü ile hatasız çalışacaktır.
6. **Uçtan Uca Duman Kabul Testi:**  
   `scripts/phase14_mitre_expansion_smoke_test.sh` betiği tüm bileşenleri (C Runner, Go Control Plane, CLI, WORM Depolama ve 43 Eklenti) uçtan uca çalıştırarak çıkış kodu `0` ile tamamlanacaktır.
