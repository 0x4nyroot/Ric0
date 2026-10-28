# 🎯 Rric00 (Rico) — Faz 14: Genişletilmiş 12 Yeni Kurumsal MITRE ATT&CK Doğrulama Probu, C Runner Bağımsız Paket Mimarisi ve 31 Eklentilik Bütünleşik Katalog

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (28 Atomik Commit / 14 Blok / %50 - %50)

> **Tarih:** 2026-10-29  
> **Temel Dal (Base Branch):** `main` (PR #4 — Faz 8–13 Enterprise Hardening entegrasyonu tamamlandı, Commit: `fe4978b`)  
> **Özellik Dalı (Feature Branch):** `feature/phase14-mitre-expansion`  
> **Aşama:** Faz 14 — Genişletilmiş Kurumsal MITRE ATT&CK Doğrulama Matrisi (12 Yeni Yüksek Etkili Teknik), Privilege Escalation (T1548.003 Sudo Rights & NOPASSWD Audit, T1548.001 Linux Capabilities & CapEff Audit, T1548.002 Windows UAC Token Elevation Audit), Identity & Active Directory (T1558.003 Sentetik Kerberoasting Canlı Bilet Probu [0-Bayt Döküm / Diske Yazım Yok], T1558.004 AS-REP Roasting Salt-Okunur LDAP Denetimi, T1087.002 Domain Accounts Sınırlı Enumeration Probu), Container & Cloud (T1611 Container Escape ve Hassas Soket /proc İnceleme Probu, T1552.005 Cloud IMDSv1/v2 SSRF Zafiyet Probu), Defense Evasion (T1036.005 Masquerading Süreç Adı Doğrulaması, T1562.004 Geçici Güvenlik Duvarı Kuralı ve Kesin Rollback), Collection (T1560.001 Sentetik Arşivleme ve SHA-256 Doğrulaması, T1119 Otomatik Hassas Konfigürasyon Toplama Probu), C Ephemeral Runner için Bağımsız Python Harness Paketleyicisi (`bundler.go` In-Memory Standalone Driver), 31 Eklentilik Bütünleşik Katalog (31 Eklenti x 2 Döngü = 62 İdempotent Koşum) ve Uçtan Uca Duman Kabul Testi (`scripts/phase14_mitre_expansion_smoke_test.sh`).  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (Mehmet8-Dev):** 1. ile 14. commit arası (Blok 1 - 7: Mimari Planlama & Master Şartname Senkronizasyonu, C Ephemeral Runner Standalone Python Harness Altyapısı, Privilege Escalation Süiti — T1548.003 Sudo NOPASSWD & T1548.001 Linux Capabilities, Privilege Escalation Süiti — T1548.002 Windows UAC Elevation Token & Birim Testleri, Identity & AD Süiti — T1558.003 Sentetik Kerberoasting Canarya Probu, Identity & AD Süiti — T1558.004 AS-REP Roasting & T1087.002 Domain Hesapları, Container Süiti — T1611 Container Escape & Soket Denetimi).  
> - **Geliştirici 2 (0x4nyroot):** 15. ile 28. commit arası (Blok 8 - 14: Cloud Süiti — T1552.005 Cloud Metadata IMDSv1/v2 SSRF Probu, Defense Evasion Süiti — T1036.005 Masquerading & T1562.004 Güvenlik Duvarı Rollback Probu, Collection Süiti — T1560.001 Arşivleme & T1119 Otomatik Toplama Canarya Probu, Go Control Plane & CLI `cmd/rico` 31 Eklentilik Katalog Entegrasyonu, WORM Nesne Depolama ve PostgreSQL Port 5099 Entegrasyon Testleri, Bütünleşik Pytest Regresyon Matrisi [31 Eklenti x 2 Döngü = 62 İdempotent Koşum], Uçtan Uca Duman Kabul Testi `scripts/phase14_mitre_expansion_smoke_test.sh` ve Faz 14 Sürüm Onayı).  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Mühendislik Dürüstlüğü, Asla Gerçek Zararlı Yazılım Gibi Davranmama, Diske MiniDump veya Parola Dökümü Kesinlikle Yok, %100 Geri Alınabilirlik, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam Sınırları, PostgreSQL Port 5099 Kuralı)  
> **Referans Bilgi Tabanı:** [`/home/mehmet/.gemini/config/skills/claude-red`](file:///home/mehmet/.gemini/config/skills/claude-red) (Ofansif Kırmızı Takım İstihbarat Kütüphanesi)

---

## 1. Faz 14 Kapsamının Gerekçesi ve Çözülen 6 Sistemik Mimari İhtiyaç

Rric00 platformu, Faz 13 itibarıyla 19 adet atomik eklentiyi devreye almış; Discovery, Execution, Defense Evasion, Credential Access, Lateral Movement, Persistence, C2 ve Exfiltration taktiklerini temel seviyede kurumsal doğrulamaya açmıştır.

Ancak kurumsal savunma ekiplerinin ve EDR/SIEM/XDR çözümlerinin (CrowdStrike Falcon, Microsoft Defender for Endpoint / MDI, SentinelOne, Falco, AWS GuardDuty) gerçek dünya tehditlerine karşı etkinliğini tam olarak ölçebilmek için matrisin kalan kritik boşlukları kapatılmalıdır. Faz 14, aşağıdaki 6 kritik mimari ihtiyacı tavizsiz çözer:

1. **Privilege Escalation (Yetki Yükseltme) Boşluğunun Kapatılması:**  
   Mevcut 19 eklentilik portföyde doğrudan `TA0004` (Yetki Yükseltme) taktiğine ait eklenti bulunmamaktadır. Kurumsal sunucularda en yaygın zafiyetler olan `sudo -l` NOPASSWD hakları, tehlikeli Linux Capabilities (`cap_setuid`, `cap_sys_admin`) ve Windows UAC token bütünlük seviyeleri (`TokenElevationType`) deterministik ve salt-okunur olarak test edilmelidir.
2. **Active Directory ve Kimlik Katmanı Doğrulamasının Genişletilmesi:**  
   Kurumsal Windows/AD ağlarında saldırganların ilk hedefi Kerberoasting ve AS-REP Roasting teknikleridir. Geleneksel araçlar yüzlerce bileti çekip çevrimdışı kırmaya çalışırken, Rric00 **tek bir sentetik test SPN** için TGS-REQ veya AS-REQ paketi gönderir, dönen biletin SHA-256 özetini bellekte alır ve içeriği diske yazmadan anında bellekten (`explicit_bzero`) siler. Bu sayede MDI/SIEM Event 4769 ve 4768 kuralları sıfır riskle doğrulanır.
3. **Konteyner ve Bulut Saldırı Yüzeyinin Denetimi:**  
   Modern kurumsal iş yükleri Kubernetes/Docker ve AWS/Azure/GCP üzerinde koşmaktadır. Konteyner kaçış vektörleri (`/var/run/docker.sock` mevcudiyeti, `/.dockerenv`, `cgroup v1/v2` yapılandırması) ve IMDSv1/v2 SSRF zafiyetleri için saniyeler süren, hedefi tüketmeyen hafif problar sisteme kazandırılmalıdır.
4. **C Ephemeral Runner için Bağımsız Sürücü (Self-Contained Runner Harness):**  
   C Runner hedef sistemde `python3 -I -B /proc/self/fd/<memfd>` çalıştırdığında izole ortam nedeniyle sistem kütüphanelerine ve harici `PYTHONPATH` dizinlerine erişemez. Go Control Plane paketleyicisi (`bundler.go`), eklenti ile birlikte Python SDK'nın çekirdek sözleşme sınıflarını tek bir in-memory bundle haline getirmeli, hedefte hiçbir harici `pip` veya bağımlılık aramaksızın in-situ çalışabilmelidir.
5. **Katı İki Katmanlı Cleanup ve LIFO Rollback Güvencesi:**  
   Yeni eklenecek firewall veya süreç maskeleme canary testlerinde sistemde kalıcı kural kalmaması için `self.cleanup_coordinator.register_hook` LIFO kancaları ve `plugin.yaml` içindeki deklaratif `cleanup_commands` birlikte çalışacaktır.
6. **31 Eklentilik Bütünleşik Katalog ve 62 Koşumlu Çift Döngülü Doğrulama:**  
   Toplam katalog 19'dan **31 eklentiye** çıkarılacak, her eklenti art arda iki kez (`Cycle 1` ve `Cycle 2`) çalıştırılarak sistemde kalıntı kalmadığı (`system_residue_detected == False`) pytest regresyon matrisinde kanıtlanacaktır.

---

## 2. Faz 14 Mimari Tasarımı ve Bileşenler

### 2.1 31 Eklentilik Genişletilmiş Bütünleşik Kurumsal Matris

```mermaid
flowchart TD
    subgraph Catalog ["Rric00 Kurumsal Eklenti Kataloğu (31 MITRE ATT&CK Tekniği)"]
        direction TB
        
        subgraph DiscExec ["1. Discovery & Execution (6 Eklenti)"]
            T1082["T1082: System Info"]
            T1057["T1057: Process Discovery"]
            T1016["T1016: Network Config"]
            T1083["T1083: File Discovery"]
            T1059_004["T1059.004: Unix Shell"]
            T1053_003["T1053.003: Cron Execution"]
        end

        subgraph CredAccess ["2. Credential Access & Identity (5 Eklenti)"]
            T1003_001["T1003.001: LSASS Handle Access (0-Byte Dump)"]
            T1003_008["T1003.008: /etc/shadow & PAM Audit"]
            T1555_003["T1555.003: Browser Vault & DPAPI Audit"]
            T1558_003["T1558.003: Kerberoasting Canary Probe [YENİ]"]
            T1558_004["T1558.004: AS-REP Roasting Audit [YENİ]"]
        end

        subgraph PrivEsc ["3. Privilege Escalation (4 Eklenti - TÜMÜ YENİ)"]
            T1548_003["T1548.003: Sudo Rights & NOPASSWD Audit [YENİ]"]
            T1548_001["T1548.001: Linux Capabilities Audit [YENİ]"]
            T1548_002["T1548.002: Windows UAC Token Elevation [YENİ]"]
            T1611["T1611: Container Escape Socket Audit [YENİ]"]
        end

        subgraph DefenseEvasion ["4. Defense Evasion (4 Eklenti)"]
            T1070_004["T1070.004: File Deletion"]
            T1562_001["T1562.001: Impair Defenses"]
            T1036_005["T1036.005: Masquerading Process Canary [YENİ]"]
            T1562_004["T1562.004: Ephemeral Firewall Rule [YENİ]"]
        end

        subgraph LateralMove ["5. Lateral Movement & Recon (4 Eklenti)"]
            T1021_001["T1021.001: RDP Port 3389 Probe"]
            T1021_002["T1021.002: SMB / IPC$ Admin Share"]
            T1021_004["T1021.004: SSH Port 22 Probe"]
            T1087_002["T1087.002: Domain Account Enumeration [YENİ]"]
        end

        subgraph Persistence ["6. Persistence (3 Eklenti)"]
            T1543_002["T1543.002: Systemd Ephemeral Unit"]
            T1547_001["T1547.001: Registry Run Key Canary"]
            T1053_005["T1053.005: Scheduled Task Canary"]
        end

        subgraph C2ExfilColl ["7. C2, Exfil & Collection (5 Eklenti)"]
            T1071_004["T1071.004: High-Entropy DNS Probe (N=3)"]
            T1048["T1048: Alternative Protocol Canary (32B)"]
            T1552_005["T1552.005: Cloud IMDSv1/v2 SSRF Probe [YENİ]"]
            T1560_001["T1560.001: Archive Canary Probe [YENİ]"]
            T1119["T1119: Automated Collection Canary [YENİ]"]
        end
    end
```

### 2.2 C Ephemeral Runner Standalone Harness Akışı

```mermaid
sequenceDiagram
    participant CP as Control Plane (Go)
    participant Bundler as bundler.go (In-Memory Packager)
    participant Runner as C Ephemeral Runner (memfd)
    participant Target as Hedef İşletim Sistemi

    CP->>Bundler: Eklenti ID (örn: t1548_003) & Parametreleri Ver
    Note over Bundler: plugin.py + harness.py + SDK sınıflarını<br/>tek bir bellek içi bundle'a sıkıştır
    Bundler-->>CP: PluginBundle (Wire Protocol v3 Frame)
    CP->>Runner: FRAME_PLUGIN_DISPATCH (Şifreli & İmzalı Payload)
    Note over Runner: memfd_create("rico_harness")<br/>Belleğe aç & python3 -I -B ile izole çalıştır
    Runner->>Target: Atomik Doğrulama & Telemetri Ölçümü
    Target-->>Runner: Çıktı & Kanıt Verileri
    Note over Runner: Cleanup hook çalıştır<br/>explicit_bzero ile bellek sıfırla
    Runner-->>CP: FRAME_PLUGIN_RESULT (WORM Uyumlu JSON Kanıtı)
```

---

## 3. 12 Yeni Eklentinin Teknik Şartnamesi ve Güvenlik Sözleşmeleri

Her yeni eklenti `control-plane/internal/manifest/schema.go` (Schema Version: `"3.0"`) katı şemasına tam uyacak; hiçbir yabancı veya tanımsız alan barındırmayacaktır.

### 3.1. Yetki Yükseltme (Privilege Escalation) Süiti
1. **`T1548.003` — Sudo Rights & NOPASSWD Audit (`plugins/privilege_escalation/t1548_003_sudo_rights`):**
   - *Platform:* Linux. *Gerekli Yetki:* Unprivileged user.
   - *Mekanizma:* `sudo -n -l` komutu çalıştırılarak kullanıcının parolasız sudo yetkileri ve `env_keep` direktifleri sorgulanır. Parola istenirse `-n` (non-interactive) parametresi sayesinde derhal fail-closed çıkar.
   - *Kanıt:* `sudo_l_output`, `nopasswd_binaries`, `dangerous_env_preserved`.
   - *Temizlik:* Salt-okunur denetim. Bellek içi tamponlar sıfırlanır.
2. **`T1548.001` — Linux Capabilities Audit (`plugins/privilege_escalation/t1548_001_linux_capabilities`):**
   - *Platform:* Linux. *Gerekli Yetki:* Unprivileged user.
   - *Mekanizma:* `/proc/self/status` dosyasından `CapEff`, `CapPrm` ve `CapInh` bit maskeleri okunur; sistemdeki `getcap` çıktısıyla karşılaştırılır.
   - *Kanıt:* `effective_caps_hex`, `permitted_caps_hex`, `dangerous_caps_flagged`.
   - *Temizlik:* Salt-okunur. Kalıntı bırakmaz.
3. **`T1548.002` — Windows UAC Token Elevation Audit (`plugins/privilege_escalation/t1548_002_uac_token`):**
   - *Platform:* Windows (Linux üzerinde mocklanabilir). *Gerekli Yetki:* User.
   - *Mekanizma:* Win32 `OpenProcessToken` ve `GetTokenInformation` API'leri ile `TokenElevationType` (Default, Full, Limited) ve ayrıcalık listesi sorgulanır.
   - *Kanıt:* `token_elevation_type`, `integrity_level`, `privileges_present`.
   - *Temizlik:* Token tanıtıcısı `CloseHandle` ile derhal kapatılır.

### 3.2. Kimlik ve Active Directory (Identity & AD) Süiti
4. **`T1558.003` — Kerberoasting Synthetic Ticket Canary Probe (`plugins/credential_access/t1558_003_kerberoasting_canary`):**
   - *Platform:* Cross-Platform (Windows native / Linux Kerberos krb5). *Gerekli Yetki:* Domain User.
   - *Mekanizma:* Yalnızca $N=1$ sentetik test SPN için Kerberos TGS-REQ paketi gönderilir. Yanıtta gelen biletin SHA-256 özeti bellekte hesaplanır, bilet içeriği diske yazılmadan bellek anında `explicit_bzero` ile sıfırlanır. Parola kırma işlemi **asla** yapılmaz.
   - *Kanıt:* `spn_queried`, `ticket_encryption_type` (RC4 vs AES), `ticket_hash_sha256`.
   - *Temizlik:* Kerberos önbelleği yenilenmez, bellek anında temizlenir.
5. **`T1558.004` — AS-REP Roasting Read-Only Audit (`plugins/credential_access/t1558_004_asreproast_audit`):**
   - *Platform:* Cross-Platform. *Gerekli Yetki:* Domain User.
   - *Mekanizma:* LDAP üzerinden `userAccountControl:1.2.840.113556.1.4.803:=4194304` (`DONT_REQ_PREAUTH`) filtresiyle sorgu yapılır. Bulunan hesaplar için tek bir AS-REQ isteği atılarak ön kimlik doğrulama gereksinimi doğrulanır.
   - *Kanıt:* `accounts_without_preauth_count`, `ldap_query_duration_ms`.
   - *Temizlik:* Salt-okunur LDAP sorgusu.
6. **`T1087.002` — Domain Account Reconnaissance Probe (`plugins/discovery/t1087_002_domain_accounts`):**
   - *Platform:* Cross-Platform. *Gerekli Yetki:* Domain User.
   - *Mekanizma:* DC üzerinde aşırı yük oluşturmamak adına LDAP pagination ile sınırlı sayıda ($N \le 20$) domain hesabı listelenir.
   - *Kanıt:* `accounts_sampled_count`, `domain_dn`, `attributes_retrieved`.
   - *Temizlik:* Salt-okunur.

### 3.3. Konteyner ve Bulut (Container & Cloud) Süiti
7. **`T1611` — Container Escape Socket & Capability Audit (`plugins/privilege_escalation/t1611_container_escape_audit`):**
   - *Platform:* Linux (Konteyner ve Host). *Gerekli Yetki:* User.
   - *Mekanizma:* `/.dockerenv`, `/proc/1/cgroup` incelenerek ortamın konteyner olup olmadığı tespit edilir. Konteyner ise `/var/run/docker.sock` mevcudiyeti ve `CAP_SYS_ADMIN` denetlenir. Host üzerinde koşuyorsa zarifçe `NON_CONTAINER_HOST` statüsüyle tamamlanır. Kaçış istismarı **kesinlikle** icra edilmez.
   - *Kanıt:* `is_container`, `docker_socket_accessible`, `privileged_caps_detected`.
   - *Temizlik:* Salt-okunur dosya ve soket incelemesi.
8. **`T1552.005` — Cloud Metadata IMDSv1/v2 SSRF Canary Probe (`plugins/credential_access/t1552_005_cloud_imds_probe`):**
   - *Platform:* Cross-Platform. *Gerekli Yetki:* User.
   - *Mekanizma:* `http://169.254.169.254/latest/meta-data/` adresine 500ms zaman aşımlı tek bir HTTP probe gönderilir. IMDSv1 (tokensiz) erişilip erişilmediği veya IMDSv2 (token zorunlu) koruması olup olmadığı ölçülür. Hassas bulut tokenları okunmaz ve saklanmaz.
   - *Kanıt:* `imds_reachable`, `imds_version_enforced`, `http_status_code`.
   - *Temizlik:* Ağ soketi anında kapatılır.

### 3.4. Savunma Atlama ve Toplama (Defense Evasion & Collection) Süiti
9. **`T1036.005` — Masquerading Process Name Canary (`plugins/defense_evasion/t1036_005_masquerading`):**
   - *Platform:* Linux/Windows. *Gerekli Yetki:* User.
   - *Mekanizma:* Test süreci geçici olarak meşru bir sistem süreci adıyla (`/tmp/rico_canaries/crond_canary`) başlatılır, EDR süreç heuristiği tetiklenir ve 50ms içinde süreç güvenle sonlandırılır.
   - *Kanıt:* `spawned_process_name`, `pid`, `execution_duration_ms`.
   - *Temizlik:* Süreç `SIGTERM`/`SIGKILL` ile vurulur, dosya güvenle silinir.
10. **`T1562.004` — Ephemeral Firewall Block Rule Canary (`plugins/defense_evasion/t1562_004_firewall_rule`):**
    - *Platform:* Linux/Windows. *Gerekli Yetki:* Elevated.
    - *Mekanizma:* Boşta duran sentetik `59999` portuna geçici bir blok kuralı eklenir ve audit logu oluşturulur. `finally` kancası ve LIFO hook ile kural derhal silinir.
    - *Kanıt:* `rule_id`, `target_port`, `firewall_backend` (`iptables`/`nftables`/`netsh`).
    - *Temizlik:* Kuralın silindiği `verify_zero_residue()` ile doğrulanır.
11. **`T1560.001` — Archive Canary Probe (`plugins/collection/t1560_001_archive_canary`):**
    - *Platform:* Linux/Windows. *Gerekli Yetki:* User.
    - *Mekanizma:* `/tmp/rico_staging_<uuid>` dizininde 1KB sentetik dosya oluşturulup tarlanır/ziplenir, SHA-256 özeti alınır ve hem kaynak dosya hem arşiv anında güvenle silinir.
    - *Kanıt:* `archive_type`, `uncompressed_bytes`, `archive_sha256`.
    - *Temizlik:* Geçici dizin tamamen temizlenir.
12. **`T1119` — Automated Configuration Collection Canary (`plugins/collection/t1119_automated_collection`):**
    - *Platform:* Linux/Windows. *Gerekli Yetki:* User.
    - *Mekanizma:* Hedef dizinlerde sentetik `.canary.conf` uzantılı dosyalar taranır ve hashlenir. Gerçek sistem veya kullanıcı dosyalarına dokunulmaz.
    - *Kanıt:* `files_discovered_count`, `manifest_hashes`.
    - *Temizlik:* Salt-okunur tarama.

---

## 4. 28 Atomik Commit ve 14 Blokluk Eşit Görev Dağılımı (%50 - %50)

```
[Faz 14 Görev Dağılımı]
├── Blok 1 (Geliştirici 1): Mimari Planlama & Master Şartname Senkronizasyonu
│   ├── Commit 1: docs(plan): author Phase 14 architecture and 12-plugin MITRE specification
│   └── Commit 2: feat(manifest): register 12 new MITRE ATT&CK techniques in catalog metadata
├── Blok 2 (Geliştirici 1): C Ephemeral Runner Standalone Python Harness Altyapısı
│   ├── Commit 3: feat(bundler): implement in-memory standalone runner harness in Go bundler
│   └── Commit 4: test(bundler): add unit tests for isolated python runner bundle packaging
├── Blok 3 (Geliştirici 1): Privilege Escalation — T1548.003 Sudo Rights & T1548.001 Capabilities
│   ├── Commit 5: feat(plugins/privesc): implement T1548.003 sudo rights and NOPASSWD audit probe
│   └── Commit 6: feat(plugins/privesc): implement T1548.001 Linux capabilities CapEff audit probe
├── Blok 4 (Geliştirici 1): Privilege Escalation — T1548.002 Windows UAC Token Elevation
│   ├── Commit 7: feat(plugins/privesc): implement T1548.002 Windows UAC elevation token probe
│   └── Commit 8: test(plugins/privesc): add comprehensive unit tests for privilege escalation suite
├── Blok 5 (Geliştirici 1): Identity & AD — T1558.003 Sentetik Kerberoasting Canarya Probu
│   ├── Commit 9: feat(plugins/credential_access): implement T1558.003 Kerberoasting synthetic probe
│   └── Commit 10: test(plugins/credential_access): verify 0-byte dump and in-situ memory wipe for T1558.003
├── Blok 6 (Geliştirici 1): Identity & AD — T1558.004 AS-REP Roasting & T1087.002 Domain Accounts
│   ├── Commit 11: feat(plugins/credential_access): implement T1558.004 AS-REP roasting read-only audit
│   └── Commit 12: feat(plugins/discovery): implement T1087.002 domain account enumeration probe
├── Blok 7 (Geliştirici 1): Container — T1611 Container Escape & Soket Denetim Probu
│   ├── Commit 13: feat(plugins/privesc): implement T1611 container escape socket and capability audit
│   └── Commit 14: test(plugins/container): verify non-container graceful skip and docker socket checks
├── Blok 8 (Geliştirici 2): Cloud — T1552.005 Cloud Metadata IMDSv1/v2 SSRF Probu
│   ├── Commit 15: feat(plugins/credential_access): implement T1552.005 Cloud IMDSv1/v2 SSRF probe
│   └── Commit 16: test(plugins/cloud): add timeout and SSRF mock tests for Cloud IMDS probe
├── Blok 9 (Geliştirici 2): Defense Evasion — T1036.005 Masquerading & T1562.004 Güvenlik Duvarı Rollback
│   ├── Commit 17: feat(plugins/defense_evasion): implement T1036.005 process masquerading canary probe
│   └── Commit 18: feat(plugins/defense_evasion): implement T1562.004 ephemeral firewall rule and rollback
├── Blok 10 (Geliştirici 2): Collection — T1560.001 Arşivleme & T1119 Otomatik Toplama Canarya Probu
│   ├── Commit 19: feat(plugins/collection): implement T1560.001 archive synthetic canary probe
│   └── Commit 20: feat(plugins/collection): implement T1119 automated configuration collection probe
├── Blok 11 (Geliştirici 2): Go Control Plane & CLI `cmd/rico` 31 Eklentilik Katalog Entegrasyonu
│   ├── Commit 21: feat(cli): register 12 new plugins into cmd/rico unified catalog and runner
│   └── Commit 22: test(cli): verify rico plugin list and rico test run for 31 plugins
├── Blok 12 (Geliştirici 2): WORM Nesne Depolama ve PostgreSQL Port 5099 Entegrasyon Testleri
│   ├── Commit 23: feat(evidence): bind 12 new plugin evidence schemas to WORM S3 and Port 5099 store
│   └── Commit 24: test(store): verify immutable audit ledger insertion on Port 5099 with fail-closed gates
├── Blok 13 (Geliştirici 2): Bütünleşik Pytest Regresyon Matrisi (31 Eklenti x 2 Döngü = 62 Koşum)
│   ├── Commit 25: test(plugins): update test_all_plugins.py with 31 plugins metadata
│   └── Commit 26: test(plugins): enforce 62/62 pass double-cycle idempotency and zero-residue check
└── Blok 14 (Geliştirici 2): Uçtan Uca Duman Kabul Testi ve Faz 14 Sürüm Onayı
    ├── Commit 27: feat(ci): implement scripts/phase14_mitre_expansion_smoke_test.sh
    └── Commit 28: docs(release): generate Phase 14 validation report and update CHANGELOG.md
```

---

## 5. Doğrulama Kapıları ve Kabul Kriterleri (Reviewer Checklist)

1. **Katı Şema Uyumu (Schema Version 3.0):**  
   31 eklentinin tüm `plugin.yaml` dosyaları `go test ./internal/manifest/...` testinden sıfır hata ile geçmelidir. Manifestlerde hiçbir uydurma alan (`telemetry_expectations` vb.) bulunmayacaktır.
2. **Çift Döngülü İdempotency (62 / 62 PASS):**  
   `pytest -q plugins/tests/test_all_plugins.py` komutu çalıştırıldığında 31 eklentinin tamamı art arda iki döngü boyunca çalıştırılacak ve **62'de 62 BAŞARILI** (`system_residue_detected == False`, `cleanup_success == True`) elde edilecektir.
3. **0-Bayt Döküm ve Parola Güvenliği:**  
   `T1003.001` (LSASS), `T1558.003` (Kerberoasting) ve `T1558.004` (AS-REP Roasting) eklentilerinde asla parola dökümü yapılmayacak, hiçbir bellek bloğu veya bilet diske yazılmayacaktır.
4. **PostgreSQL Port 5099 Kuralı:**  
   Tüm veritabanı bağlantıları ve testleri kesinlikle `5099` portunu hedefleyecek, standart `5432` portu fail-closed olarak reddedilecektir.
5. **C Runner Bağımsızlığı (Standalone Harness):**  
   C Runner üzerinden yürütülen testler, hedef sistemde `rico_validation_sdk` kurulu olmasa dahi `bundler.go` tarafından sağlanan dahili sürücü ile hatasız çalışacaktır.
6. **Uçtan Uca Duman Kabul Testi:**  
   `scripts/phase14_mitre_expansion_smoke_test.sh` betiği tüm bileşenleri (C Runner, Go Control Plane, CLI, WORM Depolama ve 31 Eklenti) uçtan uca çalıştırarak çıkış kodu `0` ile tamamlanacaktır.
