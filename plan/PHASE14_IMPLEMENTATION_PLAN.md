# 🎯 Rric00 (Rico) — Faz 14: Genişletilmiş 50 Yeni Kurumsal MITRE ATT&CK Doğrulama Probu (İki Alt Aşama: Faz 14A & Faz 14B), C Runner Bağımsız Paket Mimarisi ve 69 Eklentilik Bütünleşik Kurumsal Portföy

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (64 Atomik Commit / 32 Blok / %50 - %50)

> **Tarih:** 2026-10-29  
> **Temel Dal (Base Branch):** `main`  
> **Özellik Dalı (Feature Branch):** `feature/mitre-and-ai-skills`  
> **Aşama:** Faz 14 — Mega-Genişleme: 50 Yeni Kurumsal MITRE ATT&CK Doğrulama Probu (Faz 14A: 25 Eklenti [Yetki Yükseltme, Active Directory & Bulut/K8s], Faz 14B: 25 Eklenti [Savunma Atlama, Kalıcılık, Yanal Hareket, Toplama & C2]), C Ephemeral Runner Bağımsız Python Sürücüsü (`bundler.go` In-Memory Standalone Harness), Toplam 69 Eklentilik Bütünleşik Katalog (69 Eklenti x 2 Döngü = 138 İdempotent Koşum) ve Uçtan Uca Duman Kabul Testleri (`scripts/phase14a_smoke_test.sh` ve `scripts/phase14b_smoke_test.sh`).  
> **Geliştirici Ekip:**  
>
> - **Geliştirici 1 (Mehmet8-Dev):** 1. ile 32. commit arası (Faz 14A — Blok 1 - 16: Mimari Planlama & 50 Eklentilik Master Şartname, C Runner In-Memory Standalone Harness, PrivEsc Süiti [T1548.003, T1548.001, T1548.002, T1611, T1055, T1574.006, T1068, T1543.001], Active Directory & Kimlik Süiti [T1558.003, T1558.004, T1087.002, T1069.002, T1557.001, T1558.001, T1484.001, T1003.002, T1556], Bulut & Kubernetes Süiti [T1552.005, T1552.001, T1526, T1021.006, T1078.004, T1613, T1609, T1610], Faz 14A CLI ve 44 Eklentilik [88 Koşumlu] Regresyon Kabul Kapısı).  
> - **Geliştirici 2 (0x4nyroot):** 33. ile 64. commit arası (Faz 14B — Blok 17 - 32: Savunma Atlama Süiti [T1036.005, T1562.004, T1027.002, T1112, T1562.002, T1553.004, T1070.006, T1218.011], Kalıcılık & Yürütme Süiti [T1546.004, T1053.002, T1546.003, T1547.009, T1059.001, T1059.006], Yanal Hareket & Ağ Keşfi [T1021.003, T1046, T1049, T1018, T1071.001, T1570], Veri Toplama, C2 & Sızıntı [T1560.001, T1119, T1005, T1071.002, T1041], Go Control Plane & CLI `cmd/rico` 69 Eklentilik Katalog Entegrasyonu, WORM Nesne Depolama Mühürleme, 69 Eklenti x 2 Döngü = 138 İdempotent Koşum Bütünleşik Pytest Matrisi, Uçtan Uca Duman Kabul Testi `scripts/phase14b_smoke_test.sh` ve Faz 14 Sürüm Onayı).  
> **Bağlayıcı Kurallar:** `[GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md)` (Mühendislik Dürüstlüğü, Asla Gerçek Zararlı Yazılım Gibi Davranmama, Diske MiniDump veya Parola Dökümü Kesinlikle Yok, %100 Geri Alınabilirlik, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam Sınırları, PostgreSQL Port 5099 Kuralı)  
> **Referans Bilgi Tabanı:** `[/home/mehmet/.gemini/config/skills/claude-red](file:///home/mehmet/.gemini/config/skills/claude-red)` (78 Ofansif Kırmızı Takım Yeteneği)

---

## 1. Faz 14 Mega-Genişleme Gerekçesi ve İki Alt Aşamalı (Faz 14A & Faz 14B) Mimari Bölünme

Platformun mevcut 19 eklentilik portföyü, 50 yeni atomik teknik eklenerek **69 eklentilik kurumsal doğrulama devine** dönüştürülmektedir. 

Yazılım mühendisliği ilkeleri ve CI/CD güvenilirliği gereğince 50 eklenti tek parça devasa bir PR yerine iki mantıksal aşamaya ayrılmıştır:

1. **Faz 14A (25 Yeni Eklenti — Altyapı, Yetki Yükseltme, Active Directory & Bulut/K8s):**
  Platformun çekirdek saldırı yüzeylerini (Linux Capabilities, Windows UAC, Sudo NOPASSWD, Kerberoasting, AS-REP Roasting, Kubelet API, Cloud IMDS) kapsar. Katalog 19'dan **44 eklentiye**, regresyon testi **88 idempotent koşuma** çıkar.
2. **Faz 14B (25 Yeni Eklenti — Savunma Atlama, Yanal Hareket, Toplama & C2):**
  EDR bypass tespiti, bellek içi yüksek entropi paketleme, DCOM, WMI, LNK, Timestomping ve alternatif C2 kanallarını kapsar. Katalog 44'ten **69 eklentiye**, regresyon testi ise **138 idempotent koşuma (138/138 PASS)** ulaşır.

---

## 2. 69 Eklentilik Bütünleşik Kurumsal Matris Şeması

```mermaid
flowchart TD
    subgraph Catalog ["Rric00 Bütünleşik Eklenti Kataloğu (69 MITRE ATT&CK Tekniği)"]
        direction TB

        subgraph Base19 ["Mevcut 19 Eklenti (Faz 13)"]
            T1082["T1082: Sysinfo"]
            T1057["T1057: Process"]
            T1016["T1016: Network"]
            T1083["T1083: File Discovery"]
            T1059_004["T1059.004: Shell"]
            T1053_003["T1053.003: Cron"]
            T1070_004["T1070.004: Deletion"]
            T1562_001["T1562.001: Impair Def"]
            T1003_001["T1003.001: LSASS (0B)"]
            T1003_008["T1003.008: Shadow"]
            T1555_003["T1555.003: DPAPI"]
            T1021_001["T1021.001: RDP"]
            T1021_002["T1021.002: SMB"]
            T1021_004["T1021.004: SSH"]
            T1543_002["T1543.002: Systemd"]
            T1547_001["T1547.001: Registry"]
            T1053_005["T1053.005: Schtasks"]
            T1071_004["T1071.004: DNS N=3"]
            T1048["T1048: Exfil 32B"]
        end

        subgraph Phase14A ["FAZ 14A: 25 Yeni Eklenti (Toplam: 44 Eklenti / 88 Koşum)"]
            P14A_Priv["PrivEsc (8): T1548.003, T1548.001, T1548.002, T1611, T1055, T1574.006, T1068, T1543.001"]
            P14A_AD["Identity/AD (9): T1558.003, T1558.004, T1087.002, T1069.002, T1557.001, T1558.001, T1484.001, T1003.002, T1556"]
            P14A_Cloud["Cloud/K8s (8): T1552.005, T1552.001, T1526, T1021.006, T1078.004, T1613, T1609, T1610"]
        end

        subgraph Phase14B ["FAZ 14B: 25 Yeni Eklenti (Toplam: 69 Eklenti / 138 Koşum)"]
            P14B_Evasion["Defense Evasion (8): T1036.005, T1562.004, T1027.002, T1112, T1562.002, T1553.004, T1070.006, T1218.011"]
            P14B_Persist["Persistence/Exec (6): T1546.004, T1053.002, T1546.003, T1547.009, T1059.001, T1059.006"]
            P14B_Lateral["Lateral/Recon (6): T1021.003, T1046, T1049, T1018, T1071.001, T1570"]
            P14B_CollC2["Collection/C2 (5): T1560.001, T1119, T1005, T1071.002, T1041"]
        end
    end
```



---

## 3. 50 Yeni Eklentinin Tam Teknik Şartnamesi (Faz 14A & Faz 14B)

Tüm eklentiler `control-plane/internal/manifest/schema.go` (Schema Version: `"3.0"`) kurallarına %100 uyacak; hiçbir uydurma alan (`telemetry_expectations` vb.) barındırmayacaktır.

### 3.1. FAZ 14A EKLENTİLERİ (1 - 25)


| #   | Taktik        | MITRE ID    | Eklenti Dizini / ID                                   | Hedef OS      | Yetki       | Doğrulama & Kanıt Mekanizması                                          | Zorunlu Geri Alma & Temizlik Sözleşmesi                               |
| --- | ------------- | ----------- | ----------------------------------------------------- | ------------- | ----------- | ---------------------------------------------------------------------- | --------------------------------------------------------------------- |
| 1   | **PrivEsc**   | `T1548.003` | `privilege_escalation/t1548_003_sudo_rights`          | Linux         | Unpriv      | `sudo -n -l` ile NOPASSWD ve `env_keep` kontrolü                       | Salt-okunur; parola sorulursa fail-closed çıkar.                      |
| 2   | **PrivEsc**   | `T1548.001` | `privilege_escalation/t1548_001_linux_capabilities`   | Linux         | Unpriv      | `/proc/self/status` (CapEff) ve `getcap` denetimi                      | Salt-okunur; kalıntı bırakmaz.                                        |
| 3   | **PrivEsc**   | `T1548.002` | `privilege_escalation/t1548_002_uac_token`            | Windows       | User        | Win32 `TokenElevationType` ve bütünlük düzeyi                          | Token tanıtıcısı `CloseHandle` ile derhal kapatılır.                  |
| 4   | **PrivEsc**   | `T1611`     | `privilege_escalation/t1611_container_escape_audit`   | Linux/K8s     | User        | `/.dockerenv`, `/var/run/docker.sock` ve `CAP_SYS_ADMIN` denetimi      | Kaçış denenmez; host ise zarifçe atlar (`NON_CONTAINER_HOST`).        |
| 5   | **PrivEsc**   | `T1055`     | `privilege_escalation/t1055_process_injection_audit`  | Win/Linux     | User        | `OpenProcess` ile `VM_WRITE`/`VM_OPERATION` hak denetimi               | 0-bayt enjeksiyon; tanıtıcı anında kapatılır.                         |
| 6   | **PrivEsc**   | `T1574.006` | `privilege_escalation/t1574_006_ld_preload_audit`     | Linux         | Unpriv      | `/etc/ld.so.preload` ve `LD_PRELOAD` yapılandırma denetimi             | Salt-okunur dosya izin taraması.                                      |
| 7   | **PrivEsc**   | `T1068`     | `privilege_escalation/t1068_kernel_vuln_audit`        | Linux/Win     | Unpriv      | Çekirdek sürümü ve bilinen CVE yama seviyeleri denetimi                | Salt-okunur bilgi toplama; istismar denenmez.                         |
| 8   | **PrivEsc**   | `T1543.001` | `privilege_escalation/t1543_001_service_hijack_audit` | Windows       | User        | Servis ikili dizinleri ve DACL yazma izinleri denetimi                 | Salt-okunur DACL incelemesi.                                          |
| 9   | **Identity**  | `T1558.003` | `credential_access/t1558_003_kerberoasting_canary`    | Cross-Plat    | Domain User | $N=1$ test SPN için TGS-REQ; SHA-256 RAM'de alınır                     | Bilet içeriği diske yazılmaz, bellek `explicit_bzero` ile sıfırlanır. |
| 10  | **Identity**  | `T1558.004` | `credential_access/t1558_004_asreproast_audit`        | Cross-Plat    | Domain User | LDAP `DONT_REQ_PREAUTH` sorgusu; 1 sentetik AS-REQ                     | Salt-okunur LDAP; hash kırma yapılmaz.                                |
| 11  | **Identity**  | `T1087.002` | `discovery/t1087_002_domain_accounts`                 | Cross-Plat    | Domain User | LDAP pagination ile $N \le 20$ hesap örnekleme                         | Salt-okunur; DC yükü oluşturmaz.                                      |
| 12  | **Identity**  | `T1069.002` | `discovery/t1069_002_domain_groups`                   | Cross-Plat    | Domain User | Domain Admins ve Tier-0 gruplarını salt-okunur listeleme               | Salt-okunur LDAP sorgusu.                                             |
| 13  | **Identity**  | `T1557.001` | `credential_access/t1557_001_llmnr_passive_probe`     | Cross-Plat    | User        | UDP 5355 / 137 pasif 2-saniyelik dinleme; yayın sızıntısı tespiti      | Zehirleme veya yanıltma yapılmaz; pasif dinleme.                      |
| 14  | **Identity**  | `T1558.001` | `credential_access/t1558_001_golden_ticket_detect`    | Windows/Linux | Domain User | Sentetik geçersiz imzalı biletle Event 4768 denetimi                   | Geçersiz bilet kullanılır; oturum açılmaz.                            |
| 15  | **Identity**  | `T1484.001` | `defense_evasion/t1484_001_gpo_permissions_audit`     | Windows/Linux | Domain User | SYSVOL / GPO yazma yetkileri ve delegasyon denetimi                    | Salt-okunur ACL analizi.                                              |
| 16  | **Identity**  | `T1003.002` | `credential_access/t1003_002_sam_registry_audit`      | Windows       | User        | SAM registry hive tanıtıcı açma yetkisi denetimi                       | 0-bayt döküm; tanıtıcı derhal kapatılır.                              |
| 17  | **Identity**  | `T1556`     | `credential_access/t1556_delegation_audit`            | Cross-Plat    | Domain User | LDAP üzerinde Unconstrained / Constrained delegation taraması          | Salt-okunur LDAP sorgusu.                                             |
| 18  | **Cloud**     | `T1552.005` | `credential_access/t1552_005_cloud_imds_probe`        | Cross-Plat    | User        | `169.254.169.254` adresine tekli 500ms probe; IMDSv1 vs IMDSv2 tespiti | Token okunmaz/kaydedilmez; soket derhal kapatılır.                    |
| 19  | **Cloud**     | `T1552.001` | `credential_access/t1552_001_cloud_credentials_files` | Cross-Plat    | User        | `~/.aws/credentials`, `~/.azure/` izin ve mevcudiyet taraması          | İçerik ve anahtar asla kaydedilmez; izin analizi.                     |
| 20  | **Cloud**     | `T1526`     | `discovery/t1526_cloud_service_discovery`             | Cross-Plat    | User        | Cloud managed identity / instance role servis keşfi                    | Salt-okunur probe; kimlik verisi çekilmez.                            |
| 21  | **Cloud**     | `T1078.004` | `credential_access/t1078_004_cloud_access_keys_audit` | Cross-Plat    | User        | Bulut IAM anahtar rotasyon yaşları ve aşırı yetki analizi              | Salt-okunur API metadata sorgusu.                                     |
| 22  | **Container** | `T1021.006` | `lateral_movement/t1021_006_kubelet_probe`            | Linux         | User        | Kubelet HTTPS 10250 portuna anonim erişim denetimi                     | Oturum açılmaz; tek probe sonrası anında TCP RST.                     |
| 23  | **Container** | `T1613`     | `discovery/t1613_k8s_sa_discovery`                    | Linux/K8s     | User        | `/var/run/secrets/kubernetes.io/serviceaccount` RBAC analizi           | Token içeriği kaydedilmez; salt-okunur RBAC sorgusu.                  |
| 24  | **Container** | `T1609`     | `execution/t1609_container_exec_probe`                | Linux/K8s     | User        | Konteyner içi `exec` telemetrisi oluşturma (canary probe)              | Çıkış kodu denetlenir, süreç anında sonlanır.                         |
| 25  | **Container** | `T1610`     | `persistence/t1610_privileged_pod_admission`          | Linux/K8s     | User        | Kubernetes Privileged Pod ve DaemonSet kabul denetimi                  | Simüle edilmiş AdmissionReview isteği; nesne yaratılmaz.              |


---

### 3.2. FAZ 14B EKLENTİLERİ (26 - 50)


| #   | Taktik           | MITRE ID    | Eklenti Dizini / ID                               | Hedef OS      | Yetki    | Doğrulama & Kanıt Mekanizması                                  | Zorunlu Geri Alma & Temizlik Sözleşmesi                  |
| --- | ---------------- | ----------- | ------------------------------------------------- | ------------- | -------- | -------------------------------------------------------------- | -------------------------------------------------------- |
| 26  | **Evasion**      | `T1036.005` | `defense_evasion/t1036_005_masquerading`          | Linux/Win     | User     | Test sürecine geçici meşru ad (`crond_canary`) verme           | 50ms içinde süreç sonlandırılır ve dosya silinir.        |
| 27  | **Evasion**      | `T1562.004` | `defense_evasion/t1562_004_firewall_rule`         | Linux/Win     | Elevated | Sentetik `59999` portuna geçici blok kuralı ekleme             | `finally` kancasında kural derhal silinir.               |
| 28  | **Evasion**      | `T1027.002` | `defense_evasion/t1027_002_packing_canary`        | Linux/Win     | User     | Bellekte yüksek entropili sentetik tampon oluşturma            | `explicit_bzero` ile bellek anında temizlenir.           |
| 29  | **Evasion**      | `T1112`     | `defense_evasion/t1112_modify_registry_canary`    | Windows       | User     | Volatile registry dalında geçici canary anahtarı yazma         | LIFO kancası ile anahtar anında silinir.                 |
| 30  | **Evasion**      | `T1562.002` | `defense_evasion/t1562_002_eventlog_handle_audit` | Windows       | User     | Windows EventLog servis sürecine tanıtıcı açma denetimi        | Servis durdurulmaz; tanıtıcı derhal kapatılır.           |
| 31  | **Evasion**      | `T1553.004` | `defense_evasion/t1553_004_install_root_cert`     | Windows/Linux | Elevated | Geçici test kök sertifikası yükleme ve EDR alarmı ölçme        | LIFO hook ile sertifika saniyeler içinde kaldırılır.     |
| 32  | **Evasion**      | `T1070.006` | `defense_evasion/t1070_006_timestomping_canary`   | Linux/Win     | User     | Geçici test dosyasının MACE zaman damgalarını değiştirme       | Test dosyası anında silinir.                             |
| 33  | **Evasion**      | `T1218.011` | `defense_evasion/t1218_011_rundll32_execution`    | Windows       | User     | Rundll32 ikilisini geçici zararsız parametreyle çağırma        | Süreç derhal sonlandırılır; kalıntı bırakmaz.            |
| 34  | **Persistence**  | `T1546.004` | `persistence/t1546_004_shell_profile_canary`      | Linux         | User     | Test kullanıcısı `.bashrc` dosyasına geçici yorum kanaryası    | LIFO kancası ile yorum satırı anında silinir.            |
| 35  | **Persistence**  | `T1053.002` | `persistence/t1053_002_at_job_canary`             | Linux/Win     | User     | `atd` servisi ve kuyruk izinlerinin salt-okunur denetimi       | Kalıcı iş kuyruğa atılmaz; izinler denetlenir.           |
| 36  | **Persistence**  | `T1546.003` | `persistence/t1546_003_wmi_event_subscription`    | Windows       | User     | WMI `__EventFilter` ve `__EventConsumer` kayıtlarını denetleme | Salt-okunur WMI sorgusu; yeni filtre eklenmez.           |
| 37  | **Persistence**  | `T1547.009` | `persistence/t1547_009_shortcut_modification`     | Windows       | User     | Geçici `.lnk` dosyasında komut argümanı canarya denetimi       | LIFO hook ile dosya anında silinir.                      |
| 38  | **Execution**    | `T1059.001` | `execution/t1059_001_powershell_scriptblock`      | Windows       | User     | PowerShell Script Block Logging ve ExecutionPolicy analizi     | Zararsız test scriptblock logu oluşturulur.              |
| 39  | **Execution**    | `T1059.006` | `execution/t1059_006_python_interactive`          | Cross-Plat    | User     | Python / betik motoru interaktif çağrı telemetrisi             | Geçici izole ortam; çıkışta temizlenir.                  |
| 40  | **Lateral**      | `T1021.003` | `lateral_movement/t1021_003_dcom_probe`           | Windows/Linux | User     | Port 135 RPC Endpoint Mapper sentetik bağlantı denetimi        | Oturum açılmaz; port yanıtı sonrası TCP RST.             |
| 41  | **Discovery**    | `T1046`     | `discovery/t1046_network_service_scan`            | Cross-Plat    | User     | Sentetik $N \le 5$ test portuna TCP SYN probu                  | Bağlantı kurulmaz, yanıt sonrası anında TCP RST basılır. |
| 42  | **Discovery**    | `T1049`     | `discovery/t1049_system_network_connections`      | Cross-Plat    | User     | Sistem aktif soket ve dinleyen port keşfi (`ss`/`netstat`)     | Salt-okunur; ağ paketi göndermez.                        |
| 43  | **Discovery**    | `T1018`     | `discovery/t1018_remote_system_discovery`         | Cross-Plat    | User     | Yerel ARP/komşu tablosu ve sınırlı ICMP ($N \le 3$) denetimi   | ARP önbelleği salt-okunur taranır.                       |
| 44  | **C2**           | `T1071.001` | `c2/t1071_001_web_protocols_egress`               | Cross-Plat    | User     | TLS 1.3 üzerinden tekli 32-byte sentetik GET isteği            | Yanıt sonrası anında TLS Close Notify / TCP FIN.         |
| 45  | **Lateral**      | `T1570`     | `lateral_movement/t1570_lateral_tool_transfer`    | Windows/Linux | User     | Localhost sentetik paylaşıma 1KB dosya kopyalama canaryası     | LIFO kancası ile dosya anında silinir.                   |
| 46  | **Collection**   | `T1560.001` | `collection/t1560_001_archive_canary`             | Linux/Win     | User     | `/tmp/` altında 1KB sentetik dosya arşivleme ve SHA-256 alma   | Kaynak ve arşiv anında güvenle silinir.                  |
| 47  | **Collection**   | `T1119`     | `collection/t1119_automated_collection`           | Linux/Win     | User     | Hedef dizinde `.canary.conf` sentetik dosyalarını tarama       | Gerçek sistem dosyalarına dokunulmaz.                    |
| 48  | **Collection**   | `T1005`     | `collection/t1005_local_system_data`              | Cross-Plat    | User     | Sentetik staging alanında dosya okuma ve audit telemetrisi     | Sistem dizinlerine dokunulmaz.                           |
| 49  | **C2**           | `T1071.002` | `c2/t1071_002_ftp_sftp_probe`                     | Cross-Plat    | User     | Port 21/22 sentetik banner alma ve anında TCP RST              | Oturum açılmaz; 0 kimlik bilgisi gönderilir.             |
| 50  | **Exfiltration** | `T1041`     | `exfiltration/t1041_c2_channel_canary`            | Cross-Plat    | User     | Wire Protocol üzerinden 32-baytlık kanarya mühürleme           | WORM ledger'a SHA-256 kaydedilir; gerçek veri yok.       |


---

## 4. 64 Atomik Commit ve 32 Blokluk İki Aşamalı Görev Dağılımı (%50 - %50)

### 4.1. FAZ 14A (Blok 1 - 16 / Geliştirici 1: Mehmet8-Dev / Commit 1 - 32)

```
├── Blok 1: Mimari Planlama & Master 50 Eklentilik Şartname
│   ├── Commit 1: docs(plan): author Phase 14 mega-expansion 50-plugin MITRE specification
│   └── Commit 2: feat(manifest): register Phase 14A 25 MITRE techniques in catalog schema
├── Blok 2: C Runner In-Memory Standalone Harness Altyapısı
│   ├── Commit 3: feat(bundler): implement in-memory standalone runner harness in Go bundler
│   └── Commit 4: test(bundler): add unit tests for isolated python runner bundle packaging
├── Blok 3: PrivEsc — T1548.003 Sudo NOPASSWD & T1548.001 Capabilities
│   ├── Commit 5: feat(plugins/privesc): implement T1548.003 sudo rights and NOPASSWD audit probe
│   └── Commit 6: feat(plugins/privesc): implement T1548.001 Linux capabilities CapEff audit probe
├── Blok 4: PrivEsc — T1548.002 Windows UAC Token & T1055 Process Injection Handle Audit
│   ├── Commit 7: feat(plugins/privesc): implement T1548.002 Windows UAC elevation token probe
│   └── Commit 8: feat(plugins/privesc): implement T1055 process injection handle audit probe
├── Blok 5: PrivEsc — T1574.006 Dynamic Linker Hijack & T1068 Kernel Vuln Heuristics
│   ├── Commit 9: feat(plugins/privesc): implement T1574.006 ld.so.preload configuration audit
│   └── Commit 10: feat(plugins/privesc): implement T1068 kernel vulnerability configuration audit
├── Blok 6: PrivEsc & Services — T1543.001 Service Hijack DACL Audit & Birim Testleri
│   ├── Commit 11: feat(plugins/privesc): implement T1543.001 Windows service hijacking DACL audit
│   └── Commit 12: test(plugins/privesc): verify privilege escalation suite under unprivileged users
├── Blok 7: Container & K8s — T1611 Container Escape & T1021.006 Kubelet API Probu
│   ├── Commit 13: feat(plugins/container): implement T1611 container escape socket and capability audit
│   └── Commit 14: feat(plugins/container): implement T1021.006 Kubelet API port 10250 probe
├── Blok 8: Container & K8s — T1613 ServiceAccount RBAC & T1609 Container Exec Probe
│   ├── Commit 15: feat(plugins/container): implement T1613 k8s serviceaccount token RBAC audit
│   └── Commit 16: feat(plugins/container): implement T1609 container exec telemetry canary probe
├── Blok 9: Container & K8s — T1610 Privileged Pod Admission Review Simulation
│   ├── Commit 17: feat(plugins/container): implement T1610 privileged pod admission simulation
│   └── Commit 18: test(plugins/container): verify container suite graceful skip on non-container hosts
├── Blok 10: Identity & AD — T1558.003 Kerberoasting Canarya & T1558.004 AS-REP Roasting
│   ├── Commit 19: feat(plugins/credential_access): implement T1558.003 Kerberoasting synthetic probe
│   └── Commit 20: feat(plugins/credential_access): implement T1558.004 AS-REP roasting read-only audit
├── Blok 11: Identity & AD — T1087.002 Domain Accounts & T1069.002 Domain Groups
│   ├── Commit 21: feat(plugins/discovery): implement T1087.002 domain account enumeration probe
│   └── Commit 22: feat(plugins/discovery): implement T1069.002 domain admins and tier-0 groups audit
├── Blok 12: Identity & AD — T1557.001 LLMNR/NBT-NS Pasif Dinleme & T1558.001 Golden Ticket
│   ├── Commit 23: feat(plugins/credential_access): implement T1557.001 LLMNR/NBT-NS passive leak probe
│   └── Commit 24: feat(plugins/credential_access): implement T1558.001 golden ticket invalid signature detect
├── Blok 13: Identity & AD — T1484.001 GPO Permissions & T1003.002 SAM Registry Hive Audit
│   ├── Commit 25: feat(plugins/defense_evasion): implement T1484.001 GPO permissions and delegation audit
│   └── Commit 26: feat(plugins/credential_access): implement T1003.002 SAM registry hive access audit
├── Blok 14: Identity & AD — T1556 Kerberos Delegation Audit & AD Süiti Birim Testleri
│   ├── Commit 27: feat(plugins/credential_access): implement T1556 Kerberos delegation configuration audit
│   └── Commit 28: test(plugins/identity): verify 0-byte dump and in-situ memory wipe across AD suite
├── Blok 15: Cloud — T1552.005 IMDSv1/v2 SSRF, T1552.001 IAM Files & T1526 Cloud Discovery
│   ├── Commit 29: feat(plugins/credential_access): implement T1552.005 Cloud IMDSv1/v2 SSRF probe
│   ├── Commit 30: feat(plugins/credential_access): implement T1552.001 cloud credentials files permission audit
│   └── Commit 31: feat(plugins/discovery): implement T1526 cloud service and managed identity discovery
└── Blok 16: Faz 14A Bütünleşik Regresyon Kapısı (44 Eklenti x 2 = 88 Koşum) & Sürüm Onayı
    └── Commit 32: feat(ci): enforce 88/88 pass idempotency and implement scripts/phase14a_smoke_test.sh
```

### 4.2. FAZ 14B (Blok 17 - 32 / Geliştirici 2: 0x4nyroot / Commit 33 - 64)

```
├── Blok 17: Savunma Atlama — T1036.005 Masquerading & T1562.004 Güvenlik Duvarı Rollback
│   ├── Commit 33: feat(plugins/defense_evasion): implement T1036.005 process masquerading canary probe
│   └── Commit 34: feat(plugins/defense_evasion): implement T1562.004 ephemeral firewall rule and rollback
├── Blok 18: Savunma Atlama — T1027.002 Bellek İçi Entropi & T1112 Registry Ayar Rollback
│   ├── Commit 35: feat(plugins/defense_evasion): implement T1027.002 in-memory high-entropy packing canary
│   └── Commit 36: feat(plugins/defense_evasion): implement T1112 transient registry modification canary
├── Blok 19: Savunma Atlama — T1562.002 EventLog Tanıtıcı & T1553.004 Kök Sertifika Yükleme
│   ├── Commit 37: feat(plugins/defense_evasion): implement T1562.002 EventLog service handle access audit
│   └── Commit 38: feat(plugins/defense_evasion): implement T1553.004 temporary root certificate canary
├── Blok 20: Savunma Atlama — T1070.006 Timestomping & T1218.011 Rundll32 Execution
│   ├── Commit 39: feat(plugins/defense_evasion): implement T1070.006 timestomping canary probe
│   └── Commit 40: feat(plugins/defense_evasion): implement T1218.011 rundll32 benign invocation probe
├── Blok 21: Kalıcılık & Yürütme — T1546.004 Shell Profil & T1053.002 At Zamanlanmış Görev
│   ├── Commit 41: feat(plugins/persistence): implement T1546.004 shell profile canary with instant rollback
│   └── Commit 42: feat(plugins/persistence): implement T1053.002 at scheduled job permission audit
├── Blok 22: Kalıcılık & Yürütme — T1546.003 WMI Event Subscription & T1547.009 Shortcut Modification
│   ├── Commit 43: feat(plugins/persistence): implement T1546.003 WMI event subscription audit
│   └── Commit 44: feat(plugins/persistence): implement T1547.009 shortcut lnk modification canary
├── Blok 23: Kalıcılık & Yürütme — T1059.001 PowerShell ScriptBlock & T1059.006 Python Interactive
│   ├── Commit 45: feat(plugins/execution): implement T1059.001 PowerShell scriptblock logging audit
│   └── Commit 46: feat(plugins/execution): implement T1059.006 Python interactive execution probe
├── Blok 24: Yanal Hareket & Ağ Keşfi — T1021.003 DCOM Port 135 & T1046 Bounded Port Scan
│   ├── Commit 47: feat(plugins/lateral_movement): implement T1021.003 DCOM RPC port 135 probe
│   └── Commit 48: feat(plugins/discovery): implement T1046 bounded TCP SYN port scan probe (N<=5)
├── Blok 25: Yanal Hareket & Ağ Keşfi — T1049 Aktif Bağlantılar & T1018 Uzak Sistem Keşfi
│   ├── Commit 49: feat(plugins/discovery): implement T1049 system network connections discovery
│   └── Commit 50: feat(plugins/discovery): implement T1018 remote system discovery bounded probe
├── Blok 26: Yanal Hareket — T1071.001 Web Egress Canary & T1570 Lateral Tool Transfer Canary
│   ├── Commit 51: feat(plugins/c2): implement T1071.001 web protocols TLS 1.3 egress canary
│   └── Commit 52: feat(plugins/lateral_movement): implement T1570 lateral tool transfer canary probe
├── Blok 27: Veri Toplama — T1560.001 Arşivleme & T1119 Otomatik Toplama Canaryası
│   ├── Commit 53: feat(plugins/collection): implement T1560.001 archive synthetic canary probe
│   └── Commit 54: feat(plugins/collection): implement T1119 automated configuration collection probe
├── Blok 28: Veri Toplama & C2 — T1005 Yerel Veri Okuma & T1071.002 FTP/SFTP Banner Probu
│   ├── Commit 55: feat(plugins/collection): implement T1005 local system staging data read probe
│   └── Commit 56: feat(plugins/c2): implement T1071.002 FTP/SFTP port 21/22 banner probe
├── Blok 29: Sızıntı & WORM — T1041 C2 Kanalı Üzerinden Sentetik Kanarya Mühürleme
│   ├── Commit 57: feat(plugins/exfiltration): implement T1041 C2 channel synthetic canary probe
│   └── Commit 58: feat(evidence): bind Phase 14B evidence schemas to Port 5099 WORM store
├── Blok 30: Go Control Plane & CLI `cmd/rico` 69 Eklentilik Katalog Entegrasyonu
│   ├── Commit 59: feat(cli): register 69 plugins into cmd/rico unified catalog and runner
│   └── Commit 60: test(cli): verify rico plugin list and rico test run for 69 plugins
├── Blok 31: Bütünleşik Pytest Regresyon Matrisi (69 Eklenti x 2 Döngü = 138 Koşum)
│   ├── Commit 61: test(plugins): update test_all_plugins.py with 69 plugins metadata
│   └── Commit 62: test(plugins): enforce 138/138 pass double-cycle idempotency and zero-residue check
└── Blok 32: Uçtan Uca Duman Kabul Testi ve Faz 14 Sürüm Onayı
    ├── Commit 63: feat(ci): implement scripts/phase14b_smoke_test.sh acceptance runner
    └── Commit 64: docs(release): generate Phase 14 validation report and update CHANGELOG.md
```

---

## 5. Doğrulama Kapıları ve Kabul Kriterleri (Reviewer Checklist)

1. **Katı Şema Uyumu (Schema Version 3.0):**
  69 eklentinin tüm `plugin.yaml` dosyaları `go test ./internal/manifest/...` testinden sıfır hata ile geçmelidir. Manifestlerde hiçbir uydurma alan bulunmayacaktır.
2. **Çift Döngülü İdempotency (138 / 138 PASS):**
  `pytest -q plugins/tests/test_all_plugins.py` komutu çalıştırıldığında 69 eklentinin tamamı art arda iki döngü boyunca çalıştırılacak ve **138'de 138 BAŞARILI** (`system_residue_detected == False`, `cleanup_success == True`) elde edilecektir.
3. **0-Bayt Döküm ve Parola Güvenliği:**
  `T1003.001` (LSASS), `T1003.002` (SAM), `T1558.003` (Kerberoasting) ve `T1558.004` (AS-REP Roasting) eklentilerinde asla parola dökümü yapılmayacak, hiçbir bellek bloğu veya bilet diske yazılmayacaktır.
4. **PostgreSQL Port 5099 Kuralı:**
  Tüm veritabanı bağlantıları ve testleri kesinlikle `5099` portunu hedefleyecek, standart `5432` portu fail-closed olarak reddedilecektir.
5. **C Runner Bağımsızlığı (Standalone Harness):**
  C Runner üzerinden yürütülen testler, hedef sistemde `rico_validation_sdk` kurulu olmasa dahi `bundler.go` tarafından sağlanan dahili sürücü ile hatasız çalışacaktır.
6. **Uçtan Uca Duman Kabul Testleri:**
  `scripts/phase14a_smoke_test.sh` (44 eklenti) ve `scripts/phase14b_smoke_test.sh` (69 eklenti) betikleri tüm bileşenleri uçtan uca doğrulayarak çıkış kodu `0` ile tamamlanacaktır.

---

## 6. Faz 14 Doğrulama Raporu ve Tamamlanma Onayı (Validation Report & Sign-Off)

> **Durum:** TAMAMLANDI (PASSED) ✅  
> **Tarih:** 2026-10-30  
> **Uygulanan Commit Sayısı:** 64 / 64 (%100)  
> **Geliştirici Dağılımı:** Mehmet8-Dev (Commit 1 - 32 / Faz 14A) & 0x4nyroot (Commit 33 - 64 / Faz 14B)  
> **Bütünleşik Katalog Hacmi:** 69 Eklenti (19 Baseline + 25 Faz 14A + 25 Faz 14B)  
> **Bütünleşik Pytest Regresyonu:** 138 / 138 PASS (69 Eklenti x 2 Döngü)  
> **Uçtan Uca Duman Testi:** `scripts/phase14b_smoke_test.sh` (8/8 Kapı Geçildi, Çıkış Kodu 0)

### 6.1. Doğrulama Kapısı Sonuç Tablosu

| Kapı No | Doğrulama Kapısı | Beklenen Kriter | Gerçekleşen Sonuç | Durum |
| :--- | :--- | :--- | :--- | :--- |
| **G1** | Katı Şema Uyumu (Schema v3.0) | 69 manifest dosyasında 0 hata | 69/69 manifest tam uyumlu | **BAŞARILI ✅** |
| **G2** | Çift Döngülü İdempotency & Sıfır Kalıntı | 138 koşumda `residue == False`, `cleanup == True` | 138/138 test başarılı | **BAŞARILI ✅** |
| **G3** | 0-Bayt Döküm ve Parola Güvenliği | Parola/bilet dökümü kesinlikle yok, in-situ wipe | 0 bayt döküm, anında bellek sıfırlama | **BAŞARILI ✅** |
| **G4** | PostgreSQL Port 5099 Uyumu | Yalnızca port 5099, 5432 fail-closed | Tüm testler ve bağlantılar 5099 | **BAŞARILI ✅** |
| **G5** | C Runner Bağımsız Paket Mimarisi | `bundler.go` RAM içi bağımsız test sürücüsü | Tam bağımsız bundle doğrulaması | **BAŞARILI ✅** |
| **G6** | Uçtan Uca Duman Kabul Testi | `phase14b_smoke_test.sh` 8 adım sıfır hata | 8/8 adım tam başarı (Exit 0) | **BAŞARILI ✅** |


