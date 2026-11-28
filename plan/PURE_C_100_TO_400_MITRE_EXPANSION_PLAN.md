# 🛡️ Rric00 (Rico) — Pure C MITRE ATT&CK 5 Partili Genişletme Ana Planı (100 -> 375+ Saf C Probu)

> **Belge Tipi:** Mimari Yol Haritası, Parti Dağılımı ve Atomik Commit Şartnamesi  
> **Temel Hedef:** En az 100 barajını aşarak, toplam 375+ adet saf C (C11 / musl-static) MITRE ATT&CK doğrulama probunun kademeli geliştirilmesi.  
> **MCP Entegrasyonu:** Native Go Model Context Protocol (MCP 2024-11-05 / JSON-RPC 2.0) ile tam uyumluluk (`rico_execute_probe`, `rico_plugin_catalog`, `rico_recommend_probes`, `rico_plugin_info`).  
> **Bağlayıcı Standart:** [`GEMINI.md`](../GEMINI.md) — Mühendislik Dürüstlüğü, Sıfır Harici Bağımlılık, Sıfır Kalıntı (`explicit_bzero`), Fail-Closed Kapsam Denetimi, PostgreSQL Port `5099`.  
> **Planlanan Commit Hacmi:** 5 Partide Hedef **408 Atomik Commit** (Parti 1, 2, 3, 4 ve 5 tamamlandı ✅).  
> **Mevcut Doğrulanmış Envanter:** `runner/src/probe_catalog_all.c` ve `probe_catalog_appsec.inc` içinde derlenmiş **375 MITRE + 100 AppSec = 475 saf C probu** (Parti 1..5 kapsamındaki 360 yeni MITRE probu + 15 başlangıç MITRE probu + 100 AppSec probu eksiksiz derlenmiş ve Go birleşik kataloğunda `pure_c_probe: true` olarak doğrulanmıştır).

---

## 1. Mimari İlke ve MCP Server Entegrasyonu

### 1.1. Neden Pure C ve Bounded Memory Arena?
Hedef kurumsal sistemlerde (minimal Linux, Alpine konteynerler, kısıtlı Windows Server ortamları) Python, Bash veya harici runtime bağımlılıkları bulunmadığından; tüm güvenlik testleri saf C11 (`rico_probe.h`) ile yazılır:
- **Sıfır Harici Bağımlılık (Zero External Dependencies):** Sadece çekirdek sistem çağrıları (POSIX / Win32) kullanılır.
- **Sıfır Kalıntı (Zero Residue):** Test bitiminde `cleanup()` zorunludur; hassas bellek alanları `explicit_bzero` / `SecureZeroMemory` ile silinir.
- **Fail-Closed Kapsam:** Token imzası veya hedef IP doğrulanmadan tek bir bayt test çalıştırılamaz.

### 1.2. Native Go MCP Server ile İki Yönlü Uyum
Native Go MCP Server (`control-plane/internal/mcp/`) ile kurulan sözleşme:
1. **`rico_execute_probe`:** İstemciden gelen `--probe <MITRE_ID>` isteğini alır, fail-closed Ed25519 kapsam kontrolünden geçirir ve doğrudan `runner/bin/rico-runner --probe <MITRE_ID>` sürecini tetikler; DB erişilebilir olduğunda tek ACID PostgreSQL (Port 5099) transaction içinde `validation_runs`, `evidence_artifacts` ve Ed25519 imzalı `audit_ledger` kayıtlarını yazar.
2. **`rico_plugin_catalog`:** Go Control Plane `manifest.GetUnifiedCatalog()` kataloğunu okur ve derlenmiş saf C problarını `manifest.IsNativeCProbe()` üzerinden (`pure_c_probe: true/false`) dürüst biçimde ayrıştırarak sunar.
3. **`rico_recommend_probes`:** Hedef OS, taktik ve yetki seviyesine göre derlenmiş saf C problarını önceliklendirerek deterministik öneri üretir.
4. **`rico_runner_status` & `verify_zero_residue`:** Her probun 5 aşamalı yaşam döngüsündeki `verify_zero_residue` kontrolünü raporlar ve `rico_runner_status --self-test` ile runner sağlığını doğrular.

---

## 2. 5 Parti Özeti ve Kümülatif Büyüme Matrisi

| Parti | Taktik Odakları | Yeni Prob | Kümülatif Prob | Commit Sayısı | Ana Başarı Kriteri |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **Mevcut** | Web Canaries, Headers, T1082 | — | **15** | — | Temel C prob altyapısının doğrulanması |
| **Parti 1 ✅** | Discovery, Credential Access, Defense Evasion, Execution | **+50** | **65** | **58 Commit (Tamamlandı)** | Sıfır riskli çekirdek endpoint denetimlerinin tamamlanması ✅ |
| **Parti 2 ✅** | Persistence, Lateral Movement, Collection, Initial Access | **+50** | **115** | **58 Commit (Tamamlandı)** | **100+ Saf C Probu Eşiğinin Aşılması** (Milestone) ✅ |
| **Parti 3 ✅** | Privilege Escalation, Windows DACL/Token, Linux PAM/Caps | **+75** | **190** | **85 Commit (Tamamlandı)** | Derin işletim sistemi yetki ve kimlik denetimleri ✅ |
| **Parti 4 ✅** | Active Directory, Kerberos, Egress C2, Network Segmentation | **+85** | **275** | **95 Commit (Tamamlandı)** | AD/Kerberos, C2 Egress, Exfiltration, Impact & Container/Cloud denetimleri ✅ |
| **Parti 5 ✅** | Impact Canaries, Container/Cloud, Evasion, Full Matrix | **+100** | **375** | **112 Commit (Tamamlandı)** | Bulut, Arşiv, Obfuscation, Proxy Execution, Kimlik & C2 denetimleri ✅ |
| **TOPLAM (Tamamlandı)**| **12 Kurumsal MITRE Taktiği** | **+360** | **375** | **408 Commit (Tamamlandı ✅)** | **Mevcut derlenmiş: 375 MITRE + 100 AppSec = 475 Saf C Probu** |

$$\sum \text{Mevcut} (15) + \sum \text{Parti 1-5} (360) = \mathbf{375 \text{ Saf C Probu}} \quad (\mathbf{408 \text{ Atomik Commit}})$$

---

## 3. Detaylı Parti Kırılımları, Prob Listeleri ve Commit Şartnamesi

---

### ✅ PARTİ 1: Discovery, Credential Access, Defense Evasion, Execution (50 Prob | 58 Commit) — TAMAMLANDI
*Hedef:* Sıfır sistem riski taşıyan, yüksek adli kanıt değerli çekirdek endpoint keşif ve denetim probları. Mevcut 15 probun üzerine 50 yeni prob eklenerek toplam sayı **65'e** çıkarılır.

#### A. Kapsanan 50 MITRE Tekniği:
1. `T1033` - System Owner / User Discovery (`getuid`, `whoami` API)
2. `T1057` - Process Discovery (`/proc`, `CreateToolhelp32Snapshot`)
3. `T1016` - System Network Configuration Discovery (`getifaddrs`, route table)
4. `T1018` - Remote System Discovery (ARP önbelleği `/proc/net/arp`)
5. `T1083` - File and Directory Discovery (Kritik sistem dizin izinleri)
6. `T1049` - System Network Connections Discovery (`/proc/net/tcp` dinleme portları)
7. `T1007` - System Service Discovery (`systemd` birimleri / SCM API)
8. `T1087.001` - Local Account Discovery (`/etc/passwd`, `NetUserEnum`)
9. `T1087.002` - Domain Account Discovery (LDAP / AD domain kullanıcı sorgusu)
10. `T1069.001` - Local Groups Discovery (`/etc/group`, `NetLocalGroupEnum`)
11. `T1518.001` - Security Software Discovery (EDR/AV süreçlerinin tespiti)
12. `T1012` - Query Registry (`HKLM\Software\Policies` güvenlik anahtarları)
13. `T1518` - Software Discovery (Paket yöneticisi ve Uninstall registry listesi)
14. `T1614` - System Location Discovery (Saat dilimi, dil ve klavye düzeni)
15. `T1082.001` - Virtualization / Hypervisor Detection (CPUID hypervisor biti)
16. `T1003.001` - LSASS Memory Privilege Access Audit (`PROCESS_QUERY_LIMITED_INFORMATION`, 0-byte dump)
17. `T1003.008` - Linux /etc/shadow Privilege Audit (Unprivileged okuma engeli testi)
18. `T1555.003` - Browser Credential Store Audit (Chromium/Firefox profil izinleri)
19. `T1552.001` - Credentials in Files - SSH Keys (`~/.ssh/id_rsa` izin testi)
20. `T1552.004` - Private Key Discovery (X.509 ve PEM depo izinleri)
21. `T1552.003` - Bash/Zsh Command History Secrets (Geçmiş dosyası izin analizi)
22. `T1003.002` - Security Account Manager (SAM) Access Audit (SAM dosya kilidi)
23. `T1555.004` - Windows Credential Manager Audit (`CredEnumerateW` izin denetimi)
24. `T1558.003` - Kerberos Kerberoasting Canary (SPN sorgu telemetrisi)
25. `T1606.002` - SAML Token Replay Audit (Süresi dolmuş token kabul denetimi)
26. `T1110.001` - Password Guessing Rate Limit Probe (Yanıt gecikmesi canarisi)
27. `T1070.004` - File Deletion - Secure Wipe Verification (`explicit_bzero` + `unlink`)
28. `T1070.003` - Clear Command History Canary (`HISTFILE=/dev/null` EDR testi)
29. `T1562.001` - Disable Security Tools - Tamper Guard Audit (Servis durdurma yetkisi)
30. `T1036.005` - Masquerading - Process Name Spoofing (`prctl(PR_SET_NAME)`)
31. `T1222.001` - File Permissions Modification (`chmod` / `icacls` geçici rollback)
32. `T1027` - Obfuscated Files or Information (Yüksek entropili in-memory blok)
33. `T1112` - Modify Registry Security Canary (`HKCU\Software\Rric00Test` anlık silme)
34. `T1564.001` - Hidden Files and Directories (`.canary_test` anlık temizlik)
35. `T1070.006` - Timestomp Canary (`utimes` ile zaman damgası adli denetimi)
36. `T1202` - Indirect Command Execution (`execve` wrapper analizi)
37. `T1562.004` - Disable or Modify System Firewall (Firewall kural ekleme yetkisi)
38. `T1059.004` - Unix Shell Execution Canary (`posix_spawn` `/bin/true` testi)
39. `T1059.003` - Windows Command Shell Canary (`CreateProcessW` `cmd.exe /c exit 0`)
40. `T1548.001` - Setuid and Setgid File Audit (SUID ikilileri tarama)
41. `T1548.003` - Sudo and Sudoers Configuration Audit (`sudo -l -n` parolasız denetim)
42. `T1053.003` - Cron Job Permission Audit (`/etc/cron*` yazma izinleri)
43. `T1543.002` - Systemd Service File Permission Audit (`/etc/systemd/system/`)
44. `T1068` - Exploitation for Privilege Escalation - Kernel Version CVE Eşleşmesi
45. `T1611` - Escape to Host - Container Breakout Indicator (`/proc/1/cgroup`)
46. `T1059.001` - PowerShell Execution Policy Audit (`Get-ExecutionPolicy` testi)
47. `T1204.002` - Malicious File Execution Simulation (EICAR benzeri zararsız imza testi)
48. `T1106` - Native API Execution Audit (Doğrudan NTAPI `NtQuerySystemInformation`)
49. `T1569.002` - Service Execution Canary (Geçici Windows servis oluşturma testi)
50. `T1059.006` - Python Subprocess Execution Audit (Çalışma zamanı yokluğu teyidi)

#### B. Parti 1 Commit Şartnamesi (58 Commit):
- **Commit 1-50:** `feat(plugins/<tactic>): implement <technique_id> <probe_name> pure C probe` (Her prob için 1 atomik commit)
- **Commit 51-53:** `feat(runner/catalog): register Parti 1 techniques (T1033..T1059) in probe_catalog_all.c`
- **Commit 54:** `feat(manifest): update Go Control Plane probe catalog definitions for Batch 1`
- **Commit 55:** `test(runner): add Valgrind zero-leak test suite for Parti 1 C probes`
- **Commit 56:** `test(runner): verify AddressSanitizer (ASan) memory safety for Batch 1 probes`
- **Commit 57:** `test(mcp): verify Batch 1 probes execution via rico_execute_probe tool`
- **Commit 58:** `docs(plan): mark Batch 1 (50 probes, 65 cumulative) as completed`

---

### 🟢 PARTİ 2: Persistence, Lateral Movement, Collection, Initial Access (50 Prob | 58 Commit) - [TAMAMLANDI]
*Hedef:* **100+ Saf C Probu Eşiğinin Aşılması (Milestone - Tamamlandı).** Kalıcılık, yanal hareket ve veri toplama alanlarında 50 yeni prob eklenerek toplam **115 MITRE proba** ulaşıldı. GCC/Clang ASan + UBSan ve LSan sıfır hata ile doğrulandı; yerel ortamda `valgrind` ikilisi kurulu olmadığından Valgrind kapısı `valgrind` kurulu CI ortamında koşturulmak üzere hedeflenmiştir.

#### A. Kapsanan 50 MITRE Tekniği:
51. `T1547.001` - Registry Run Keys Canary (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
52. `T1053.005` - Scheduled Tasks Canary (`schtasks.exe /Create` geçici rollback)
53. `T1543.003` - Windows Service Creation Canary (Hizmet oluşturup anında silme)
54. `T1546.004` - Unix Shell Configuration Modification (`~/.bashrc` canary ekleme/silme)
55. `T1136.001` - Local Account Creation Canary (`useradd` simülasyonu / rollback)
56. `T1546.015` - Component Object Model (COM) Hijacking Canary (`HKCU\CLSID`)
57. `T1547.009` - Shortcut Modification Canary (`.lnk` hedef dosya denetimi)
58. `T1547.004` - Winlogon Helper DLL Registry Audit (`HKLM\Winlogon\Userinit`)
59. `T1574.002` - DLL Side-Loading Vulnerability Audit (Yazılabilir `PATH` dizinleri)
60. `T1546.008` - Accessibility Features / Sticky Keys Audit (`sethc.exe` hash doğrulaması)
61. `T1546.002` - Screensaver Persistence Audit (`scrnsave.exe` kayıt defteri denetimi)
62. `T1546.012` - Image File Execution Options (IFEO) Debugger Audit
63. `T1021.001` - RDP Port 3389 Synthetic TCP RST Probe (SYN-ACK sonrası anında TCP RST)
64. `T1021.002` - SMB Port 445 Connectivity Probe (Oturum açmadan başlık el sıkışması)
65. `T1021.004` - SSH Port 22 Banner Probe (Banner okuma, şifre denemeden soket kapatma)
66. `T1021.006` - Windows Remote Management (WinRM Port 5985/5986 HTTP Probe)
67. `T1570` - Lateral Tool Transfer Canary (Geçici SMB dosya aktarım denetimi)
68. `T1021.003` - Distributed Component Object Model (DCOM Port 135 Probe)
69. `T1563.002` - RDP Session Hijacking Audit (`qwinsta` / `WTSOpenServer` API denetimi)
70. `T1080` - Taint Shared Content Canary (Ağ paylaşımına geçici test bayrağı koyma)
71. `T1005` - Data from Local System Audit (Kullanıcı dökümanları izin taraması)
72. `T1039` - Data from Network Shared Drive Audit (Okunabilir paylaşımlar)
73. `T1056.001` - Keylogging Hook Detection Canary (`SetWindowsHookEx` EDR tepkisi)
74. `T1113` - Screen Capture API Audit (`BitBlt` / `GetDC` yetki kontrolü)
75. `T1115` - Clipboard Data Canary (Pano okuma izin denetimi)
76. `T1119` - Automated Collection Script Indicator (Çoklu dosya okuma hız analizi)
77. `T1125` - Video Capture Device Audit (Webcam erişim API'si denetimi)
78. `T1123` - Audio Capture Device Audit (Mikrofon erişim API'si denetimi)
79. `T1190.001` - WAF SQLi Filter Bypass Canary (Gelişmiş encoding canarisi)
80. `T1190.002` - WAF XSS Context Canary (DOM tabanlı filtre canarisi)
81. `T1190.003` - Path Traversal Canonicalization Probe (UTF-8 normalizasyon testi)
82. `T1566.001` - Phishing Attachment Extension Audit (Karantinaya alınan uzantılar)
83. `T1566.002` - Spearphishing Link Domain Validation (Güvenli DNS çözümleme testi)
84. `T1189` - Drive-by Compromise Browser Canary (Tarayıcı güvenlik bayrakları)
85. `T1195.002` - Software Supply Chain Package Integrity (İmza doğrulama denetimi)
86. `T1200` - Hardware Additions Canary (USB cihaz takma udev/PnP log denetimi)
87. `T1055.001` - DLL Injection Process Handle Audit (`PROCESS_VM_WRITE` izni testi)
88. `T1055.002` - Process Hollowing Indicator (`NtUnmapViewOfSection` izni testi)
89. `T1055.012` - Process Argument Spoofing Canary (PEB `ProcessParameters` analizi)
90. `T1027.004` - Compile After Delivery Canary (Hedefte derleyici arama testi)
91. `T1027.005` - Indicator Removal from Tools (İkili dosya strip / sembol denetimi)
92. `T1140` - Deobfuscate/Decode Files or Information (Base64 decode in-memory testi)
93. `T1218.005` - Mshta Proxy Execution Canary (mshta.exe çağrı telemetrisi)
94. `T1218.010` - Regsvr32 Proxy Execution Canary (DLLRegisterServer telemetrisi)
95. `T1218.011` - Rundll32 Proxy Execution Canary (rundll32.exe çağrı telemetrisi)
96. `T1216` - Signed Binary Proxy Execution (Wmic / Certutil telemetrisi)
97. `T1220` - XSL Script Processing Canary (`wmic os get /format:.xsl`)
98. `T1014` - Rootkit Kernel Module Audit (`/proc/modules` / `EnumDeviceDrivers`)
99. `T1562.002` - Disable Windows Event Logging Audit (EventLog servisi izinleri)
100. `T1562.009` - Safe Mode Boot Persistence Audit (`HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`)

#### B. Parti 2 Commit Şartnamesi (58 Commit):
- **Commit 59-108:** `feat(plugins/<tactic>): implement <technique_id> <probe_name> pure C probe` (50 prob için 50 commit)
- **Commit 109-111:** `feat(runner/catalog): register Parti 2 techniques (T1547..T1562) in probe_catalog_all.c`
- **Commit 112:** `feat(manifest): extend Go Control Plane catalog to 115 pure C probes`
- **Commit 113:** `test(runner): add Valgrind zero-leak test suite for Parti 2 C probes`
- **Commit 114:** `test(runner): verify ASan memory safety across 115 probes`
- **Commit 115:** `test(mcp): verify 100-probe milestone via rico_plugin_catalog and rico_recommend_probes`
- **Commit 116:** `docs(plan): celebrate 100+ milestone and mark Batch 2 as completed`

---

### 🟢 PARTİ 3: Privilege Escalation, Windows DACL, Linux PAM/Caps (75 Prob | 85 Commit) - [TAMAMLANDI ✅]
*Hedef:* İşletim sistemi çekirdek ve kullanıcı alanı yetki ayrım sınırlarının ampirik denetimi. Toplam derlenmiş MITRE C probu sayısı **190'a** (100 AppSec ile birlikte **290** saf C probuna) çıkarıldı; GCC/Clang ASan + UBSan + MinGW Win32 cross-compile + `cppcheck` ile sıfır kalıntı ve bellek hatası olmaksızın doğrulandı. (Not: Parti 4 ve 5 kapsamındaki teknikler henüz saf C olarak yazılmamıştır; geliştirme süreci devam etmektedir.)

#### A. Kapsanan 75 MITRE Tekniği:
- **Linux Yetki & İzolasyon (25 Prob):** `T1548.002` (Bypass UAC), `T1053.002` (At command audit), `T1543.001` (Launchd Daemon Audit), `T1546.005` (Trap command audit), `T1546.009` (AppInit DLLs), `T1546.010` (AppCert DLLs), `T1546.013` (Powershell Profile), `T1547.002` (Authentication Package), `T1547.003` (Time Providers), `T1547.005` (Security Support Provider), `T1547.006` (Kernel Modules and Extensions), `T1547.012` (Print Processors), `T1547.014` (Active Setup), `T1547.015` (Login Items), `T1055.003` (Thread Execution Hijacking), `T1055.004` (Asynchronous Procedure Call), `T1055.008` (Ptrace System Call Injection), `T1055.009` (Proc Memory Injection), `T1055.011` (Extra Window Memory Injection), `T1055.013` (Process Doppelgänging Indicator), `T1055.014` (VDSO Hijacking Audit), `T1574.001` (DLL Search Order Hijacking), `T1574.004` (Dylib Hijacking), `T1574.006` (LD_PRELOAD / LD_LIBRARY_PATH Audit), `T1574.007` (Path Interception by PATH Environment).
- **Windows Token & DACL Güvenliği (25 Prob):** `T1134.001` (Token Impersonation / SeImpersonatePrivilege Audit), `T1134.002` (Create Process with Token), `T1134.003` (Make and Impersonate Token), `T1134.004` (Parent PID Spoofing Canary), `T1134.005` (SID-History Injection Audit), `T1053.007` (Container Lifecycle Hooks), `T1548.004` (Elevated Execution with Prompt), `T1078.001` (Default Accounts Audit), `T1078.002` (Domain Accounts Audit), `T1078.003` (Local Accounts Audit), `T1078.004` (Cloud Accounts Audit), `T1069.002` (Domain Groups Discovery), `T1069.003` (Cloud Groups Discovery), `T1087.003` (Email Account Discovery), `T1087.004` (Cloud Account Discovery), `T1010` (Application Window Discovery), `T1217` (Browser Information Discovery), `T1580` (Cloud Infrastructure Discovery), `T1538` (Cloud Service Dashboard Discovery), `T1526` (Cloud Service Discovery), `T1482` (Domain Trust Discovery), `T1040` (Network Sniffing Raw Socket Audit), `T1201` (Password Policy Discovery), `T1124` (System Time Discovery), `T1497.001` (Virtualization/Sandbox Evasion - System Checks).
- **Savunma Atlama & Anti-Forenzik (25 Prob):** `T1497.002` (User Activity Checks), `T1497.003` (Time Based Evasion - Sleep Acceleration Test), `T1070.001` (Clear Windows Event Logs Audit), `T1070.002` (Clear Linux System Logs Audit), `T1070.005` (Network Share Connection Removal), `T1562.003` (Impair Command History Logging), `T1562.006` (Indicator Blocking - Driver Blocklist Audit), `T1562.007` (Disable or Modify Cloud Security Tools), `T1562.008` (Disable Cloud Logs), `T1036.001` (Invalid Code Signatures Canary), `T1036.003` (Rename System Utilities), `T1036.004` (Masquerade Task or Service), `T1036.006` (Space after Filename Canary), `T1036.007` (Double File Extension Canary), `T1006` (Direct Volume Access `\\.\PhysicalDrive0` Audit), `T1564.002` (Hidden Users Audit), `T1564.003` (Hidden Window Audit), `T1564.004` (NTFS Alternate Data Streams - ADS Canary), `T1564.005` (Hidden File System Partition Audit), `T1564.006` (Run Virtual Instance Canary), `T1564.007` (VBA Stomping Indicator), `T1218.001` (Compiled HTML File Canary), `T1218.002` (Control Panel Item Canary), `T1218.003` (Electron Application Canary), `T1218.004` (InstallUtil Canary).

#### B. Parti 3 Commit Şartnamesi (85 Commit):
- **Commit 117-191:** `feat(plugins/<tactic>): implement <technique_id> <probe_name> pure C probe` (75 prob için 75 commit)
- **Commit 192-195:** `feat(runner/catalog): register Parti 3 techniques in probe_catalog_all.c`
- **Commit 196:** `feat(manifest): extend Go Control Plane catalog to 190 pure C probes`
- **Commit 197:** `test(runner): Valgrind leak tests for token, PAM, and injection probes`
- **Commit 198:** `test(runner): ASan stress test suite across 190 probes`
- **Commit 199:** `test(mcp): verify Batch 3 tools and resources across 190 probes`
- **Commit 200:** `test(e2e): run end-to-end campaign validation with 190 pure C probes`
- **Commit 201:** `docs(plan): mark Batch 3 as completed (190 cumulative probes)`

---

### ✅ PARTİ 4: Active Directory, Kerberos, Egress C2, Network Segmentation (85 Prob | 95 Commit) — TAMAMLANDI
*Hedef:* Kurumsal Active Directory, Kerberos protokolleri, ağ segmentasyonu ve C2 çıkış filtrelemelerinin ampirik denetimi. Toplam MITRE saf C prob sayısı **275'e** (100 AppSec probu ile birlikte toplam **375'e**) çıkarılmıştır.

#### A. Kapsanan 85 MITRE Tekniği:
- **Active Directory & Kerberos (30 Prob):** `T1558.001` (Golden Ticket Indicator), `T1558.002` (Silver Ticket Indicator), `T1558.004` (AS-REP Roasting Canary), `T1550.002` (Pass the Hash Indicator), `T1550.003` (Pass the Ticket Indicator), `T1550.004` (Web Session Cookie Replay), `T1556.002` (Password Filter DLL Audit), `T1556.003` (Pluggable Authentication Modules - PAM Backdoor Audit), `T1556.004` (Network Provider DLL Audit), `T1207` (Rogue Domain Controller / DCShadow Audit), `T1098.001` (Additional Cloud Credentials), `T1098.002` (Additional Email Delegate Permissions), `T1098.003` (Additional Cloud Roles), `T1098.004` (SSH Authorized Keys Modification), `T1098.005` (Device Registration), `T1187` (Forced Authentication - WebDAV/SMB Canary), `T1212` (Exploitation for Credential Access), `T1557.001` (LLMNR/NBT-NS Poisoning Canary), `T1557.002` (ARP Cache Poisoning Canary), `T1557.003` (DHCP Spoofing Canary), `T1553.002` (Install Root Certificate Canary), `T1553.003` (SIP and Trust Provider Hijacking), `T1553.004` (Install Digital Certificate), `T1553.005` (Mark-of-the-Web Bypass Canary), `T1553.006` (Code Signing Policy Bypass), `T1222.002` (Linux File Permission Modification), `T1565.001` (Stored Data Manipulation Canary), `T1565.002` (Transmitted Data Manipulation Canary), `T1565.003` (Runtime Data Manipulation Canary), `T1491.001` (Internal Defacement Canary).
- **Komuta Kontrol & Egress Evasion (30 Prob):** `T1071.002` (File Transfer Protocols Egress Probe), `T1071.003` (Mail Protocols Egress Probe), `T1095` (Non-Application Layer Protocol - Raw ICMP Probe), `T1572` (Protocol Tunneling - DNS/HTTP Tunnel Canary), `T1001.001` (Data Jitter Canary), `T1001.002` (Data Size Randomization Canary), `T1001.003` (Custom Cryptographic Protocol Handshake), `T1568.001` (Fast Flux DNS Canary), `T1568.002` (Domain Generation Algorithms - DGA Test), `T1573.001` (Symmetric Encrypted C2 Channel Handshake), `T1573.002` (Asymmetric Encrypted C2 Handshake), `T1105` (Ingress Tool Transfer Verification), `T1104` (Multi-Stage Channels Probe), `T1092` (Communication Through Removable Media), `T1041` (Exfiltration Over C2 Channel Canary), `T1011.001` (Exfiltration over Bluetooth), `T1052.001` (Exfiltration to USB Drive), `T1567.001` (Exfiltration to Code Repository Canary), `T1567.002` (Exfiltration to Cloud Storage Canary), `T1048.001` (Exfiltration Over Symmetric Encrypted Non-C2), `T1048.002` (Exfiltration Over Asymmetric Encrypted Non-C2), `T1048.003` (Exfiltration Over Unencrypted Non-C2), `T1029` (Scheduled Transfer Canary), `T1030` (Data Transfer Size Limits Canary), `T1537` (Transfer Data to Cloud Account), `T1020` (Automated Exfiltration Canary), `T1529` (System Shutdown/Reboot Privilege Audit), `T1485` (Data Destruction Guardrail Audit), `T1486` (Data Encrypted for Impact - Zero-Residue File Canary), `T1489` (Service Stop Privilege Audit).
- **Ağ Segmentasyonu & Savunma (25 Prob):** `T1531` (Account Access Removal Audit), `T1561.001` (Disk Content Wipe Guardrail Audit), `T1561.002` (Disk Structure Wipe Guardrail Audit), `T1499.001` (OS Exhaustion Flood Indicator), `T1499.002` (Service Exhaustion Flood Indicator), `T1499.003` (Application Exhaustion Flood Indicator), `T1499.004` (Application or System Exploitation Indicator), `T1498.001` (Direct Network Flood Indicator), `T1498.002` (Reflection Network Flood Indicator), `T1490` (Inhibit System Recovery - Volume Shadow Copy Audit), `T1496` (Resource Hijacking - Compute Exhaustion Canary), `T1495` (Firmware Corruption Guardrail Audit), `T1600.001` (Reduce Key Space Canary), `T1600.002` (Disable Crypto Hardware Canary), `T1601.001` (Patch System Image Audit), `T1601.002` (Downgrade System Image Audit), `T1211` (Exploitation for Defense Evasion), `T1610` (Deploy Container Canary), `T1612` (Build Container Image Canary), `T1613` (Container and Resource Discovery), `T1609` (Execution in Container Canary), `T1525` (Cloud Resource Hijacking Audit), `T1578.001` (Create Cloud Snapshot), `T1578.002` (Delete Cloud Snapshot Guardrail), `T1578.003` (Revert Cloud Instance).

#### B. Parti 4 Commit Şartnamesi (95 Commit):
- **Commit 202-286:** `feat(plugins/<tactic>): implement <technique_id> <probe_name> pure C probe` (85 prob için 85 commit)
- **Commit 287-290:** `feat(runner/catalog): register Parti 4 techniques in probe_catalog_all.c`
- **Commit 291:** `feat(manifest): extend Go Control Plane catalog to 275 pure C probes`
- **Commit 292:** `test(runner): Valgrind leak tests for AD, Kerberos, and C2 probes`
- **Commit 293:** `test(runner): ASan stress test suite across 275 probes`
- **Commit 294:** `test(detection): correlate Wazuh EDR detections against Batch 4 network probes`
- **Commit 295:** `test(mcp): verify Batch 4 tools with 275 pure C probes`
- **Commit 296:** `docs(plan): mark Batch 4 as completed (275 cumulative probes)`

---

### ✅ PARTİ 5: Impact Canaries, Container/Cloud, Evasion, Full 375 Matrix (100 Prob | 112 Commit) — TAMAMLANDI
*Hedef:* Geriye kalan ileri düzey etki, bulut, donanım, sanallaştırma, arşivleme, obfuscation, sistem ikilisi vekil yürütme ve kimlik doğrulama teknikleri eklenerek **375 MITRE saf C probuna** (100 AppSec probu ile birlikte toplam **475 saf C probuna**) ulaşılmıştır.

#### A. Kapsanan 100 MITRE Tekniği:
- **Bulut, Konteyner & Sanallaştırma (35 Prob):** `T1578.004` (Modify Cloud Compute Instance), `T1578.005` (Delete Cloud Instance Guardrail), `T1560.001` (Archive via Utility - tar/zip canary), `T1560.002` (Archive via Library - zlib in-memory), `T1560.003` (Archive via Custom Method), `T1120` (Peripheral Device Discovery), `T1497` (Virtualization/Sandbox Evasion), `T1534` (Internal Spearphishing Canary), `T1559.001` (Inter-Process Communication - COM), `T1559.002` (Dynamic Data Exchange - DDE), `T1559.003` (XPC Services on macOS/UNIX), `T1569.001` (Launchctl Service Execution), `T1548` (Abuse Elevation Control Mechanism), `T1546.001` (File Association Hijacking), `T1546.003` (WMI Event Subscription Canary), `T1546.007` (Netsh Helper DLL), `T1546.011` (Application Shimming Audit), `T1546.014` (Emond Persistence), `T1546.016` (Installer Packages), `T1547.007` (Boot or Logon Initialization Scripts), `T1547.008` (LSASS Driver Injection Audit), `T1547.010` (Port Monitors), `T1547.013` (XDG Autostart Entries), `T1574.005` (Executable Installer File Permissions), `T1574.008` (Path Interception by Search Order), `T1574.009` (Path Interception by Unquoted Path), `T1574.010` (Services File Permissions), `T1574.011` (Services Registry Permissions), `T1574.012` (COR_PROFILER Environment Audit), `T1574.013` (Kernel Callback Table Hijacking), `T1055.005` (Thread Local Storage - TLS Callback), `T1055.015` (ListPlanting Indicator), `T1027.001` (Binary Padding Canary), `T1027.002` (Software Packing Indicator), `T1027.003` (Steganography Canary).
- **Gelişmiş Savunma Atlama & Antivirüs (35 Prob):** `T1027.006` (HTML Smuggling Indicator), `T1027.007` (Dynamic API Resolution - GetProcAddress obfuscation), `T1027.008` (Stripped Payloads Indicator), `T1027.009` (Embedded Payloads Canary), `T1027.010` (Command Obfuscation - Token Insertion), `T1218.007` (Msiexec Proxy Execution), `T1218.008` (Odbcconf Proxy Execution), `T1218.009` (Regsvcs/Regasm Proxy Execution), `T1218.012` (Verclsid Proxy Execution), `T1218.013` (Mavinject Proxy Execution), `T1218.014` (MMC Console Proxy Execution), `T1221` (Template Injection Canary), `T1003.003` (NTDS.dit Access Audit), `T1003.004` (LSA Secrets Audit), `T1003.005` (Cached Domain Credentials Audit), `T1003.006` (DCSync Simulation - DSGetNCChanges probe), `T1003.007` (Proc Filesystem Memory Audit), `T1552.002` (Credentials in Registry), `T1552.005` (Cloud Instance Metadata API SSRF Token), `T1552.006` (Group Policy Preferences Password Audit), `T1552.007` (Container API Credentials Audit), `T1555.001` (Keychain Credential Audit), `T1555.002` (Securityd Memory Audit), `T1555.005` (Password Managers Database Audit), `T1649` (Steal or Forge Authentication Certificates), `T1556.001` (Domain Controller Authentication Package), `T1556.005` (Reversible Encryption in AD Audit), `T1556.006` (Multi-Factor Authentication Bypass Indicator), `T1556.007` (Hybrid Identity Password Synchronization Audit), `T1556.008` (Network Device Authentication Secrets), `T1539.001` (HttpOnly Cookie Flag Bypass Indicator), `T1539.002` (SameSite Lax/Strict Enforce Audit), `T1557` (Adversary-in-the-Middle Canary), `T1620` (Reflective Code Loading Indicator), `T1622` (Debugger Evasion - IsDebuggerPresent).
- **Nihai Etki, Donanım & Çekirdek (30 Prob):** `T1656` (Impersonation Canary), `T1659` (Content Injection Canary), `T1647` (Plist File Modification), `T1008` (Fallback Channels Canary), `T1102.001` (Dead Drop Resolver Canary), `T1102.002` (Bidirectional Web Service C2), `T1102.003` (One-Way Web Service C2), `T1568.003` (DNS Calculation Canary), `T1583` (Acquire Infrastructure Indicator), `T1584` (Compromise Infrastructure Indicator), `T1585` (Establish Accounts Indicator), `T1586` (Compromise Accounts Indicator), `T1587` (Develop Capabilities Indicator), `T1588` (Obtain Capabilities Indicator), `T1074.001` (Local Data Staging Canary), `T1074.002` (Remote Data Staging Canary), `T1114.001` (Local Email Collection), `T1114.002` (Remote Email Collection), `T1114.003` (Email Forwarding Rule Audit), `T1124.001` (NTP Server Spoofing Indicator), `T1205.001` (Port Knocking Verification Probe), `T1205.002` (Socket Filters / BPF Filter Audit), `T1602.001` (Router Configuration Discovery), `T1602.002` (Switch Configuration Discovery), `T1016.001` (Internet Connection Discovery), `T1016.002` (Wi-Fi Discovery), `T1037.001` (Logon Script - Windows), `T1037.002` (Logon Script - Mac), `T1037.004` (RC Scripts - Linux), `T1037.005` (Startup Items - Linux).

#### B. Parti 5 Commit Şartnamesi (112 Commit):
- **Commit 297-396:** `feat(plugins/<tactic>): implement <technique_id> <probe_name> pure C probe` (100 prob için 100 commit)
- **Commit 397-401:** `feat(runner/catalog): register all 375 techniques in probe_catalog_all.c`
- **Commit 402:** `feat(manifest): finalize 375 pure C probe catalog in Go Control Plane`
- **Commit 403:** `test(runner): execute Valgrind zero-leak test across full 375-probe catalog`
- **Commit 404:** `test(runner): ASan memory safety validation for complete 375-probe portfolio`
- **Commit 405:** `test(mcp): E2E JSON-RPC verification for all 375 probes via rico_execute_probe`
- **Commit 406:** `test(detection): full correlation test suite with Wazuh EDR for 375 techniques`
- **Commit 407:** `docs(architecture): generate automated 375 MITRE ATT&CK C coverage matrix`
- **Commit 408:** `docs(plan): complete Phase 16/17 master plan (375 pure C probes, 100% matrix)`

---

## 4. Geliştirici ve LLM Agent İş Akışı

Herhangi bir C probu kodlanırken ve commit hazırlanırken şu deterministik döngü izlenecektir:

```mermaid
flowchart TD
    S1["1. C Kaynak Kodunu Yaz<br/>plugins/<tactic>/<tech>/probe.c"] --> S2["2. Kataloğa Kaydet<br/>runner/src/probe_catalog_all.c"]
    S2 --> S3["3. Derle & ASan Testi<br/>make bin/rico-runner"]
    S3 --> S4["4. Valgrind Sıfır Sızıntı Denetimi<br/>scripts/valgrind_threshold_gate.py"]
    S4 --> S5["5. MCP Server ile Doğrula<br/>rico_execute_probe --probe <ID>"]
    S5 --> S6["6. Atomik Commit Oluştur<br/>feat(plugins/...): implement ..."]
```

### Commit Mesaj Standartları:
Tüm commit'ler Conventional Commits formatında, İngilizce ve net kapsam belirterek atılacaktır:
- `feat(plugins/<tactic>): implement <Txxxx> <probe_name> pure C probe`
- `feat(runner/catalog): register <Txxxx> in probe_catalog_all.c`
- `test(runner/<tactic>): add zero-residue and leak test for <Txxxx>`

---

## 5. Doğrulama, EDR ve Bellek Güvenliği Kapıları (CI/CD Gates)

1. **Valgrind / LSan Sıfır Sızıntı Kapısı (CI Hedefi):**
   - `definitely_lost == 0`, `indirectly_lost == 0`, `possibly_lost == 0`. `valgrind` kurulu olmayan lokal ortamlarda eşdeğer kaçak denetimi GCC/Clang LeakSanitizer (`LSan` inside `ASan`) ile icra edilir; `valgrind` ikilisi olmadan Valgrind geçmiş gibi raporlanamaz.
2. **GCC/Clang AddressSanitizer & UBSan (`test_asan_strict`, `test_clang_asan`, `test_clang_ubsan`):**
   - Heap-buffer-overflow, stack-use-after-return, global-buffer-overflow ve undefined behavior toleransı **0**'dır.
3. **Fail-Closed Kapsam Kapısı:**
   - Hedef IP kapsam dışındaysa veya Ed25519 imzası geçersizse `bin/rico-runner` derhal sonlanır.
4. **PostgreSQL Port 5099 Kapısı:**
   - Veritabanı bağlantı noktası kesinlikle `5099` portudur; 5432 tespit edildiğinde sistem fail-closed durur.
5. **Sıfır Kalıntı Kapısı (Zero-Residue Gate):**
   - Test sonrasında hedefte yeni dosya, açık port veya yetim süreç kalmadığı her probun `verify_zero_residue` aşaması ve `rico_runner_status --self-test` ile doğrulanır.
