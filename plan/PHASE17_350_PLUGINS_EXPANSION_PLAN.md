# 🛡️ Rric00 (Rico) — Kurumsal MITRE ATT&CK Doğrulama Eklentileri 350-Eklenti Genişletme Planı (150 -> 350 Eklenti)

> **Belge Tipi:** Mimari Yol Haritası ve Uygulama Şartnamesi (Phase 17 Master Plan)  
> **Mevcut Durum:** 150 Atomik Doğrulama Eklentisi (12 MITRE ATT&CK Kurumsal Taktiği)  
> **Hedef Durum:** 350 Atomik Doğrulama Eklentisi (Tam Kapsamlı Kurumsal Matris)  
> **Yeni Eklenecek:** 200 Atomik Doğrulama Eklentisi  
> **Bağlayıcı İlkeler:** [`GEMINI.md`](../GEMINI.md) — Dürüstlük, Sıfır Kalıntı (`explicit_bzero`), Fail-Closed Kapsam Doğrulama, PostgreSQL Port `5099`, İki Katmanlı Eklenti Mimarisi (Schema v3.0 YAML + Python SDK).

---

## 1. Yönetici Özeti ve Mimari Vizyon

Rric00 platformu, kurumsal savunma kontrollerini (EDR, XDR, SIEM, WAF, DLP, Segmentation, Active Directory Güvenliği, Bulut & Konteyner Korumaları) ampirik ve zararsız olarak test eden **"Kanıta Dayalı Güvenlik Doğrulama Platformu (Evidence-Driven Security Validation Platform)"**dur.

Faz 16 itibarıyla sistemde 150 doğrulanmış eklenti bulunmaktadır. Ancak küresel kurumsal savunma standartlarında (MITRE ATT&CK Enterprise v14/v15 matrisinin ~200+ tekniği ve ~400+ alt tekniği) derinlemesine görünürlük sağlamak için:
1. **İleri Seviye Alt Teknikler:** API kancalama (API Hooking), LPC/ALPC enjeksiyonu, SAML/OAuth manipülasyonu, ADCS (Active Directory Certificate Services ESC1-ESC8), bulut yetki zincirleri (AssumeRole chains), ve eBPF/çekirdek korumaları gibi derin enterprise vektörlerinin sisteme eklenmesi gerekmektedir.
2. **Kapsam Genişletme:** 150 eklentiden **350 eklentiye (+200 yeni eklenti)** geçilerek kurumsal savunma kontrollerinin ampirik kapsama oranı %80+ seviyesine çıkarılacaktır.
3. **Recommender Eylem Uzayı Ölçeklemesi:** POMDP Recommender eylem uzayı 156'dan **356 eyleme** (6 yaşam döngüsü aksiyonu + 350 eklenti seçimi) genişletilecek; PyTorch `MaskableActorCritic` ve uncertainty motoru sub-millisecond CPU çıkarım performansını koruyacaktır.

Bu plan, **tam 200 yeni atomik doğrulama eklentisi** ekleyerek toplam eklenti sayısını **350'ye** çıkarmak için gerekli matematiksel dağılımı, 4 güvenlik dönüşüm aksiyomunu, 4 dalga (wave) halindeki partili yürütme takvimini ve sistem entegrasyonunu belirler.

---

## 2. Mevcut ve Hedef Taktik Dağılım Matrisi

| # | MITRE ATT&CK Taktiği | Taktik ID | Dizin Yolu | Mevcut (Faz 16) | Yeni Eklenecek | Hedef Sayı (Faz 17) |
| :-: | :--- | :--- | :--- | :-: | :-: | :-: |
| **1** | Initial Access (İlk Erişim) | TA0001 | `plugins/initial_access/` | 8 | **+16** | **24** |
| **2** | Execution (Yürütme) | TA0002 | `plugins/execution/` | 12 | **+16** | **28** |
| **3** | Persistence (Kalıcılık) | TA0003 | `plugins/persistence/` | 15 | **+17** | **32** |
| **4** | Privilege Escalation (Yetki Yükseltme) | TA0004 | `plugins/privilege_escalation/` | 15 | **+17** | **32** |
| **5** | Defense Evasion (Savunma Atlama) | TA0005 | `plugins/defense_evasion/` | 19 | **+23** | **42** |
| **6** | Credential Access (Kimlik Erişimi) | TA0006 | `plugins/credential_access/` | 19 | **+23** | **42** |
| **7** | Discovery (Keşif) | TA0007 | `plugins/discovery/` | 19 | **+23** | **42** |
| **8** | Lateral Movement (Yanal Hareket) | TA0008 | `plugins/lateral_movement/` | 12 | **+16** | **28** |
| **9** | Collection (Toplama) | TA0009 | `plugins/collection/` | 9 | **+13** | **22** |
| **10** | Command & Control (C2) | TA0011 | `plugins/c2/` | 8 | **+12** | **20** |
| **11** | Exfiltration (Veri Sızdırma) | TA0010 | `plugins/exfiltration/` | 6 | **+10** | **16** |
| **12** | Impact (Etki) | TA0040 | `plugins/impact/` | 8 | **+14** | **22** |
| **TOPLAM** | **12 Kurumsal Taktik** | — | — | **150** | **+200** | **350** |

$$\sum \text{Mevcut} (150) + \sum \text{Yeni} (200) = 350 \text{ Atomik Doğrulama Eklentisi}$$

---

## 3. Güvenlik Garantisi: 4 Dönüşüm Aksiyomu (Safety Axioms)

Her yeni eklenti istismar (exploitation) veya zararlı yük çalıştırmaz; aşağıdaki 4 aksiyom doğrultusunda zararsız kanıtlama yapar:

```mermaid
flowchart TD
    subgraph Axioms ["Rric00 4 Güvenlik Dönüşüm Aksiyomu"]
        A1["Aksiyom 1: Hak ve Yapılandırma Denetimi (Read-Only DACL / Sysctl / Token / File Mode)"]
        A2["Aksiyom 2: Kriptografik Kanarya (RAM-Only Sentetik Bilet / 0-Bayt Döküm / explicit_bzero)"]
        A3["Aksiyom 3: Milisaniyelik Rollback (Geçici Kanarya Dosyası / Registry / Unit -> LIFO / Finally Silme)"]
        A4["Aksiyom 4: Sınırlı Prob ve TCP RST (Max N<=5 Port / 32-Bayt Kanarya / Anında Soket Kapatma)"]
    end

    A1 --> V1["Zararsız, Deterministik Kanıt"]
    A2 --> V1
    A3 --> V1
    A4 --> V1
    V1 --> ZP["Sıfır Kalıntı Garantisi (Zero System Residue)"]
```

1. **Aksiyom 1 (Hak/Kural Denetimi):** İstismar yükü göndermek yerine yapılandırma, DACL ve yetki seviyesini salt-okunur denetle.
2. **Aksiyom 2 (Kriptografik Kanarya):** Parola ve bellek dökümü yerine sentetik test hesabı, RAM'de SHA-256 ve anında bellek sıfırlama (`explicit_bzero`).
3. **Aksiyom 3 (Milisaniyelik Rollback):** Kalıcı arka kapı yerine geçici kanarya ve LIFO kancaları ile `finally` bloğunda anında temizleme.
4. **Aksiyom 4 (Sınırlı Prob & TCP RST):** DoS ve taşkınlık yerine sınırlı port tarama ($N \le 5$), 32-bayt kanarya ve TCP RST.

---

## 4. Eklenecek 200 Yeni Eklentinin Taktiksel ve Teknik Şartnamesi

### 4.1. Dalga 1: Erişim, Yürütme ve Kalıcılık (50 Eklenti)

#### Initial Access (+16 Eklenti)
1. `T1195.001`: Compromise Software Supply Chain (Build tools / CI pipeline compromise audit)
2. `T1195.003`: Compromise Hardware Supply Chain (Firmware hash / UEFI DBX revocation list audit)
3. `T1078.002`: Domain Accounts (Domain account password policy, kerberos armoring audit)
4. `T1078.004`: Cloud Accounts (MFA enforcement on privileged cloud tenant roles audit)
5. `T1199`: Trusted Relationship (Partner VPN/mTLS certificate trust store validation audit)
6. `T1200`: Hardware Additions (USB mass storage authorization & udev policy audit)
7. `T1566.003`: Spearphishing via Service (Chat/collaboration webhook authentication audit)
8. `T1189.001`: Drive-by Target Script Execution (CORS & CSP header restriction audit)
9. `T1190.001`: Web App SQLi Vulnerability Canary (Safe syntax-only parameterized check)
10. `T1190.002`: Web App Command Injection Canary (Safe echo canary with zero shell side-effects)
11. `T1190.003`: SSRF Metadata Endpoint Bypass (Header-based loopback prevention audit)
12. `T1190.004`: Deserialization Endpoint Audit (ObjectInputStream / SafeLoader policy check)
13. `T1190.005`: Path Traversal Static File Audit (Canonical path boundary check `..` restriction)
14. `T1078.005`: Service Accounts (Service account interactive login restriction audit)
15. `T1133.001`: RDP Gateway Access Policy (Network Level Authentication NLA enforcement audit)
16. `T1133.002`: Bastion Host SSH Key Policy (Agent forwarding & host key pinning audit)

#### Execution (+16 Eklenti)
17. `T1059.002`: AppleScript (macOS AppleScript / osascript execution restriction audit)
18. `T1059.008`: Network Device CLI (SSH/Telnet banner and terminal policy audit)
19. `T1059.009`: Cloud Serverless Functions (AWS Lambda / Cloud Functions runtime security policy audit)
20. `T1203`: Exploitation for Client Execution (Office / PDF reader protected view & sandbox audit)
21. `T1559.001`: Inter-Process Communication: Component Object Model (DCOM launch permissions DACL audit)
22. `T1559.002`: Dynamic Data Exchange (Excel DDE execution restrictions in registry audit)
23. `T1559.003`: XPC Services (macOS XPC service entitlement & code-signature validation audit)
24. `T1129`: Shared Modules (LoadLibrary / dlopen search path verification audit)
25. `T1609.001`: Container Runtime Execution (crictl / docker exec audit logging validation)
26. `T1610.001`: Kubernetes Deployment Exec Probe (Kube-apiserver exec authorization audit)
27. `T1053.006`: Systemd Timers (Transient systemd timer creation & instant deletion canary)
28. `T1072`: Software Deployment Tools (Ansible / SCCM agent execution policy audit)
29. `T1059.010`: Lua Scripting (Embedded Lua engine restriction audit)
30. `T1059.011`: Ruby Scripting (Ruby interactive / safe-level execution audit)
31. `T1059.012`: Perl Scripting (Perl taint-mode `-T` execution policy audit)
32. `T1204.001`: Malicious Link Execution (Canary URI handler protocol association audit)

#### Persistence (+17 Eklenti)
33. `T1546.002`: Screensaver (Windows Screensaver .scr path and timeout registry audit)
34. `T1546.007`: Netsh Helper DLL (netsh add helper registry key DACL audit)
35. `T1546.009`: AppCert DLLs (AppCertDlls registry value security audit)
36. `T1546.010`: AppInit DLLs (AppInit_DLLs LoadAppInit_DLLs registry lockdown audit)
37. `T1546.011`: Application Shimming (Application Compatibility Database sdbinst audit)
38. `T1546.013`: PowerShell Profile (PowerShell profile.ps1 permissions and ExecutionPolicy audit)
39. `T1546.014`: Emond (macOS Event Monitor daemon configuration audit)
40. `T1547.002`: Authentication Package (LSA Authentication Packages registry audit)
41. `T1547.003`: Time Providers (Windows Time Provider dll registry DACL audit)
42. `T1547.005`: Security Support Provider (SSP DLLs registry value audit)
43. `T1547.008`: LSA Notification Packages (LSA Notification Packages registry audit)
44. `T1547.010`: Port Monitors (Windows Spooler Port Monitor registry DACL audit)
45. `T1547.012`: Print Processors (Print Processor DLL directory write DACL audit)
46. `T1547.014`: Active Setup (Active Setup Installed Components registry audit)
47. `T1547.015`: Login Items (macOS Login Items and launchd job audit)
48. `T1543.005`: Container Lifecycle Hooks (Docker/K8s postStart/preStop lifecycle hook audit)
49. `T1136.001`: Create Local Account (Ephemeral canary local test account check)

#### Privilege Escalation (Dalga 1 Giriş — +1 Eklenti)
50. `T1548.005`: Temporary Elevated Privileges (sudo timeout ticket /var/run/sudo/ts audit)

---

### 4.2. Dalga 2: Yetki Yükseltme ve Savunma Atlama (50 Eklenti)

#### Privilege Escalation (+16 Eklenti)
51. `T1548.006`: macOS Authorization Rights (Security framework authorizationdb audit)
52. `T1574.004`: Dylib Hijacking (macOS LC_LOAD_DYLIB rpath write DACL audit)
53. `T1574.005`: Path Interception via PATH (User-writable directory at beginning of PATH audit)
54. `T1574.007`: Path Interception via Search Order (Unquoted service paths spaces audit)
55. `T1574.008`: Path Interception via PATH Environment (Windows current working directory search audit)
56. `T1574.009`: Path Interception via Unquoted Path (Win32 service unquoted binary path audit)
57. `T1574.010`: Services File Permissions Weakness (Weak file DACL on service binary executable audit)
58. `T1574.011`: Services Registry Permissions Weakness (Weak registry DACL on service ImagePath audit)
59. `T1574.012`: COR_PROFILER Environment Hijacking (.NET CLR Profiler registry audit)
60. `T1574.013`: Kernel Callback Table Hooking (GUI thread KernelCallbackTable write audit)
61. `T1055.002`: Portable Executable Injection (Process memory virtual allocation DACL audit)
62. `T1055.003`: Thread Execution Hijacking (SetThreadContext API permissions audit)
63. `T1055.004`: Asynchronous Procedure Call (QueueUserAPC handle rights audit)
64. `T1055.005`: Thread Local Storage (TLS Callback directory execution audit)
65. `T1055.008`: Ptrace System Calls (ptrace PTRACE_ATTACH process trace permissions audit)
66. `T1055.009`: Proc Memory Injection (/proc/$PID/mem write permission audit)

#### Defense Evasion (+23 Eklenti)
67. `T1027.003`: Steganography (Synthetic image header comment data canary probe)
68. `T1027.004`: Compile After Delivery (Presence of development compilers on production nodes audit)
69. `T1027.005`: Indicator Removal from Tools (Stripped symbols and ELF section header audit)
70. `T1027.006`: HTML Smuggling (MIME type / blob URI file download sandbox audit)
71. `T1027.007`: Dynamic API Resolution (PE Export table hashing vs GetProcAddress audit)
72. `T1036.001`: Invalid Code Signatures (Untrusted / revoked Authenticode digital signature audit)
73. `T1036.002`: Right-to-Left Override (Unicode RLO character in filename detection audit)
74. `T1036.003`: Rename System Utilities (Known LOLBAS execution under renamed binaries audit)
75. `T1036.004`: Masquerade Task or Service (System service name collision audit)
76. `T1036.006`: Space after Filename (Trailing spaces in executable names audit)
77. `T1036.007`: Double File Extension (Benign double extension .pdf.exe canary audit)
78. `T1070.002`: Clear Linux Logs (journalctl /var/log/audit/audit.log permissions audit)
79. `T1070.003`: Clear Command History (HISTFILE / bash history file permissions audit)
80. `T1070.005`: Network Share Connection Removal (net use /delete connection teardown audit)
81. `T1112.001`: Modify System Registry: Safe Mode (SafeBoot Minimal/Network drivers registry audit)
82. `T1140`: Deobfuscate/Decode Files or Information (Certutil / base64 decode execution audit)
83. `T1218.001`: Compiled HTML File (hh.exe execution restrictions audit)
84. `T1218.002`: Control Panel Item (control.exe / .cpl applet execution policy audit)
85. `T1218.003`: CMSTP (cmstp.exe INF execution policy audit)
86. `T1218.004`: InstallUtil (InstallUtil.exe uninstall method bypass audit)
87. `T1218.005`: Mshta (mshta.exe HTA execution policy audit)
88. `T1218.008`: Odbcconf (odbcconf.exe DLL registration audit)
89. `T1218.009`: Regsvcs/Regasm (regsvcs.exe / regasm.exe COM registration audit)

#### Credential Access (Dalga 2 Giriş — +11 Eklenti)
90. `T1003.005`: Cached Domain Credentials (DCC2 / MSCACHE2 registry hive DACL audit)
91. `T1003.006`: DCSync Rights Audit (DRSGetNCChanges Active Directory permissions audit)
92. `T1003.007`: Proc Filesystem Credential Audit (/proc/$PID/environ secret leakage audit)
93. `T1555.001`: Keychain (macOS Keychain access control list security audit)
94. `T1555.002`: Security Account Manager (SAM backup copies in RegBack/VSS audit)
95. `T1555.005`: Password Managers (KeePass / 1Password database file locking audit)
96. `T1552.002`: Credentials in Registry (HKCU/HKLM PuTTY and WinSCP saved passwords audit)
97. `T1552.003`: Bash History (Presence of plain-text passwords in ~/.bash_history audit)
98. `T1552.006`: Group Policy Preferences (SYSVOL Groups.xml cpassword presence audit)
99. `T1552.007`: Shared Web Credentials (Credential Locker vault directory permissions audit)
100. `T1556.001`: Kerberos Delegation (Active Directory unconstrained / constrained delegation audit)

---

### 4.3. Dalga 3: Kimlik Bilgisi, Keşif ve Yanal Hareket (50 Eklenti)

#### Credential Access (+12 Eklenti)
101. `T1556.002`: Password Filter DLLs (LSA Notification Packages / password filter DLL audit)
102. `T1556.003`: Pluggable Authentication Modules (Linux /etc/pam.d/ common-auth configuration audit)
103. `T1556.004`: Network Provider DLLs (NetworkProvider Order and credential provider audit)
104. `T1557.002`: ARP Spoofing Probe (Static ARP table integrity and inspection probe)
105. `T1557.003`: DHCP Spoofing Probe (Rogue DHCP offer detection and option 82 audit)
106. `T1110.002`: Password Cracking (Audit of password hash complexity against weak dictionary rules)
107. `T1110.003`: Password Spraying (Kerberos pre-auth failure Event ID 4771 telemetry audit)
108. `T1110.004`: Credential Stuffing (Web login rate limiting and IP reputation audit)
109. `T1187`: Forced Authentication (WebDAV / SMB outbound UNC path coercion audit)
110. `T1606.001`: Web Cookies Forgery (Cookie SameSite and Secure flags enforcement audit)
111. `T1621`: Multi-Factor Authentication Request Generation (MFA fatigue / push notification rate limit audit)
112. `T1649`: Steal or Forge Authentication Certificates (Active Directory Certificate Services ADCS ESC1-ESC8 audit)

#### Discovery (+23 Eklenti)
113. `T1010`: Application Window Discovery (Enumerate open window titles without capturing screen)
114. `T1087.003`: Email Accounts Discovery (Active Directory Exchange/O365 email attributes audit)
115. `T1087.004`: Cloud Account Discovery (Cloud IAM role listing read-only audit)
116. `T1069.003`: Cloud Groups Discovery (Cloud IAM group membership enumeration audit)
117. `T1007`: System Service Discovery (sc.exe query / systemctl list-units audit)
118. `T1016.002`: Wi-Fi Discovery (Wireless SSID scan and 802.11 cipher configuration audit)
119. `T1040`: Network Sniffing (Promiscuous mode socket creation permission audit)
120. `T1082.001`: BIOS/Firmware Discovery (dmidecode / SMBIOS table read-only audit)
121. `T1083.001`: File Permission Discovery (icacls / find -perm SUID discovery audit)
122. `T1046.001`: Internal Port Scan (Bounded localhost port enumeration probe N<=5)
123. `T1497.001`: Virtualization/Sandbox Evasion (Hypervisor CPUID and MAC OUI artifact audit)
124. `T1497.002`: Time Based Evasion (High-precision timer RDTSC sleep acceleration audit)
125. `T1497.003`: User Activity Evasion (Mouse movement and cursor position telemetry audit)
126. `T1518.002`: Installed Browser Extensions Discovery (Chrome/Firefox extension manifest audit)
127. `T1614.001`: System Language Discovery (Windows GetUserDefaultUILanguage API audit)
128. `T1615`: Group Policy Discovery (gpresult / SYSVOL GPO policy enumeration audit)
129. `T1619`: Cloud Storage Object Discovery (S3/GCS bucket public read/write permission audit)
130. `T1620`: Reflective Code Loading Discovery (In-memory assembly load telemetry audit)
131. `T1018.001`: Active Directory Domain Controllers Discovery (DNS SRV _ldap._tcp.dc._msdcs query audit)
132. `T1049.001`: Network Routing Discovery (netstat -rn / ip route routing table audit)
133. `T1057.001`: Process Tree Discovery (Parent-child process lineage tree enumeration audit)
134. `T1082.002`: Container Environment Discovery (/.dockerenv / cgroup namespace discovery audit)
135. `T1082.003`: Kernel Module Discovery (lsmod / /proc/modules enumeration audit)

#### Lateral Movement (Dalga 3 Giriş — +15 Eklenti)
136. `T1021.007`: Windows Remote Management (WinRM HTTPS listener and Kerberos auth audit)
137. `T1021.008`: Cloud SSH Bastion (EC2 Instance Connect / Azure Bastion session audit)
138. `T1550.001`: Application Access Token (OAuth Bearer token reuse detection audit)
139. `T1550.004`: Web Session Cookie Reuse (Session fixation and IP binding validation audit)
140. `T1563.001`: SSH Hijacking (SSH agent socket /tmp/ssh-* hijack permission audit)
141. `T1570.001`: Remote Tool Transfer via PowerShell (Invoke-WebRequest / BitsTransfer audit)
142. `T1570.002`: Remote Tool Transfer via SMB (Admin share file transfer telemetry audit)
143. `T1080.001`: Shared Network Storage Canary (NFS export permission and no_root_squash audit)
144. `T1210.001`: MS17-010 EternalBlue Dialect Audit (SMBv1 dialect negotiation safety probe)
145. `T1210.002`: SMBGhost Compression Header Audit (SMBv3 LZNT1 compression negotiation probe)
146. `T1210.003`: ZeroLogon RPC Netlogon Audit (NetrServerAuthenticate3 flag audit)
147. `T1210.004`: PrintNightmare RPC Spooler Audit (RpcAddPrinterDriverEx permission audit)
148. `T1072.001`: Third-party Software Deployment (SCCM / Puppet / SaltStack lateral push audit)
149. `T1563.003`: Screen Sharing Hijacking (macOS Screen Sharing VNC token audit)
150. `T1021.009`: Remote PowerShell Remoting (PSSession configuration and JEA policy audit)

---

### 4.4. Dalga 4: İletişim, Toplama, Sızıntı ve Etki (50 Eklenti)

#### Lateral Movement (+1 Eklenti)
151. `T1021.010`: Docker Remote API (Docker daemon TCP port 2375 unauthenticated access probe)

#### Collection (+13 Eklenti)
152. `T1001`: Data Obfuscation (Entropy calculation of staged evidence buffers audit)
153. `T1005.001`: Local Database Discovery (SQLite / BerkeleyDB file handle access audit)
154. `T1025`: Data from Removable Media (Removable storage mounting and auto-run policy audit)
155. `T1039`: Data from Network Shared Drive (Mounted SMB/NFS drive file enumeration audit)
156. `T1074.001`: Local Data Staging (/tmp / C:\Windows\Temp staging directory canary probe)
157. `T1074.002`: Remote Data Staging (S3 / Azure Blob staging bucket policy audit)
158. `T1114.001`: Local Email Collection (Outlook .ost / Thunderbird mbox read permissions audit)
159. `T1114.002`: Remote Email Collection (Exchange Web Services / Graph API email access audit)
160. `T1114.003`: Email Forwarding Rules (Inbox forwarding and redirect rules audit)
161. `T1125.001`: Camera Stream Entitlements (macOS TCC / Windows Privacy camera access audit)
162. `T1185`: Browser Session Hijacking (Browser remote debugging port 9222 audit)
163. `T1560.003`: Archive via Custom Script (7z / tar utility execution telemetry audit)
164. `T1602`: Data from Configuration Repositories (Etcd / Consul secret configuration audit)

#### Command and Control (+12 Eklenti)
165. `T1071.005`: Application Layer Protocol: WebSockets (WebSocket WSS handshake probe)
166. `T1090.002`: External Proxy (Tor / Shadowsocks outbound proxy connection probe)
167. `T1090.003`: Multi-hop Proxy (Proxy chaining telemetry validation probe)
168. `T1090.004`: Domain Fronting (CDN Host header discrepancy probe)
169. `T1095.001`: Non-Application Layer: TCP Raw Socket (Raw socket creation privilege audit)
170. `T1095.002`: Non-Application Layer: UDP Custom Tunnel (UDP port 53/88 custom payload probe)
171. `T1102.001`: Web Service: Dead Drop Resolver (Public paste site resolver request probe)
172. `T1102.002`: Web Service: Bidirectional Communication (GitHub/Slack API C2 traffic audit)
173. `T1105`: Ingress Tool Transfer (certutil / curl / wget binary download telemetry audit)
174. `T1132.001`: Standard Data Encoding (Base64 / Hex egress payload canary audit)
175. `T1132.002`: Non-Standard Data Encoding (XOR / Custom alphabet encoding canary audit)
176. `T1573.001`: Symmetric Cryptography (AES-256-GCM encrypted C2 packet canary probe)

#### Exfiltration (+10 Eklenti)
177. `T1048.001`: Exfiltration Over Symmetric Encrypted Non-C2 Protocol (HTTPS presigned PUT)
178. `T1048.002`: Exfiltration Over Asymmetric Encrypted Non-C2 Protocol (GPG encrypted upload)
179. `T1052.001`: Exfiltration over Physical Medium (USB mass storage write prevention audit)
180. `T1567.001`: Exfiltration to Code Repository (GitHub / GitLab API commit egress canary)
181. `T1567.003`: Exfiltration to Cloud Webhooks (Discord / Slack webhook canary payload probe)
182. `T1011`: Other Network Medium (Bluetooth / Wi-Fi direct egress adapter audit)
183. `T1020`: Automated Exfiltration (Automated data staging daemon configuration audit)
184. `T1041.001`: C2 Channel Steganography (Image metadata exfiltration canary probe)
185. `T1048.004`: Exfiltration via DNS Tunneling (Bounded A/TXT record query egress test)
186. `T1030.001`: Chunking Threshold Validation (DLP packet size inspection audit)

#### Impact (+14 Eklenti)
187. `T1485.001`: Data Destruction: Shred / Secure Deletion (srm/shred execution audit)
188. `T1486.001`: Ransomware Canary Extension Registration (.rric00 canary file rename test)
189. `T1489.001`: Database Service Termination Audit (PostgreSQL / MySQL shutdown audit)
190. `T1490.001`: Disable Windows Recovery (bcdedit.exe /recoveryenabled No audit)
191. `T1491.002`: External Defacement (Public website staging directory write audit)
192. `T1496.001`: Cryptomining Detection (XMRig / Stratum protocol port 3333 outbound probe)
193. `T1498.001`: Direct UDP Flood Protection (UDP flood rate limiting sysctl audit)
194. `T1498.002`: Direct ICMP Flood Protection (ICMP echo rate limiting sysctl audit)
195. `T1499.001`: OS Exhaustion Flood (Process fork-bomb ulimit nproc control audit)
196. `T1499.002`: Service Exhaustion Flood (Apache / Nginx max_connections limit audit)
197. `T1499.003`: Application Complexity Bomb (XML entity expansion / Zip bomb protection audit)
198. `T1531`: Account Access Removal (User password modification / account lock audit)
199. `T1565.001`: Data Manipulation: Stored Data Manipulation (Hash integrity marker verification)
200. `T1055.011`: Extra Window Memory Injection (SetWindowLongPtr process injection audit)

---

## 5. Sistem ve Kod Tabanı Entegrasyonu (System Scalability)

```mermaid
flowchart TD
    subgraph Catalog350 ["350 Eklenti Dosya Sistemi (plugins/)"]
        P1["plugins/initial_access/ (24)"]
        P2["plugins/execution/ (28)"]
        P3["plugins/persistence/ (32)"]
        P4["plugins/privilege_escalation/ (32)"]
        P5["plugins/defense_evasion/ (42)"]
        P6["plugins/credential_access/ (42)"]
        P7["plugins/discovery/ (42)"]
        P8["plugins/lateral_movement/ (28)"]
        P9["plugins/collection/ (22)"]
        P10["plugins/c2/ (20)"]
        P11["plugins/exfiltration/ (16)"]
        P12["plugins/impact/ (22)"]
    end

    subgraph ControlPlane ["Go Control Plane (Port 5099)"]
        Loader["pluginengine.FilesystemLoader (Dinamik Tarama)"]
        Catalog["manifest.Phase17Catalog (350 Eklenti)"]
        CLI["./bin/rico plugin list (350 Eklenti)"]
        DB["PostgreSQL (Port 5099 - 009_phase17.sql)"]
    end

    subgraph Recommender ["POMDP & RL Recommender"]
        Spaces["recommender/spaces.py (NUM_PLUGINS=350, TOTAL_ACTIONS=356)"]
        ActorCritic["MaskableActorCritic (356 Çıkış Nöronu)"]
        Intel["Local Intel SQLite Store (350 Teknik Eşleme)"]
    end

    subgraph QA ["Doğrulama ve Test Kapıları"]
        TestAll["plugins/tests/test_all_plugins.py (700 Döngü / 0 Kalıntı)"]
        SmokeTest["scripts/phase17_350_plugins_acceptance_smoke_test.sh"]
    end

    Catalog350 --> Loader
    Loader --> CLI
    Catalog --> CLI
    CLI --> DB
    Catalog350 --> Spaces
    Spaces --> ActorCritic
    Intel --> Spaces
    Catalog350 --> TestAll
    TestAll --> SmokeTest
```

### 5.1. POMDP Recommender Eylem Uzayı (356 Actions)
- `NUM_PLUGINS = 350`
- `TOTAL_ACTIONS = 6 + 350 = 356`
- Giriş katmanı `feature_dim = 36`, çıkış katmanı `action_dim = 356`.
- Policy & Value ağları: Boyut ~110K parametre, CPU bellek tüketimi < 1.5 MB, çıkarım süresi < 0.35 ms.

### 5.2. Go Control Plane ve CLI
- `control-plane/internal/manifest/catalog.go`: `Phase17Catalog` haritası eklenerek 200 tekniğin kayıtları tanımlanır.
- `control-plane/cmd/rico/plugin.go`: `Baseline: 19`, `Phase 14A: 25`, `Phase 14B: 25`, `Phase 16: 81`, `Phase 17: 200` $\implies \mathbf{350 \text{ toplam eklenti}}$.
- `control-plane/cmd/rico/plugin_test.go`: `stats.Total == 350` kontrolü yapılır.

### 5.3. Veritabanı Migrasyonu (PostgreSQL Port 5099)
- `deployments/migrations/009_phase17_350_plugins_catalog.up.sql`: 200 yeni eklentinin kayıt SQL'i oluşturulur.

### 5.4. Bütünleşik Çift Döngü Regresyon Testi (700 Koşu)
- `plugins/tests/test_all_plugins.py`: 350 eklenti arka arkaya ikişer kez koşturularak ($350 \times 2 = \mathbf{700 \text{ test}}$) sıfır kalıntı ve LIFO geri alma test edilir.

---

## 6. Uygulama Dalgaları ve Kabul Kriterleri (Acceptance Gates)

1. **Dalga 1 (50 Eklenti):** İlk Erişim (16) + Yürütme (16) + Kalıcılık (17) + Yetki Yükseltme (1) $\to$ Toplam 200 eklenti.
2. **Dalga 2 (50 Eklenti):** Yetki Yükseltme (16) + Savunma Atlama (23) + Kimlik Erişimi (11) $\to$ Toplam 250 eklenti.
3. **Dalga 3 (50 Eklenti):** Kimlik Erişimi (12) + Keşif (23) + Yanal Hareket (15) $\to$ Toplam 300 eklenti.
4. **Dalga 4 (50 Eklenti):** Yanal Hareket (1) + Toplama (13) + C2 (12) + Sızıntı (10) + Etki (14) $\to$ Toplam 350 eklenti.
5. **Dalga 5 (Sistem Entegrasyonu & Test):** Recommender (356 Eylem) + Go CLI + DB Migrasyonu 006 (Port 5099) + 700 Test Koşusu + E2E Kabul Smoke Testi.

> [!IMPORTANT]
> Tüm commit'ler `Co-authored-by: 0x4nyroot <sefakocyigit10@gmail.com>` meta-etiketiyle imzalanmalı ve `GEMINI.md` gereğince veritabanı portu kesinlikle `5099` olarak korunmalıdır.
