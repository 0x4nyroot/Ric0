# 🛡️ Rric00 (Rico) — Kurumsal MITRE ATT&CK Doğrulama Eklentileri Genişletme Planı (69 -> 150 Eklenti)

> **Belge Tipi:** Mimari Yol Haritası ve Uygulama Şartnamesi (Phase 16 Master Plan)  
> **Mevcut Durum:** 69 Doğrulama Eklentisi (10 Taktik)  
> **Hedef Durum:** 150 Atomik Doğrulama Eklentisi (12 MITRE ATT&CK Kurumsal Taktiği)  
> **Yeni Eklenecek:** 81 Atomik Doğrulama Eklentisi  
> **Bağlayıcı İlkeler:** [`GEMINI.md`](../GEMINI.md) — Dürüstlük, Sıfır Kalıntı (`explicit_bzero`), Fail-Closed Kapsam Doğrulama, PostgreSQL Port `5099`, İki Katmanlı Eklenti Mimarisi (Schema v3.0 YAML + Python SDK).

---

## 1. Yönetici Özeti ve Mimari Gerekçe

Rric00 platformu, geleneksel saldırgan bir istismar kiti veya C2 botnet'i olmayıp; kurumsal savunma kontrollerini (EDR, XDR, SIEM, WAF, DLP, Ağ Segmentasyonu) ampirik olarak denetleyen **"Kanıta Dayalı Güvenlik Doğrulama Platformu (Evidence-Driven Security Validation Platform)"**dur.

Faz 14 ve 15 itibarıyla sistemde 69 adet eklenti bulunmaktadır. Ancak kurumsal savunma denetiminde şu kritik boşluklar mevcuttur:
1. **Eksik Taktikler:** Enterprise MITRE ATT&CK matrisinin ilk ve son fazları olan **İlk Erişim (Initial Access - TA0001)** ve **Etki (Impact - TA0040)** taktiklerinde halihazırda 0 eklenti bulunmaktadır.
2. **Yetersiz Temsil Edilen Taktikler:** Komuta Kontrol (C2 - 3 eklenti), Sızıntı (Exfiltration - 2 eklenti), Toplama (Collection - 3 eklenti) ve Yürütme (Execution - 5 eklenti) taktikleri kurumsal denetim için zayıf kalmaktadır.
3. **Ölçeklenebilirlik Gereksinimi:** POMDP Recommender ve Go Control Plane sistemlerinin 150 eklentili tam kurumsal kataloğu destekleyecek şekilde dinamikleştirilmesi ve pekiştirilmesi gerekmektedir.

Bu plan, **tam 81 yeni doğrulama eklentisi** ekleyerek toplam eklenti sayısını **150'ye** çıkarmak için gerekli matematiksel dağılımı, 4 güvenlik dönüşüm aksiyomunu, parti (batch) yürütme takvimini ve sistem entegrasyonunu belirler.

---

## 2. Mevcut ve Hedef Taktik Dağılım Matrisi

| # | MITRE ATT&CK Taktiği | Taktik ID | Dizin Yolu | Mevcut Sayı | Yeni Eklenecek | Hedef Sayı |
| :-: | :--- | :--- | :--- | :-: | :-: | :-: |
| **1** | Initial Access (İlk Erişim) | TA0001 | `plugins/initial_access/` | **0** | **+8** | **8** |
| **2** | Execution (Yürütme) | TA0002 | `plugins/execution/` | **5** | **+7** | **12** |
| **3** | Persistence (Kalıcılık) | TA0003 | `plugins/persistence/` | **8** | **+7** | **15** |
| **4** | Privilege Escalation (Yetki Yükseltme) | TA0004 | `plugins/privilege_escalation/` | **8** | **+7** | **15** |
| **5** | Defense Evasion (Savunma Atlama) | TA0005 | `plugins/defense_evasion/` | **11** | **+8** | **19** |
| **6** | Credential Access (Kimlik Bilgisi Erişimi) | TA0006 | `plugins/credential_access/` | **12** | **+7** | **19** |
| **7** | Discovery (Keşif) | TA0007 | `plugins/discovery/` | **11** | **+8** | **19** |
| **8** | Lateral Movement (Yanal Hareket) | TA0008 | `plugins/lateral_movement/` | **6** | **+6** | **12** |
| **9** | Collection (Toplama) | TA0009 | `plugins/collection/` | **3** | **+6** | **9** |
| **10** | Command & Control (Komuta Kontrol) | TA0011 | `plugins/c2/` | **3** | **+5** | **8** |
| **11** | Exfiltration (Veri Sızdırma) | TA0010 | `plugins/exfiltration/` | **2** | **+4** | **6** |
| **12** | Impact (Etki) | TA0040 | `plugins/impact/` | **0** | **+8** | **8** |
| **TOPLAM** | **12 Kurumsal Taktik** | — | — | **69** | **+81** | **150** |

$$\sum \text{Mevcut} (69) + \sum \text{Yeni} (81) = 150 \text{ Eklenti}$$

---

## 3. Güvenli Doğrulama ve 4 Dönüşüm Aksiyomu (Safety Axioms)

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

## 4. Eklenecek 81 Yeni Eklentinin Taktiksel ve Teknik Şartnamesi

### 4.1. Parti 1: İlk Erişim, Yürütme ve Komuta Kontrol (20 Eklenti)

#### Initial Access (`plugins/initial_access/` — 8 Eklenti)
1. `plugin-mitre-t1190-public-app-audit` (**T1190**): Exploit Public-Facing Application. Dışa açık web sunucularında güvenli HTTP metodları (OPTIONS, HEAD) ve güvenlik başlıklarının (HSTS, CSP) salt-okunur denetimi. (Aksiyom 1)
2. `plugin-mitre-t1078-001-default-accounts` (**T1078.001**): Default Accounts. Standart fabrika/üretici varsayılan hesaplarının varlığı ve kilitlenme politikası denetimi. (Aksiyom 1)
3. `plugin-mitre-t1078-003-local-accounts` (**T1078.003**): Local Accounts. Yerel hesapların parola geçerlilik süresi, karmaşıklık politikası ve kilitlenme eşiklerinin denetimi. (Aksiyom 1)
4. `plugin-mitre-t1133-external-services` (**T1133**): External Remote Services. VPN, SSH ve uzaktan erişim arayüzlerinin TLS yapılandırması ve MFA zorunluluğu denetimi. (Aksiyom 1, 4)
5. `plugin-mitre-t1195-002-compromised-dependencies` (**T1195.002**): Supply Chain: Compromised Dependencies. Bağımlılık kilit dosyalarının (lockfile), SHA-256 bütünlük özetlerinin ve paket imza politikalarının denetimi. (Aksiyom 1)
6. `plugin-mitre-t1566-001-spearphishing-attachment` (**T1566.001**): Spearphishing Attachment. Sentetik zararsız kanarya dosya uzantısı ve Zone.Identifier (MOTW) güvenlik özniteliği denetimi. (Aksiyom 3)
7. `plugin-mitre-t1566-002-spearphishing-link` (**T1566.002**): Spearphishing Link. Sentetik güvenli kanarya URL'inin web vekil sunucu / DNS filtreleme katmanındaki itibar kategorizasyonu denetimi. (Aksiyom 4)
8. `plugin-mitre-t1189-drive-by-compromise` (**T1189**): Drive-by Compromise. Tarayıcı güvenlik bölgesi ilkeleri ve otomatik betik çalıştırma kısıtlamalarının denetimi. (Aksiyom 1)

#### Execution (`plugins/execution/` — 7 Eklenti)
9. `plugin-mitre-t1059-003-windows-cmd` (**T1059.003**): Windows Command Shell. `cmd.exe` komut satırı denetim loglaması (Windows Event 4688) ve parametre telemetrisi testi. (Aksiyom 1)
10. `plugin-mitre-t1059-005-visual-basic` (**T1059.005**): Visual Basic. `cscript`/`wscript` çalıştırma politikası ve AppLocker/WDAC betik kısıtlamalarının denetimi. (Aksiyom 1)
11. `plugin-mitre-t1059-007-javascript` (**T1059.007**): JavaScript. JScript/WSH betik motoru kısıtlamaları ve EDR betik engelleme telemetrisi denetimi. (Aksiyom 1)
12. `plugin-mitre-t1047-wmi-execution` (**T1047**): Windows Management Instrumentation. WMI `Win32_Process.Create` zararsız çağrısı ve Sysmon Event 1 / 19-21 telemetri doğrulaması. (Aksiyom 1)
13. `plugin-mitre-t1106-native-api` (**T1106**): Native API. Doğrudan NT API / Syscall (Örn: `NtQuerySystemInformation`) çağrısı ile EDR inline hooking varlığının salt-okunur denetimi. (Aksiyom 1)
14. `plugin-mitre-t1569-002-service-execution` (**T1569.002**): Service Execution. Windows Servis Kontrol Yöneticisi (`sc.exe query`) üzerinden servis çalıştırma izinleri denetimi. (Aksiyom 1)
15. `plugin-mitre-t1204-002-malicious-file-execution` (**T1204.002**): Malicious File Execution. `/tmp` altında sıfır yan etkili sentetik çalıştırılabilir kanarya dosyası oluşturma, çalıştırma ve anında unlink etme. (Aksiyom 3)

#### Command & Control (`plugins/c2/` — 5 Eklenti)
16. `plugin-mitre-t1071-003-mail-protocols` (**T1071.003**): Mail Protocols. Port 25/587 SMTP/IMAP servislerine tek bir TCP SYN el sıkışması gönderip banner okuma ve soketi anında kapatma. (Aksiyom 4)
17. `plugin-mitre-t1095-non-app-layer-icmp` (**T1095**): Non-Application Layer Protocol. 32-baytlık `RICO_EVIDENCE_CANARY` yükü ile tek bir ICMP Echo-Request gönderme ve çıkış filtrelemesini doğrulama. (Aksiyom 4)
18. `plugin-mitre-t1090-001-internal-proxy` (**T1090.001**): Internal Proxy. Yerel ortam değişkenlerinde (`HTTP_PROXY`, `ALL_PROXY`) yapılandırılmış iç vekil sunucuların ve rotaların salt-okunur denetimi. (Aksiyom 1)
19. `plugin-mitre-t1571-non-standard-port` (**T1571**): Non-Standard Port. Standart dışı TLS portuna (8443/8444) tekil el sıkışma denemesi ile Egress Firewall katmanının denetimi. (Aksiyom 4)
20. `plugin-mitre-t1572-protocol-tunneling` (**T1572**): Protocol Tunneling. Port 443 üzerinde HTTPS başlığı yerine SSH banner müzakeresi gönderilerek DPI / SSL Inspection katmanının denetimi. (Aksiyom 4)

---

### 4.2. Parti 2: Kalıcılık, Yetki Yükseltme ve Veri Sızdırma (20 Eklenti)

#### Persistence (`plugins/persistence/` — 7 Eklenti)
21. `plugin-mitre-t1546-001-file-association` (**T1546.001**): File Association Hijacking. `HKCR` altındaki uzantı eşleme ve shell komut işleyicilerinin yazma izinlerinin salt-okunur denetimi. (Aksiyom 1)
22. `plugin-mitre-t1546-012-ifeo-debugger` (**T1546.012**): IFEO Debugger. `Image File Execution Options` altındaki Debugger anahtarlarının ve yazma DACL'lerinin denetimi. (Aksiyom 1)
23. `plugin-mitre-t1546-015-com-hijacking` (**T1546.015**): COM Hijacking. `HKCU\Software\Classes\CLSID` altındaki InprocServer32 anahtarlarının denetimi. (Aksiyom 1)
24. `plugin-mitre-t1547-004-winlogon-helper` (**T1547.004**): Winlogon Helper DLL. Winlogon `Userinit` ve `Shell` anahtarlarının değerlerinin ve bütünlüğünün salt-okunur denetimi. (Aksiyom 1)
25. `plugin-mitre-t1547-006-kernel-modules` (**T1547.006**): Kernel Modules and Extensions. Linux `/etc/modules-load.d/` ve modprobe dizin izinleri ile `modules_disabled` sysctl denetimi. (Aksiyom 1)
26. `plugin-mitre-t1543-003-windows-service-creation` (**T1543.003**): Windows Service Creation. Geçici sentetik test servisi oluşturma (`CreateService`), EDR telemetrisini alma ve anında silme (`DeleteService`). (Aksiyom 3)
27. `plugin-mitre-t1098-005-shadow-credentials` (**T1098.005**): Device Registration / Shadow Credentials. Active Directory `msDS-KeyCredentialLink` özniteliği yazma izinlerinin salt-okunur denetimi. (Aksiyom 1)

#### Privilege Escalation (`plugins/privilege_escalation/` — 7 Eklenti)
28. `plugin-mitre-t1548-004-elevated-execution-prompt` (**T1548.004**): Elevated Execution with Prompt. macOS `AuthorizationExecuteWithPrivileges` ve Linux Polkit `pkexec` yetkilendirme politikalarının denetimi. (Aksiyom 1)
29. `plugin-mitre-t1546-008-accessibility-features` (**T1546.008**): Accessibility Features. `sethc.exe` ve `Utilman.exe` ikililerinin dosya bütünlüğü ve yazma DACL izinlerinin denetimi. (Aksiyom 1)
30. `plugin-mitre-t1574-001-dll-search-order` (**T1574.001**): DLL Search Order Hijacking. Uygulama çalışma dizinleri ve DLL arama sırası yollarının yazma izinleri denetimi. (Aksiyom 1)
31. `plugin-mitre-t1574-002-dll-side-loading` (**T1574.002**): DLL Side-Loading. Dijital imzalı ikililerin bulunduğu dizinlerde sahte DLL yerleştirme zafiyetinin salt-okunur denetimi. (Aksiyom 1)
32. `plugin-mitre-t1134-001-token-impersonation` (**T1134.001**): Token Impersonation/Theft. Mevcut süreç belirtecindeki `SeImpersonatePrivilege` ve `SeAssignPrimaryTokenPrivilege` haklarının denetimi. (Aksiyom 1)
33. `plugin-mitre-t1134-002-create-process-token` (**T1134.002**): Create Process with Token. `SeCreateTokenPrivilege` etkin olup olmadığının salt-okunur API ile denetimi. (Aksiyom 1)
34. `plugin-mitre-t1068-001-kernel-ptrace-scope` (**T1068.001**): Linux Kernel Ptrace Scope. `/proc/sys/kernel/yama/ptrace_scope` değerinin (1, 2 veya 3) denetlenmesi. (Aksiyom 1)

#### Exfiltration (`plugins/exfiltration/` — 4 Eklenti)
35. `plugin-mitre-t1048-003-unencrypted-non-c2` (**T1048.003**): Exfiltration Over Unencrypted Non-C2 Protocol. TFTP/Telnet üzerinden şifresiz veri sızdırma engelleme kontrollerinin probu. (Aksiyom 4)
36. `plugin-mitre-t1567-002-cloud-storage-exfil` (**T1567.002**): Exfiltration to Cloud Storage. Sentetik 16-bayt kanarya yükü ile presigned URL PUT çıkış filtreleme denetimi. (Aksiyom 2, 4)
37. `plugin-mitre-t1029-scheduled-transfer` (**T1029**): Scheduled Transfer. Zamanlanmış toplu veri çıkış profillerinin ve zaman penceresi kısıtlamalarının yapılandırma denetimi. (Aksiyom 1)
38. `plugin-mitre-t1030-data-transfer-size-limits` (**T1030**): Data Transfer Size Limits. Egress DLP ve güvenlik duvarı dosya boyutu parçalama ve hız sınırı denetimi. (Aksiyom 4)

#### Impact (Dengeleme — 2 Eklenti)
39. `plugin-mitre-t1485-data-destruction-canary` (**T1485**): Data Destruction. Geçici sentetik kanarya dosyası oluşturma, silme ve SIEM/EDR dosya silinme telemetrisini doğrulama. (Aksiyom 3)
40. `plugin-mitre-t1486-data-encrypted-canary` (**T1486**): Data Encrypted for Impact. Yalnızca RAM'de 64 bayt sentetik tamponu AES-GCM ile şifreleme, entropi artışını ölçme ve bellek sıfırlama (`explicit_bzero`). Diske dokunulmaz. (Aksiyom 2)

---

### 4.3. Parti 3: Savunma Atlama, Kimlik Erişimi ve Yanal Hareket (20 Eklenti)

#### Defense Evasion (`plugins/defense_evasion/` — 8 Eklenti)
41. `plugin-mitre-t1027-001-binary-padding` (**T1027.001**): Binary Padding. RAM'de sentetik sıfır bayt tamponu eklenerek dosya boyutu şişirme telemetrisinin bellek içi denetimi. (Aksiyom 2)
42. `plugin-mitre-t1055-001-dll-injection` (**T1055.001**): Dynamic-link Library Injection. Hedef sürece `PROCESS_VM_WRITE` ve `PROCESS_VM_OPERATION` erişim izinlerinin denetimi (enjeksiyon yapılmaz). (Aksiyom 1)
43. `plugin-mitre-t1055-012-process-hollowing` (**T1055.012**): Process Hollowing. Askıya alınmış süreç oluşturma ve `ZwUnmapViewOfSection` çağrı izinlerinin denetimi. (Aksiyom 1)
44. `plugin-mitre-t1564-001-hidden-files` (**T1564.001**): Hidden Files and Directories. Geçici gizli dosya (`.rico_canary`) oluşturma, telemetri alma ve `finally` bloğunda derhal unlink etme. (Aksiyom 3)
45. `plugin-mitre-t1564-004-ntfs-ads` (**T1564.004**): NTFS Alternate Data Streams. Sentetik dosyada geçici ADS (`file:canary.txt`) oluşturma ve anında temizleme. (Aksiyom 3)
46. `plugin-mitre-t1070-001-clear-windows-event-logs` (**T1070.001**): Clear Windows Event Logs. `wevtutil cl` komutunun çalışma izinleri ve EventLog servisi DACL denetimi (log silinmez). (Aksiyom 1)
47. `plugin-mitre-t1202-indirect-command-execution` (**T1202**): Indirect Command Execution. `pcalua.exe` veya `conhost.exe` üzerinden dolaylı yürütme kısıtlamalarının denetimi. (Aksiyom 1)
48. `plugin-mitre-t1222-001-windows-file-permissions` (**T1222.001**): Windows File Permissions. `icacls` izin değiştirme yetkilerinin ve ACL korumalarının denetimi. (Aksiyom 1)

#### Credential Access (`plugins/credential_access/` — 7 Eklenti)
49. `plugin-mitre-t1003-003-ntds-dit-audit` (**T1003.003**): OS Credential Dumping: NTDS.dit. VSS (Volume Shadow Copy) servis erişimi ve `ntds.dit` tanıtıcı izinlerinin salt-okunur denetimi (döküm alınmaz). (Aksiyom 1)
50. `plugin-mitre-t1003-004-lsa-secrets-audit` (**T1003.004**): OS Credential Dumping: LSA Secrets. `HKLM\SECURITY\Policy\Secrets` kayıt kovanı DACL erişim izinlerinin denetimi. (Aksiyom 1)
51. `plugin-mitre-t1555-004-windows-cred-manager` (**T1555.004**): Windows Credential Manager. `CredEnumerate` API erişim kısıtlamaları ve DPAPI korumasının denetimi. (Aksiyom 1)
52. `plugin-mitre-t1552-004-private-keys-permissions` (**T1552.004**): Private Keys. `~/.ssh/` ve TLS özel anahtar dosyalarının `0600`/`0400` dosya izin kurallarına uygunluğunun denetimi. (Aksiyom 1)
53. `plugin-mitre-t1558-002-silver-ticket-canary` (**T1558.002**): Silver Ticket. Sentetik geçersiz imzalı servis bileti ile AP-REQ erişim log ve reddedilme telemetrisi denetimi. (Aksiyom 2)
54. `plugin-mitre-t1110-001-password-guessing-limit` (**T1110.001**): Password Guessing. Tekil sentetik kimlik denemesi ile hesap kilitleme ve hız sınırlama politikası denetimi. (Aksiyom 4)
55. `plugin-mitre-t1539-steal-web-session-cookie` (**T1539**): Steal Web Session Cookie. Tarayıcı çerez veritabanı dosyalarının (`Cookies.sqlite`) dosya kilitleme ve izin denetimi. (Aksiyom 1)

#### Lateral Movement & Impact (Dengeleme — 5 Eklenti)
56. `plugin-mitre-t1021-005-vnc-probe` (**T1021.005**): Remote Services: VNC. Port 5900 RFB el sıkışma müzakeresi ve anında TCP RST basma. (Aksiyom 4)
57. `plugin-mitre-t1550-002-pass-the-hash` (**T1550.002**): Pass the Hash. NTLM kısıtlama politikaları (RestrictedAdmin modu ve Protected Users grubu) denetimi. (Aksiyom 1)
58. `plugin-mitre-t1489-service-stop-audit` (**T1489**): Service Stop. Servis durdurma yetkilerinin ve kritik servis DACL'lerinin denetimi (servis durdurulmaz). (Aksiyom 1)
59. `plugin-mitre-t1490-inhibit-recovery-vss` (**T1490**): Inhibit System Recovery. `vssadmin.exe delete shadows` izinlerinin ve VSS koruma politikalarının denetimi. (Aksiyom 1)
60. `plugin-mitre-t1491-001-internal-defacement` (**T1491.001**): Internal Defacement. Geçici sentetik HTML kanaryası oluşturma ve `finally` bloğunda anında unlink etme. (Aksiyom 3)

---

### 4.4. Parti 4: Keşif, Toplama, Yanal Hareket ve Etki (21 Eklenti)

#### Discovery (`plugins/discovery/` — 8 Eklenti)
61. `plugin-mitre-t1012-query-registry` (**T1012**): Query Registry. Güvenlik yapılandırması kayıt defteri anahtarlarının salt-okunur sorgulanması. (Aksiyom 1)
62. `plugin-mitre-t1087-001-local-accounts` (**T1087.001**): Local Accounts. Yerel kullanıcı hesap listesinin (`/etc/passwd` / `net user`) salt-okunur dökümü. (Aksiyom 1)
63. `plugin-mitre-t1069-001-local-groups` (**T1069.001**): Local Groups. Yerel yönetici ve ayrıcalıklı grupların (`net localgroup` / `/etc/group`) denetimi. (Aksiyom 1)
64. `plugin-mitre-t1033-system-owner-discovery` (**T1033**): System Owner/User Discovery. `whoami` / `id` çalıştırma telemetrisi ve oturum açan kullanıcı denetimi. (Aksiyom 1)
65. `plugin-mitre-t1124-system-time-discovery` (**T1124**): System Time Discovery. Sistem saati ve NTP sunucu senkronizasyonunun salt-okunur denetimi. (Aksiyom 1)
66. `plugin-mitre-t1518-software-discovery` (**T1518**): Software Discovery. Yüklü paketlerin (`dpkg`/`rpm`/kayıt defteri) salt-okunur listelenmesi. (Aksiyom 1)
67. `plugin-mitre-t1518-001-security-software` (**T1518.001**): Security Software Discovery. EDR/AV sürücü ve servis varlığının salt-okunur denetimi. (Aksiyom 1)
68. `plugin-mitre-t1016-001-internet-connection-discovery` (**T1016.001**): Internet Connection Discovery. Güvenli genel test adresine tekil DNS/IP ping denetimi. (Aksiyom 4)

#### Collection (`plugins/collection/` — 6 Eklenti)
69. `plugin-mitre-t1115-clipboard-data` (**T1115**): Clipboard Data. Pano okuma izinleri ve güvenlik kısıtlamalarının denetimi (veri diske/ağa yazılmaz). (Aksiyom 1)
70. `plugin-mitre-t1113-screen-capture` (**T1113**): Screen Capture. Ekran görüntüsü alma API yetkilerinin ve gizlilik izinlerinin denetimi. (Aksiyom 1)
71. `plugin-mitre-t1056-001-keylogging-handle` (**T1056.001**): Input Capture: Keylogging. `SetWindowsHookEx` / `/dev/input` tanıtıcı açma izinlerinin denetimi. (Aksiyom 1)
72. `plugin-mitre-t1123-audio-capture` (**T1123**): Audio Capture. Mikrofon donanımı varlığı ve erişim izinlerinin denetimi. (Aksiyom 1)
73. `plugin-mitre-t1125-video-capture` (**T1125**): Video Capture. Web kamerası aygıt izinleri ve kamera erişim kısıtlamalarının denetimi. (Aksiyom 1)
74. `plugin-mitre-t1560-002-archive-via-library` (**T1560.002**): Archive via Library. RAM'de 32 bayt kanaryanın sıkıştırılması, hash alınması ve anında temizlenmesi. (Aksiyom 2)

#### Lateral Movement (`plugins/lateral_movement/` — 4 Eklenti)
75. `plugin-mitre-t1550-003-pass-the-ticket` (**T1550.003**): Pass the Ticket. Kerberos bilet önbelleği (`/tmp/krb5cc_*`) dosya erişim izinlerinin denetimi. (Aksiyom 1)
76. `plugin-mitre-t1563-002-rdp-hijacking` (**T1563.002**): RDP Session Hijacking. Aktif RDP oturumlarının (`qwinsta`) listelenmesi ve oturum çalma korumalarının denetimi. (Aksiyom 1)
77. `plugin-mitre-t1210-exploitation-remote-services` (**T1210**): Exploitation of Remote Services. SMBv1 ve SMBv3 sıkıştırma başlıklarının zafiyet müzakere denetimi. (Aksiyom 4)
78. `plugin-mitre-t1080-taint-shared-content` (**T1080**): Taint Shared Content. Paylaşım dizininde geçici kanarya dosyası oluşturma ve anında unlink etme. (Aksiyom 3)

#### Impact (`plugins/impact/` — 3 Eklenti)
79. `plugin-mitre-t1496-resource-hijacking-cgroups` (**T1496**): Resource Hijacking. cgroup CPU/bellek kotaları ve sınırlarının salt-okunur denetimi. (Aksiyom 1)
80. `plugin-mitre-t1529-system-shutdown-reboot` (**T1529**): System Shutdown/Reboot. Kapatma ayrıcalıklarının (`SeShutdownPrivilege` / `/sbin/reboot`) denetimi (sistem kapatılmaz). (Aksiyom 1)
81. `plugin-mitre-t1498-network-dos-flood` (**T1498**): Network Denial of Service. SYN flood koruması (`net.ipv4.tcp_syncookies`) sysctl değerinin denetimi. (Aksiyom 1)

---

## 5. Sistem ve Kod Tabanı Entegrasyonu (System Architecture & Scalability)

```mermaid
flowchart TD
    subgraph Filesystem ["150 Eklenti Dosya Sistemi (plugins/)"]
        P1["plugins/initial_access/ (8)"]
        P2["plugins/execution/ (12)"]
        P3["plugins/persistence/ (15)"]
        P4["plugins/privilege_escalation/ (15)"]
        P5["plugins/defense_evasion/ (19)"]
        P6["plugins/credential_access/ (19)"]
        P7["plugins/discovery/ (19)"]
        P8["plugins/lateral_movement/ (12)"]
        P9["plugins/collection/ (9)"]
        P10["plugins/c2/ (8)"]
        P11["plugins/exfiltration/ (6)"]
        P12["plugins/impact/ (8)"]
    end

    subgraph ControlPlane ["Go Control Plane (Port 5099)"]
        Loader["pluginengine.FilesystemLoader (Dinamik Tarama)"]
        Catalog["manifest.Phase16Catalog (Go Statik Metrikler)"]
        CLI["./bin/rico plugin list (150 Eklenti)"]
        DB["PostgreSQL (Port 5099 - 005_phase16.sql)"]
    end

    subgraph Recommender ["POMDP & RL Recommender"]
        Spaces["recommender/spaces.py (NUM_PLUGINS=150, TOTAL_ACTIONS=156)"]
        ActorCritic["MaskableActorCritic (156 Çıkış Nöronu)"]
        Intel["Local Intel SQLite Store (150 Teknik Eşleme)"]
    end

    subgraph QA ["Doğrulama ve Test Kapıları"]
        TestAll["plugins/tests/test_all_plugins.py (300 Döngü / 0 Kalıntı)"]
        SmokeTest["scripts/phase16_150_plugins_acceptance_smoke_test.sh"]
    end

    Filesystem --> Loader
    Loader --> CLI
    Catalog --> CLI
    CLI --> DB
    Filesystem --> Spaces
    Spaces --> ActorCritic
    Intel --> Spaces
    Filesystem --> TestAll
    TestAll --> SmokeTest
```

### 5.1. POMDP ve Recommender Ölçeklemesi (`recommender/spaces.py`)
- `INDEXED_PLUGIN_IDS`: 69 eklentiden 150 eklentiye genişletilecek.
- `NUM_PLUGINS = 150`.
- `TOTAL_ACTIONS = 6 + 150 = 156` (6 yaşam döngüsü aksiyonu + 150 eklenti seçimi).
- `PLUGIN_TARGET_OS`: 150 eklentinin işletim sistemi eşlemeleri eklenecek.
- `MaskableActorCritic`: Giriş 36-boyutlu özellik vektörü kalırken, çıkış eylem uzayı 156 nörona genişleyecek.

### 5.2. Go Control Plane ve CLI Kataloğu
- `control-plane/internal/manifest/catalog.go`: `Phase16Catalog` tablosu eklenerek 81 yeni tekniğin `MitreTechniqueCatalogEntry` kayıtları tanımlanacak.
- `control-plane/cmd/rico/plugin_test.go`: 150 eklenti sayısı doğrulama testi güncellenecek.
- `deployments/migrations/005_phase16_150_plugins_catalog.up.sql`: Port 5099 PostgreSQL için 81 yeni eklentinin kayıt SQL'i oluşturulacak.

### 5.3. Bütünleşik Çift Döngü Regresyon Testi (`plugins/tests/test_all_plugins.py`)
- `PLUGINS_METADATA` dizisi 150 eklentiye çıkarılacak.
- $150 \times 2 = 300$ test koşularak sistemde sıfır kalıntı kaldığı doğrulanacak.

---

## 6. Uygulama Adımları ve Kabul Kriterleri (Acceptance Gates)

1. **Adım 1:** Mimari Şartname ve Scaffolding CLI Doğrulaması (`skills/rric00-plugin-developer`).
2. **Adım 2:** Parti 1 (20 Eklenti) — Manifest, Python SDK & Test Oluşturma + Doğrulama.
3. **Adım 3:** Parti 2 (20 Eklenti) — Manifest, Python SDK & Test Oluşturma + Doğrulama.
4. **Adım 4:** Parti 3 (20 Eklenti) — Manifest, Python SDK & Test Oluşturma + Doğrulama.
5. **Adım 5:** Parti 4 (21 Eklenti) — Manifest, Python SDK & Test Oluşturma + Doğrulama.
6. **Adım 6:** Recommender & POMDP Alanları (156 Eylem) Güncellemesi ve PyTorch RL Eğitimi.
7. **Adım 7:** Go Control Plane, CLI Kataloğu ve Port 5099 DB Migrasyonu.
8. **Adım 8:** `test_all_plugins.py` (300/300 PASS) ve `phase16_acceptance_smoke_test.sh` Tam Kabulü.

> [!IMPORTANT]
> Tüm commit'ler `Co-authored-by: 0x4nyroot <sefakocyigit10@gmail.com>` meta-etiketiyle imzalanmalı ve `GEMINI.md` gereğince veritabanı portu kesinlikle `5099` olarak korunmalıdır.
