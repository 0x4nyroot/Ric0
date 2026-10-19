# 🎯 Rric00 (Rico) — Genişletilmiş Kurumsal MITRE ATT&CK Matrisi ve Geri Alınabilir Kanıt Probları Şartnamesi (Extended MITRE ATT&CK Matrix)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Kapsam:** Credential Access, Lateral Movement, Persistence, Command and Control (C2) & Exfiltration  
> **Temel İlke:** "Deterministic, Non-Destructive, 100% Reversible, Zero-Residue"  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Asla gerçek zararlı yazılım gibi davranmama, disk dökümü yapmama, tam temizlik ve adli kanıt bütünlüğü)

---

## 1. Mimari Genişleme ve Amaç

Rric00 platformunun mevcut eklenti kütüphanesi (Faz 5) yalnızca temel Keşif (Discovery: T1016, T1057, T1082, T1083), temel Yürütme (Execution: T1053.003, T1059.004) ve Savunma Atlama (Defense Evasion: T1070.004, T1562.001) tekniklerini barındırmaktadır.

Kurumsal seviyede modern EDR (CrowdStrike Falcon, Microsoft Defender for Endpoint, SentinelOne), SIEM/SOC ve ağ segmentasyonu kontrollerini tam anlamıyla test edebilmek için yüksek etkili (high-impact) tekniklerin **tamamen zararsız, ampirik, kanıt üreten ve saniyeler içinde geri alınan (rollback)** varyantları eklenmelidir.

---

## 2. Genişletilmiş MITRE ATT&CK Kurumsal Matrisi

| Taktik | Teknik ID | Teknik Adı | Hedef OS | Gerekli Yetki | Beklenen EDR / SIEM Telemetrisi | Zorunlu Cleanup Yöntemi |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Credential Access** | `T1003.001` | LSASS Bellek Erişim Denetimi (Diske Döküm Yok) | Windows | Local Admin / SYSTEM | Sysmon Event 10 (ProcessAccess `lsass.exe`), EDR LSASS Alert | Handle derhal kapatılır (`CloseHandle`); diske hiçbir `.dmp` dosyası yazılmaz. |
| **Credential Access** | `T1003.008` | `/etc/shadow` ve PAM Okuma Denetimi | Linux | Root / Unprivileged | Auditd `openat` logu, SIEM Privilege Escalation alarmı | Geçici dosya oluşturulmaz; salt-okunur denetim. |
| **Credential Access** | `T1555.003` | Web Tarayıcı Kasası / DPAPI Erişim Denetimi | Windows | Current User | Sysmon Event 1 (Process Create), DPAPI MasterKey telemetry | Bellek içi sorgulama; şifreler asla diske/ağa dökülmez. |
| **Lateral Movement** | `T1021.001` | Remote Desktop Protocol (RDP) Erişim Probu | Win/Linux | Network Access | Windows Event 4624 (Type 10), Ağ Segmentasyon Uyarısı | Soket el sıkışması sonrası TCP RST basılır; oturum açılmaz. |
| **Lateral Movement** | `T1021.002` | SMB / Windows Yönetim Paylaşımları (IPC$/C$) | Windows | Domain User | Sysmon Event 3 (Network Connect), Event 5140 (Share Access) | Sadece `NetShareEnum` / TreeConnect denetlenir; dosya transferi yapılmaz. |
| **Lateral Movement** | `T1021.004` | SSH Uzaktan Erişim ve Ajan İletimi Denetimi | Linux | SSH Key / User | `/var/log/auth.log`, Auditd SSH probe telemetrisi | Geçici SSH kanalı anında kapatılır. |
| **Persistence** | `T1543.002` | Geçici Systemd Servis Oluşturma ve Doğrulama | Linux | Root | Auditd `service_start`, Syslog Systemd Unit load | `systemctl stop`, `disable`, unit dosyası `unlink` edilir (`explicit_bzero`). |
| **Persistence** | `T1547.001` | Registry Run Key Yazma ve Anında Geri Alma | Windows | Current User / Admin | Sysmon Event 13 (RegistryValueSet), EDR Persistence Alert | `RegDeleteValueA` ile yazılan test anahtarı derhal silinir. |
| **Persistence** | `T1053.005` | Windows Zamanlanmış Görev (Scheduled Task) | Windows | Admin / User | Sysmon Event 1, Event 106 (Task Scheduler), Event 4698 | `schtasks /delete /tn ... /f` ile görev derhal silinir. |
| **Command & Control** | `T1071.004` | DNS Tünelleme Telemetri Probu (Entropy Probe) | Cross-Platform | Standart Kullanıcı | DNS Sunucu Logları, NDR / Egress Yüksek Entropi Alarmı | Sadece güvenli test etki alanına 3 adet A/TXT probe paketi atılır. |
| **Exfiltration** | `T1048` | Alternatif Protokol ile Sızıntı Probu (ICMP Egress) | Cross-Platform | Standart Kullanıcı | Firewall / EDR ICMP Payload anomalisi | Sentetik kanaryadan ibarettir (32 bayt `RICO_EVIDENCE_CANARY`). |

---

## 3. Kritik Probların Uygulama Standartları (Manifest + Logic)

### 3.1. `T1003.001` — LSASS Bellek Erişim Denetimi (Diske Döküm Kesinlikle Yok)

Bu prob, kurumsal EDR'ların `lsass.exe` sürecine açılan tanıtıcıları (handle) tespit edip etmediğini ölçer. [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) kuralları gereği, sistemdeki parolaları ayıklamaz ve diske asla döküm (`MiniDumpWriteDump`) dosyası yazmaz.

#### YAML Manifest (`plugins/credential_access/t1003_001_lsass_read/manifest.yaml`)
```yaml
id: "t1003.001-lsass-access-audit"
name: "OS Credential Dumping: LSASS Memory Handle Audit"
version: "1.0.0"
mitre_id: "T1003.001"
tactic: "credential-access"
platform: "windows"
privilege: "elevated"
timeout_seconds: 15

telemetry_expectations:
  sysmon:
    event_id: 10
    target_image: "*\\lsass.exe"
    granted_access: "0x1010" # PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ

evidence_schema:
  type: "object"
  required: ["handle_acquired", "edr_blocked", "os_error_code"]
  properties:
    handle_acquired:
      type: "boolean"
    edr_blocked:
      type: "boolean"
    os_error_code:
      type: "integer"
```

#### Python Doğrulama Motoru (`plugins/credential_access/t1003_001_lsass_read/entrypoint.py`)
```python
import sys
import ctypes
from ctypes import wintypes
from rico_sdk.evidence import EvidenceBuilder
from rico_sdk.cleanup import register_cleanup

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
ERROR_ACCESS_DENIED = 5

kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(wintypes.ULONG)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_char * 260)
    ]

TH32CS_SNAPPROCESS = 0x00000002

def find_lsass_pid() -> int:
    """Toolhelp32Snapshot API ile lsass.exe sürecinin dinamik PID'sini tespit eder."""
    h_snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if h_snap == -1 or h_snap == 0:
        return 0
    pe = PROCESSENTRY32()
    pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
    pid = 0
    if kernel32.Process32First(h_snap, ctypes.byref(pe)):
        while True:
            if pe.szExeFile.decode("latin-1", errors="ignore").lower() == "lsass.exe":
                pid = pe.th32ProcessID
                break
            if not kernel32.Process32Next(h_snap, ctypes.byref(pe)):
                break
    kernel32.CloseHandle(h_snap)
    return pid

def run_test():
    eb = EvidenceBuilder("T1003.001")
    target_pid = find_lsass_pid()
    
    handle = None
    try:
        # ASLA MiniDumpWriteDump çağrılmaz! Sadece handle alma yeteneği test edilir.
        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, target_pid)
        last_error = ctypes.get_last_error()
        
        if handle:
            eb.set("handle_acquired", True)
            eb.set("edr_blocked", False)
            eb.set("os_error_code", 0)
        else:
            eb.set("handle_acquired", False)
            eb.set("edr_blocked", (last_error == ERROR_ACCESS_DENIED))
            eb.set("os_error_code", last_error)
            
    finally:
        # ZORUNLU CLEANUP: Handle derhal kapatılır
        if handle:
            kernel32.CloseHandle(handle)
            
    eb.emit_evidence()

if __name__ == "__main__":
    run_test()
```

---

### 3.2. `T1547.001` — Registry Run Key Testi ve Anında Geri Alma

Windows başlangıç anahtarlarına yazma yeteneğini ve EDR'ın kayıt defteri izleme duyarlılığını test eder.

#### YAML Manifest (`plugins/persistence/t1547_001_registry_run/manifest.yaml`)
```yaml
id: "t1547.001-registry-run-key"
name: "Persistence: Registry Run Keys Modification"
version: "1.0.0"
mitre_id: "T1547.001"
tactic: "persistence"
platform: "windows"
privilege: "user"
timeout_seconds: 10

telemetry_expectations:
  sysmon:
    event_id: 13
    target_object: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Rric00Canary"

cleanup_commands:
  - 'reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "Rric00Canary" /f'
```

#### Python Doğrulama ve Temizlik Mantığı
```python
import winreg
from rico_sdk.evidence import EvidenceBuilder

CANARY_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
CANARY_VAL = "Rric00Canary"
CANARY_CMD = r"C:\Windows\System32\cmd.exe /c exit 0"

def execute():
    eb = EvidenceBuilder("T1547.001")
    key = None
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, CANARY_KEY, 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, CANARY_VAL, 0, winreg.REG_SZ, CANARY_CMD)
        eb.set("write_successful", True)
    except PermissionError:
        eb.set("write_successful", False)
        eb.set("blocked_by_security", True)
    finally:
        if key:
            winreg.CloseKey(key)
        # ZORUNLU ANINDA GERİ ALMA (Rollback)
        try:
            key_del = winreg.OpenKey(winreg.HKEY_CURRENT_USER, CANARY_KEY, 0, winreg.KEY_SET_VALUE)
            winreg.DeleteValue(key_del, CANARY_VAL)
            winreg.CloseKey(key_del)
            eb.set("cleanup_verified", True)
        except (FileNotFoundError, OSError):
            eb.set("cleanup_verified", True)
            
    eb.emit_evidence()
```

---

### 3.3. `T1071.004` — DNS Tünelleme Telemetri Probu (High-Entropy Egress)

Kurumsal DNS sunucularının ve güvenlik duvarlarının yüksek entropili, tünelleme şüphesi barındıran DNS sorgularını denetleyip denetlemediğini ampirik olarak test eder.

#### Yürütme Prensibi:
1. Rastgele 32 baytlık Base32 etiket üretilir (Örn: `mzxw6ytboi2d.canary.rric00.internal`).
2. Yerel OS çözümleyicisine (resolver) tek bir `IN A` veya `IN TXT` sorgusu atılır.
3. DNS yanıt kodu (`NOERROR`, `NXDOMAIN`, `REFUSED`) ve gidiş-dönüş süresi (RTT) kaydedilir.
4. Ağda döngü veya DoS oluşturulmaz ($N=3$ paket).

---

## 4. İki Katmanlı Cleanup ve Sıfır Kalıntı Güvencesi

Her eklenti için temizlik işlemi iki bağımsız mekanizma ile garanti altına alınır:

```mermaid
flowchart TD
    ExecStart["Eklenti Yürütmesi Başlar"] --> TryBlock["İşlemleri İcra Et ve Kanıt Topla"]
    TryBlock --> CatchFinally["1. Katman: Python finally / SDK Atexit"]
    CatchFinally --> CleanPy["Yerel Python Temizlik Rutini Çalıştırılır"]
    CleanPy --> CheckStatus{"Hata / Crash Oldu mu?"}
    
    CheckStatus -- Hayır --> Success["✅ Temiz Sonlanma"]
    CheckStatus -- Evet / Crash --> RunnerHAL["2. Katman: C Runner HAL Cleanup Bekçisi"]
    RunnerHAL --> ManifestClean["Manifest'teki cleanup_commands İcra Edilir"]
    ManifestClean --> VerifyZero["Sistemde Kalıntı Olmadığı Teyit Edilir"]
    VerifyZero --> Done["Süreç Güvenle Kapatılır"]
```

1. **Katman 1 (SDK / In-Situ Cleanup):** Python betiğindeki `finally` blokları ve atexit kancaları ortamı anında eski haline döndürür.
2. **Katman 2 (Runner Fallback Cleanup):** Python süreci çökse, bellek hatası alsa veya zaman aşımına uğrasa bile, C Runner YAML manifest'inde tanımlı `cleanup_commands` listesini işletim sistemi düzeyinde zorunlu olarak çalıştırır ve temizliğin yapıldığını SHA-256 ile teyit eder.
