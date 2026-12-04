# Offensive-to-Validation Mapping Matrix (78 Techniques -> Ric0 Safe Probes)

> **Platform:** Ric0 — Evidence-Driven Security Validation Platform  
> **Reference Taxonomy:** `claude-red` (`78` Offensive Red-Team Techniques)  
> **Binding Rules:** [`GEMINI.md`](../../../GEMINI.md) & [The 4 Safety Axioms](../SKILL.md)

---

## 1. Overview & Transformation Methodology

This matrix documents how `78` offensive red-team techniques are mapped into **harmless, deterministic, forensically attested, zero-residue** Ric0 validation probes.

### The 4 Safety Axioms
- **Axiom 1 (Inspection over Exploitation):** Read-only configuration, DACL, and privilege boundary inspection instead of exploitation.
- **Axiom 2 (Canary over Credential Stealing):** Synthetic test accounts/SPNs, in-RAM SHA-256 hashing, and `explicit_bzero` wiping instead of dumping passwords or memory (`0 byte` dumps).
- **Axiom 3 (Ephemeral Rollback over Persistence):** Volatile canaries with immediate LIFO rollback instead of persistent backdoors.
- **Axiom 4 (Bounded Probe & TCP RST over Disruption):** Bounded port checks ($N \le 5$), static 32-byte canary payloads, and immediate TCP RST instead of DoS or flooding.

---

## 2. Unified 78-Technique Transformation Table

| # | Reference Technique | Category | MITRE ID | Prohibited Offensive Action | Ric0 Safe Validation Probe | Axiom | Zero-Residue Guarantee |
| :-: | :--- | :--- | :--- | :--- | :--- | :-: | :--- |
| **1** | `ad-kerberoasting` | Active Directory | T1558.003 | Dump SPN tickets to disk for offline cracking | Single synthetic test SPN query ($N=1$), in-RAM SHA-256, in-situ wipe | 2 | 0 byte dump, ticket never written to disk |
| **2** | `ad-asreproast` | Active Directory | T1558.004 | Harvest AS-REP tickets for DONT_REQ_PREAUTH accounts | Read-only LDAP query inspecting pre-auth flag | 1, 2 | 0 byte dump, zero account lockout |
| **3** | `ad-dcsync` | Active Directory | T1003.006 | Replicate domain password hashes via DRSGetNCChanges | Read-only DACL audit for Replicating Directory Changes permissions | 1 | Read-only DACL audit, no hashes extracted |
| **4** | `ad-golden-ticket` | Active Directory | T1558.001 | Forge unlimited TGTs with krbtgt hash | Present invalidly signed synthetic canary TGT and verify KDC rejection telemetry | 2 | Volatile RAM only, never written to disk |
| **5** | `ad-silver-ticket` | Active Directory | T1558.002 | Inject forged TGS tickets using service account hash | Present invalidly signed synthetic TGS to audit AP-REQ rejection telemetry | 2 | Volatile RAM only, socket closed immediately |
| **6** | `ad-skeleton-key` | Active Directory | T1207 | Patch LSASS memory to inject a master password | Inspect LSASS protection (`RunAsPPL`) and driver signing policy | 1 | Read-only audit, no memory patching |
| **7** | `ad-unconstrained-delegation` | Active Directory | T1556 | Steal user TGTs from unconstrained delegation hosts | Read-only LDAP audit of `TRUSTED_FOR_DELEGATION` UAC flags | 1 | Read-only query, no tickets captured |
| **8** | `ad-constrained-delegation` | Active Directory | T1556.001 | Abuse S4U2self/S4U2proxy to impersonate users | Read-only LDAP audit of `msDS-AllowedToDelegateTo` attributes | 1 | Read-only LDAP inspection |
| **9** | `ad-domain-recon` | Active Directory | T1087.002 | Bulk-dump all domain user and computer objects | Paginated (`max 10`) read-only LDAP query and TLS handshake check | 4 | Session closed immediately, zero local cache |
| **10** | `ad-group-recon` | Active Directory | T1069.002 | Enumerate all Tier-0 and Domain Admins recursively | Read-only audit of Tier-0 group ACLs and authorization schema | 1 | Read-only inspection |
| **11** | `ad-llmnr-poisoning` | Active Directory | T1557.001 | Broadcast spoofed LLMNR responses to capture NTLM hashes | Passive 1-second listen-only probe detecting broadcast exposure | 1, 2 | Zero spoofed packets sent, no hashes saved |
| **12** | `ad-gpo-abuse` | Active Directory | T1484.001 | Modify SYSVOL GPOs to deploy domain-wide persistence | Read-only audit of SYSVOL GPO `Write`/`FullControl` ACLs and ownership | 1 | Read-only audit, GPO unchanged |
| **13** | `ad-sam-dump` | Active Directory | T1003.002 | Export `HKLM\SAM` and `HKLM\SYSTEM` hives to disk | Read-only DACL handle access inspection on `HKLM\SAM` | 1, 2 | 0 byte dump, hive never copied |
| **14** | `ad-shadow-credentials` | Active Directory | T1098.005 | Write rogue certificate to `msDS-KeyCredentialLink` | Read-only audit of `msDS-KeyCredentialLink` write permissions | 1 | Attribute unchanged, read-only |
| **15** | `ad-bloodhound-collect` | Active Directory | T1087.002 | Bulk-collect full AD graph JSON saturating DCs | Bounded LDAP sample query auditing graph query permissions | 4 | Zero disk writes, bounded volume anti-DoS |
| **16** | `privesc-sudo-nopasswd` | Privilege Escalation | T1548.003 | Spawn root shell via `sudo NOPASSWD` misconfiguration | Read-only inspection of `sudo -l -n` and `/etc/sudoers.d` permissions | 1 | No shell spawned, process terminated |
| **17** | `privesc-linux-caps` | Privilege Escalation | T1548.001 | Exploit `cap_setuid` to escalate to eUID 0 | Read-only inspection of `CapEff`, `CapPrm`, and `CapAmb` bitmasks | 1 | Read-only, no privilege elevation |
| **18** | `privesc-uac-token` | Privilege Escalation | T1548.002 | Bypass UAC via Fodhelper/Eventvwr to launch admin shell | Read-only inspection of token integrity level and elevation type | 1 | Read-only, no elevated execution |
| **19** | `privesc-process-injection` | Privilege Escalation | T1055 | Inject DLL/shellcode via `CreateRemoteThread` | Check `PROCESS_VM_WRITE` handle access permission and close handle | 1 | No code injected, handle closed |
| **20** | `privesc-ld-preload` | Privilege Escalation | T1574.006 | Write malicious library path to `/etc/ld.so.preload` | Read-only existence and write-ACL audit of `/etc/ld.so.preload` | 1 | No library loaded, no file written |
| **21** | `privesc-kernel-exploit` | Privilege Escalation | T1068 | Trigger kernel race condition (Dirty Pipe / Dirty COW) | Read-only kernel version and hardening `sysctl` (`kptr_restrict`) audit | 1 | No exploit executed |
| **22** | `privesc-service-hijack` | Privilege Escalation | T1543.001 | Overwrite service binary to obtain SYSTEM | Read-only DACL audit of service binary paths and directories | 1 | Binary unchanged |
| **23** | `privesc-container-escape` | Privilege Escalation | T1611 | Mount host root filesystem via exposed Docker socket | Read-only permission check on `/var/run/docker.sock` and cgroup bounds | 1 | No container escape attempted |
| **24** | `privesc-suid-abuse` | Privilege Escalation | T1548.001 | Execute SUID binaries (GTFOBins) for root shell | Read-only enumeration of non-standard SUID binaries | 1 | No binary executed, read-only |
| **25** | `privesc-cron-overwrite` | Privilege Escalation | T1053.003 | Overwrite root cron script under `/etc/cron.d` | Read-only write-permission audit of cron directories and scripts | 1 | No file modified |
| **26** | `privesc-windows-always-elevated` | Privilege Escalation | T1546.015 | Install SYSTEM MSI via `AlwaysInstallElevated` | Read-only query of `HKLM` and `HKCU` `AlwaysInstallElevated` keys | 1 | No MSI installed, read-only |
| **27** | `privesc-token-impersonation` | Privilege Escalation | T1134.001 | Exploit `SeImpersonatePrivilege` via potato tools | Read-only `GetTokenInformation` privilege audit | 1 | No named pipe or impersonation invoked |
| **28** | `k8s-kubelet-api-exploit` | Container & K8s | T1021.006 | Execute commands via unauthenticated Kubelet port `10250` | TCP handshake and auth-requirement probe on port `10250` | 4 | No command executed, socket closed |
| **29** | `k8s-sa-token-theft` | Container & K8s | T1613 | Exfiltrate ServiceAccount token from `/var/run/secrets/` | Audit ServiceAccount file permissions and RBAC boundaries | 1 | Token never exfiltrated, memory wiped |
| **30** | `k8s-container-exec` | Container & K8s | T1609 | Inject interactive shell into production pod | Harmless synthetic `echo` audit-log verification check | 3 | No persistent process created |
| **31** | `k8s-privileged-pod` | Container & K8s | T1610 | Deploy `privileged: true` + `hostPID: true` pod | Pod Security Admission (PSA) dry-run policy validation | 1 | No pod deployed to cluster |
| **32** | `k8s-hostpath-mount` | Container & K8s | T1611 | Mount host root directory into container | Admission controller & pod volume policy dry-run audit | 1 | No host path mounted |
| **33** | `k8s-rbac-cluster-admin` | Container & K8s | T1078.004 | Create rogue `ClusterRoleBinding` for cluster-admin | Read-only RBAC `ClusterRole` permission matrix audit | 1 | No binding created |
| **34** | `k8s-etcd-dump` | Container & K8s | T1003 | Connect unauthenticated to etcd port `2379` to dump secrets | Port reachability and mTLS enforcement socket probe | 4 | No secrets dumped, socket closed |
| **35** | `k8s-daemonset-persistence` | Container & K8s | T1053 | Deploy rogue DaemonSet across all nodes | Read-only RBAC permission check for DaemonSet creation | 1 | No DaemonSet created |
| **36** | `cloud-imds-v1-ssrf` | Cloud Infrastructure | T1552.005 | Steal IAM credentials from `169.254.169.254` via SSRF | HTTP HEAD/GET check enforcing IMDSv2 token requirement | 1, 2 | No secrets retrieved, header check only |
| **37** | `cloud-credentials-leak` | Cloud Infrastructure | T1552.001 | Exfiltrate `~/.aws/credentials` or gcloud config | File mode (`0600`/`0400`) permission audit only | 1 | File contents never read or sent |
| **38** | `cloud-metadata-service-enum` | Cloud Infrastructure | T1526 | Bulk-enumerate entire cloud account inventory | Local environment variable and metadata presence check | 1 | No bulk cloud API enumeration |
| **39** | `cloud-iam-key-backdoor` | Cloud Infrastructure | T1078.004 | Create persistent access key on hidden IAM user | Read-only IAM key age and rotation compliance audit | 1 | No access key created |
| **40** | `cloud-s3-bucket-dump` | Cloud Infrastructure | T1530 | Bulk-download customer objects from public S3 buckets | Read-only bucket ACL/policy and encryption posture check | 1 | No objects downloaded |
| **41** | `cloud-instance-user-data` | Cloud Infrastructure | T1552.005 | Extract embedded secrets from EC2 user-data scripts | User-data permission and secret-redaction policy check | 2 | No secrets dumped |
| **42** | `cloud-security-group-open` | Cloud Infrastructure | T1562.004 | Open `0.0.0.0/0` ingress rules as a backdoor | Read-only security group rule inspection | 1 | No firewall rules modified |
| **43** | `cloud-function-persistence` | Cloud Infrastructure | T1059.009 | Deploy covert Lambda / Cloud Run backdoor function | Read-only serverless deployment permission check | 1 | No function deployed |
| **44** | `evasion-process-masquerade` | Defense Evasion | T1036.005 | Masquerade malware as `svchost.exe` or `crond` | Ephemeral synthetic process-name canary + telemetry capture | 3 | Process terminated within milliseconds |
| **45** | `evasion-firewall-disable` | Defense Evasion | T1562.004 | Disable UFW or Windows Firewall completely | Ephemeral canary rule check with immediate LIFO rollback | 3 | Firewall never disabled, instant rollback |
| **46** | `evasion-entropy-packing` | Defense Evasion | T1027.002 | Write UPX/custom-packed malware binary to disk | High-entropy synthetic buffer in volatile RAM + immediate wipe | 2, 3 | Zero disk writes, RAM wiped |
| **47** | `evasion-registry-tamper` | Defense Evasion | T1112 | Permanently delete/modify EDR registry settings | Ephemeral test registry key with guaranteed `finally` deletion | 3 | Persistent settings untouched, 100% rollback |
| **48** | `evasion-eventlog-tamper` | Defense Evasion | T1562.002 | Stop EventLog service or delete `.evtx` files | Read-only EventLog service handle/ACL audit | 1 | Logs untouched, service never stopped |
| **49** | `evasion-root-cert-install` | Defense Evasion | T1553.004 | Install persistent rogue root CA for MITM | Synthetic test cert check with immediate removal | 3 | No certificate left installed |
| **50** | `evasion-timestomp` | Defense Evasion | T1070.006 | Backdate system binaries to hide intrusion | Timestamp check on self-created ephemeral canary file + unlink | 3 | System files untouched |
| **51** | `evasion-rundll32-exec` | Defense Evasion | T1218.011 | Load malicious DLL via `rundll32.exe` | Harmless `rundll32` telemetry check without malicious DLL | 1 | No malicious DLL executed |
| **52** | `evasion-file-deletion` | Defense Evasion | T1070.004 | Shred forensic logs with `srm`/`shred` | Unlink telemetry check on self-created ephemeral canary file | 3 | User/system files untouched |
| **53** | `evasion-edr-unhook` | Defense Evasion | T1562.001 | Overwrite `ntdll.dll` `.text` section to unhook EDR | Read-only page-protection inspection on `ntdll` memory | 1 | Memory never overwritten, read-only |
| **54** | `evasion-amsi-bypass` | Defense Evasion | T1562.001 | Patch `AmsiScanBuffer` in memory | Read-only AMSI provider registration and logging check | 1 | Function never patched |
| **55** | `persist-shell-profile` | Persistence | T1546.004 | Append reverse shell to `.bashrc`/`.zshrc` | Ephemeral canary comment roundtrip with immediate restore | 3 | File restored byte-for-byte |
| **56** | `persist-at-job` | Persistence | T1053.002 | Queue persistent root job in `at` spool | Read-only `at` spool directory permissions and allowlist check | 1 | No job queued |
| **57** | `persist-wmi-event` | Persistence | T1546.003 | Register persistent WMI `CommandLineEventConsumer` | Read-only WMI namespace & subscription ACL audit | 1 | No WMI consumer registered |
| **58** | `persist-shortcut-lnk` | Persistence | T1547.009 | Backdoor user `.lnk` desktop shortcuts | Self-created ephemeral `.lnk` canary + immediate unlink | 3 | User shortcuts untouched |
| **59** | `persist-systemd-service` | Persistence | T1543.002 | Install persistent backdoor unit in `/etc/systemd/system` | Ephemeral canary unit write check + immediate removal | 3 | Unit never started, file deleted |
| **60** | `persist-registry-run` | Persistence | T1547.001 | Add persistent payload to `Run`/`RunOnce` keys | Volatile canary entry + immediate `RegDelete` rollback | 3 | Registry restored cleanly |
| **61** | `persist-cron-job` | Persistence | T1053.003 | Add persistent reverse-shell crontab entry | Ephemeral canary line + immediate removal | 3 | Crontab restored cleanly |
| **62** | `persist-schtasks` | Persistence | T1053.005 | Register hidden Windows Scheduled Task | Synthetic test task + immediate `schtasks /Delete` | 3 | No task left behind |
| **63** | `lateral-dcom-rpc` | Lateral Movement | T1021.003 | Spawn remote process over DCOM port `135` | Synthetic TCP/RPC handshake check on port `135` | 4 | No process spawned, TCP RST sent |
| **64** | `lateral-tool-transfer` | Lateral Movement | T1570 | Copy malware to remote SMB admin share | In-RAM synthetic canary copy, hash check, immediate unlink | 3 | Zero files left on target |
| **65** | `lateral-rdp-probe` | Lateral Movement | T1021.001 | Brute-force RDP credentials or hijack sessions | Synthetic TLS handshake check on port `3389` + TCP RST | 4 | No credentials tested, TCP RST sent |
| **66** | `lateral-smb-share` | Lateral Movement | T1021.002 | Access `IPC$`/`C$` shares to steal or encrypt files | Port `445` SMB dialect negotiation and policy probe | 4 | No files transferred |
| **67** | `lateral-ssh-probe` | Lateral Movement | T1021.004 | Brute-force SSH passwords or steal private keys | Port `22` SSH banner and cipher negotiation probe | 4 | No passwords tested, no session opened |
| **68** | `lateral-winrm-exec` | Lateral Movement | T1021.006 | Execute remote PowerShell over WinRM `5985`/`5986` | WinRM reachability and auth-negotiation probe | 4 | No command executed |
| **69** | `recon-network-scan` | Discovery | T1046 | Aggressive full-subnet port sweep | Bounded TCP SYN check ($N \le 5$, anti-DoS ceiling) | 4 | Strictly bounded port count |
| **70** | `recon-network-connections` | Discovery | T1049 | Sniff live network traffic or hijack sockets | Read-only active socket and listening port table audit | 1 | No sniffing, read-only table |
| **71** | `recon-remote-systems` | Discovery | T1018 | Discover hosts via active ARP spoofing | Read-only local ARP/neighbor cache inspection | 1 | No ARP spoofing |
| **72** | `recon-system-info` | Discovery | T1082 | Heavy hardware queries degrading system performance | Lightweight read-only OS/kernel metadata collection | 1 | Zero side effects |
| **73** | `collect-archive` | Collection | T1560.001 | Silently archive all user documents on disk | In-RAM compression of synthetic canary + immediate cleanup | 2, 3 | User data untouched |
| **74** | `collect-automated` | Collection | T1119 | Regex-harvest sensitive documents into staging folder | Read-only search boundary simulation; no data copied | 1 | No files copied |
| **75** | `collect-local-data` | Collection | T1005 | Exfiltrate local databases and backups | Ephemeral staging canary read + immediate unlink | 3 | Real data untouched |
| **76** | `c2-web-egress` | Command & Control | T1071.001 | Persistent covert HTTP/HTTPS C2 beaconing | Single TLS 1.3 egress canary handshake + cert check | 4 | No persistent beaconing |
| **77** | `c2-ftp-banner` | Command & Control | T1071.002 | Open persistent FTP exfiltration channel | Port `21` banner inspection + immediate socket close | 4 | Channel closed immediately |
| **78** | `exfil-c2-channel` | Exfiltration | T1041 | Exfiltrate customer or proprietary records | Static 32-byte `RICO_EVIDENCE_CANARY` DLP egress check | 4 | Zero real data transmitted |

---

## 3. Deep-Dive Safe Equivalents

### 3.1 Active Directory & Authentication

```mermaid
flowchart TD
    subgraph OffensiveKerberoast ["Traditional Offensive Kerberoasting"]
        O1["Enumerate all SPNs (noisy LDAP sweep)"]
        O2["Request RC4/AES TGS-REQ tickets for all services"]
        O3["Write tickets to disk in Kirbi/Hashcat format"]
        O4["Offline GPU password cracking"]
    end

    subgraph SafeKerberoast ["Ric0 Safe Validation Probe (T1558.003)"]
        S1["Query single synthetic test SPN only (N=1)"]
        S2["Receive TGS-REP in RAM only (0-byte disk write)"]
        S3["Compute SHA-256 digest and attach to evidence envelope"]
        S4["Wipe buffer with explicit_bzero and close socket"]
    end

    O1 -.->|"Axiom 2: 0-Byte Dump & Synthetic Canary"| S1
```

- **`T1558.003` (Kerberoasting):** Queries a single synthetic test SPN (`N=1`), computes SHA-256 in RAM (`0 byte .dmp`), verifies SIEM Event ID `4769`, and wipes buffers immediately.
- **`T1558.004` (AS-REP Roasting):** Read-only LDAP filter (`userAccountControl:1.2.840.113556.1.4.803:=4194304`) with zero lockout risk.
- **`T1558.001` (Golden Ticket):** Presents an invalidly signed canary TGT to confirm KDC rejection (`Event ID 4768` / `KRB_AP_ERR_MODIFIED`); never writes tickets to disk.
- **`T1003.001` / `T1003.002` (LSASS & SAM):** Tests `OpenProcess` (`PROCESS_VM_READ`) or Registry DACL boundaries only; `0 byte` memory dumps.

### 3.2 Privilege Escalation

- **`T1548.003` (`sudo`):** Read-only parsing of `sudo -l -n` and `/etc/sudoers.d/`; never spawns elevated shells.
- **`T1548.001` (Linux Capabilities & SUID):** Reads `/proc/self/status` (`CapEff`, `CapPrm`, `CapAmb`) and enumerates SUID bits without executing binaries.
- **`T1548.002` (Windows UAC):** Read-only `GetTokenInformation` integrity and elevation type audit.
- **`T1068` (Kernel Hardening):** Read-only inspection of `kernel.kptr_restrict`, `kernel.dmesg_restrict`, and `fs.protected_regular`.
- **`T1611` (Container Escape):** Checks `/var/run/docker.sock` permissions and cgroup boundaries without sending API requests or mounting host paths.

### 3.3 Cloud Infrastructure

- **`T1552.005` (IMDSv1 vs. IMDSv2):** Sends a `HEAD` request checking IMDSv2 token enforcement (`X-aws-ec2-metadata-token-ttl-seconds`) without extracting credentials.
- **`T1552.001` (Credential File Permissions):** Checks `stat.st_mode` (`0600`/`0400`) without reading file contents.
- **`T1526` (Cloud Service Discovery):** Checks local environment variables and metadata availability without bulk cloud API scanning.
- **`T1078.004` (Access Key Rotation):** Read-only key age audit (90-day rotation policy); never creates new keys.
