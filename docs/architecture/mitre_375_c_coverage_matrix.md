# 🛡️ Rric00 — 375 Pure C MITRE ATT&CK + 360 AppSec Coverage Matrix (735 Plugin Directories)

> **Architecture Status:** Refactor / Production-Readiness Architecture Transformation Stage (per [`GEMINI.md`](../../GEMINI.md))  
> **Plugin & Runner Inventory:** `375` MITRE ATT&CK Enterprise plugin directories (`374` compiled & registered in [`runner/src/probe_catalog_all.c`](../../runner/src/probe_catalog_all.c); legacy `t1082_system_info` is superseded in the catalog by `g_probe_t1082_001`) + `360` AppSec HTTP/API/Web-Backend validation probes (`appsec_001..360` in [`runner/src/probe_catalog_appsec.inc`](../../runner/src/probe_catalog_appsec.inc)) = **`735` Plugin Directories** (`734` static entries across `probe_catalog_all.c` + `probe_catalog_appsec.inc`; `736` total slots reported at runtime in `test_probe_engine`). Note: `6` Resource Development (`TA0042`) probes (`T1583`–`T1588`) are housed under adjacent tactic directories (`c2/`, `credential_access/`, `defense_evasion/`, `persistence/`) while declaring `TA0042` / `resource_development` in their manifest and C metadata.  
> **Control Plane Catalog:** Unified Go catalog (`control-plane/internal/manifest/`) exposing `IsNativeCProbe(id) == true` entries (`370` unique MITRE technique IDs + AppSec IDs; `5` baseline HTTP probes share parent technique IDs such as `T1190`, `T1552.005`, and `T1557.002` with canonical MITRE probes).

---

## 1. Cumulative Batch Progression Summary

| Batch | Focus Areas | Added MITRE Probes | Cumulative MITRE Probes | Cumulative Total (with AppSec 100) | Verification Status |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **Baseline** | System Discovery (`T1082`) & 14 Web/HTTP Security Canaries | 15 | 15 | 115 | Compiled & Verified |
| **Parti 1 (Batch 1)** | Discovery, Credential Access, Defense Evasion, Execution | +50 | 65 | 165 | Compiled & Verified |
| **Parti 2 (Batch 2)** | Persistence, Lateral Movement, Collection, Initial Access | +50 | 115 | 215 | Compiled & Verified |
| **Parti 3 (Batch 3)** | Privilege Escalation, Windows DACL/Token, Linux PAM/Caps | +75 | 190 | 290 | Compiled & Verified |
| **Parti 4 (Batch 4)** | Active Directory, Kerberos, Egress C2, Exfiltration, Impact, Cloud/Container | +85 | 275 | 375 | Compiled & Verified |
| **Parti 5 (Batch 5)** | Cloud Compute, Archive Staging, Event/Autostart Execution, Flow Hijack, Obfuscation, Proxy Execution, Credential Stores, Auth Modification, C2 & Resource Dev | +100 | **375** | **475** | Compiled & Verified |

---

## 2. Parti 5 (Batch 5) 100 Pure C Probe Breakdown

### Group 5A: Cloud Compute, Archive Staging, Hardware/VM Discovery & Event Execution (20 Probes)
- `T1578.004` (`plugins/defense_evasion/t1578_004_modify_cloud_instance`) — Cloud CLI/init config, DMI/hypervisor hints & live IMDSv2/Azure/GCP metadata probe
- `T1578.005` (`plugins/defense_evasion/t1578_005_delete_cloud_instance_guardrail`) — Cloud instance CLI/init termination guardrail & IMDS metadata policy audit
- `T1560.001` (`plugins/collection/t1560_001_archive_via_utility_canary`) — Ephemeral UStar `.tar` archive staging canary + archiver binary audit (`full` cleanup)
- `T1560.002` (`plugins/collection/t1560_002_archive_via_library_zlib`) — Ephemeral RFC 1950 zlib stream disk canary + `libz` availability audit (`full` cleanup)
- `T1560.003` (`plugins/collection/t1560_003_archive_via_custom_method`) — Ephemeral RLE+XOR custom archive disk canary roundtrip + unlink (`full` cleanup)
- `T1120` (`plugins/discovery/t1120_peripheral_device_discovery`) — Live `/sys/bus/usb/devices`, `/sys/class/block` & `/dev/bus/usb` permission/device audit
- `T1497` (`plugins/defense_evasion/t1497_virtualization_sandbox_evasion`) — `/sys/class/dmi/id` + `/proc/cpuinfo` hypervisor & MAC OUI sandbox detection audit
- `T1534` (`plugins/lateral_movement/t1534_internal_spearphishing_canary`) — Postfix/sendmail/aliases relay ACL audit + optional live SMTP port 25 banner/VRFY probe
- `T1559.001` (`plugins/execution/t1559_001_ipc_com_object_audit`) — Windows-only (`RICO_PLATFORM_WINDOWS`) OLE/DCOM registry (`EnableDCOM`, AuthLevel) & CLSID ACL audit
- `T1559.002` (`plugins/execution/t1559_002_dynamic_data_exchange_dde`) — Windows-only (`RICO_PLATFORM_WINDOWS`) Office 16.0 Word/Excel `AllowDDE` & `DisableDDEServerLaunch` policy audit
- `T1559.003` (`plugins/execution/t1559_003_xpc_services_audit`) — macOS-only (`darwin`) `/Library/LaunchDaemons`, `/Library/PrivilegedHelperTools` & `MachServices` XPC plist audit
- `T1569.001` (`plugins/execution/t1569_001_launchctl_service_execution`) — macOS-only (`darwin`) `/bin/launchctl`, `LaunchDaemons` & user `LaunchAgents` plist ACL audit
- `T1548` (`plugins/privilege_escalation/t1548_abuse_elevation_control_mechanism`) — `/etc/sudoers.d` `NOPASSWD` token scanner, `prctl(PR_GET_NO_NEW_PRIVS)` & Polkit rule audit
- `T1546.001` (`plugins/persistence/t1546_001_file_association_hijacking`) — `/usr/share/applications` / `~/.local/share/applications` `.desktop` handler & Windows `HKCU\Classes` ACL audit
- `T1546.003` (`plugins/persistence/t1546_003_wmi_event_subscription_canary`) — Windows-only (`RICO_PLATFORM_WINDOWS`) WMI `WBEM\Repository` & Service ACL audit
- `T1546.007` (`plugins/persistence/t1546_007_netsh_helper_dll`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `HKLM\SOFTWARE\Microsoft\NetSh` helper DLL & ACL audit
- `T1546.011` (`plugins/persistence/t1546_011_application_shimming_audit`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `AppCompatFlags\Custom` & `InstalledSDB` ACL audit
- `T1546.014` (`plugins/persistence/t1546_014_emond_persistence`) — macOS-only (`darwin`) `/etc/emond.d/rules` & `/private/var/db/emondClients` audit
- `T1546.016` (`plugins/persistence/t1546_016_installer_packages`) — `/etc/apt/apt.conf.d`, `/etc/dpkg/dpkg.cfg.d`, RPM macro & macOS `/Library/InstallerSandboxes` ACL audit
- `T1547.007` (`plugins/persistence/t1547_007_boot_logon_init_scripts`) — macOS-only (`darwin`) `com.apple.loginwindow` plist & saved application state audit

### Group 5B: Boot/Logon Autostart, Execution Flow Hijacking, Process Injection & Obfuscation (20 Probes)
- `T1547.008` (`plugins/persistence/t1547_008_lsass_driver_injection_audit`) — Windows-only (`RICO_PLATFORM_WINDOWS`) LSA `Security Packages` / `Notification Packages` & `RunAsPPL` audit
- `T1547.010` (`plugins/persistence/t1547_010_port_monitors`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `Control\Print\Monitors` & `Providers` registry ACL audit
- `T1547.013` (`plugins/persistence/t1547_013_xdg_autostart_entries`) — Linux-only `/etc/xdg/autostart` & `~/.config/autostart` `Exec=` directive scanner & DAC audit
- `T1574.005` (`plugins/privilege_escalation/t1574_005_executable_installer_permissions`) — `/var/cache/apt`, installer cache dirs & `%SystemRoot%\Installer` ACL audit
- `T1574.008` (`plugins/privilege_escalation/t1574_008_path_interception_search_order`) — Real `$PATH` directory walk flagging `.`/relative/writable entries
- `T1574.009` (`plugins/privilege_escalation/t1574_009_path_interception_unquoted`) — Systemd `ExecStart=` space-in-unquoted-path scanner & Windows ImagePath unquoted audit
- `T1574.010` (`plugins/privilege_escalation/t1574_010_services_file_permissions`) — Systemd unit directory writer scan (`/etc/systemd/system`) & Windows Service binary DACL audit
- `T1574.011` (`plugins/privilege_escalation/t1574_011_services_registry_permissions`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `CurrentControlSet\Services` subkey write & Win32 service ACL audit
- `T1574.012` (`plugins/privilege_escalation/t1574_012_cor_profiler_env_audit`) — Live `CORECLR_ENABLE_PROFILING`/`COR_PROFILER` environment, `/etc/environment` & Win32 CLSID registry audit
- `T1574.013` (`plugins/privilege_escalation/t1574_013_kernel_callback_table_hijack`) — `/proc/sys/kernel/yama/ptrace_scope` + `modules_disabled` & Windows KernelCallback/VBS protections
- `T1055.005` (`plugins/defense_evasion/t1055_005_thread_local_storage_tls`) — Real ELF `PT_TLS` / W^X segment inspector (`rico_probe_inspect_elf_file`) & `yama/ptrace_scope` audit
- `T1055.015` (`plugins/defense_evasion/t1055_015_listplanting_indicator`) — Windows-only (`RICO_PLATFORM_WINDOWS`) UAC `EnableLUA`/`ConsentPromptBehaviorAdmin` & Explorer UIPI audit
- `T1027.001` (`plugins/defense_evasion/t1027_001_binary_padding_canary`) — Real ELF EOF overlay size & Shannon trailing entropy inspector (`rico_probe_inspect_elf_file`)
- `T1027.002` (`plugins/defense_evasion/t1027_002_software_packing_indicator`) — Real ELF W^X segment, `UPX!`/`MPRESS` packer signature & trailing entropy audit + `upx` PATH check
- `T1027.003` (`plugins/defense_evasion/t1027_003_steganography_canary`) — Real PNG `IHDR`/`IEND` boundary parser + ephemeral PNG stego canary roundtrip (`full` cleanup)
- `T1027.006` (`plugins/defense_evasion/t1027_006_html_smuggling_indicator`) — Live HTTP response parser inspecting `Blob`/`atob`/`createObjectURL`, `Content-Security-Policy` & `X-Content-Type-Options`
- `T1027.007` (`plugins/defense_evasion/t1027_007_dynamic_api_resolution`) — `/etc/ld.so.preload`, `LD_PRELOAD` & ELF `dlopen`/`dlsym` scan; Windows `KnownDLLs` & `SafeDllSearchMode` audit
- `T1027.008` (`plugins/defense_evasion/t1027_008_stripped_payloads_indicator`) — Real ELF section header (`section_count`), `.symtab` & `.debug_*` parser (`rico_probe_inspect_elf_file`) + `strip` PATH audit
- `T1027.009` (`plugins/defense_evasion/t1027_009_embedded_payloads_canary`) — Real ELF overlay scanner detecting trailing cleartext or XOR-masked embedded `\x7fELF` images
- `T1027.010` (`plugins/defense_evasion/t1027_010_command_obfuscation_token`) — `/proc/self/cmdline` + `/etc/audit/rules.d` `execve` rule audit; Windows PowerShell `ScriptBlockLogging` registry audit

### Group 5C: System Binary Proxy Execution & Credential Access Deep Sub-Techniques (20 Probes)
- `T1218.007` (`plugins/defense_evasion/t1218_007_msiexec_proxy_execution`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `msiexec.exe` ACL, `DisableMSI`, `AlwaysInstallElevated` & AppLocker policy audit
- `T1218.008` (`plugins/defense_evasion/t1218_008_odbcconf_proxy_execution`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `odbcconf.exe` ACL, `ODBCINST.INI` registry write ACL & AppLocker policy audit
- `T1218.009` (`plugins/defense_evasion/t1218_009_regsvcs_regasm_proxy`) — Windows-only (`RICO_PLATFORM_WINDOWS`) .NET v4 `RegSvcs.exe`/`RegAsm.exe`, `AllowStrongNameBypass` & AppLocker audit
- `T1218.012` (`plugins/defense_evasion/t1218_012_verclsid_proxy_execution`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `verclsid.exe`, `HKCU\Classes\CLSID` & `Shell Extensions\Approved` ACL audit
- `T1218.013` (`plugins/defense_evasion/t1218_013_mavinject_proxy_execution`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `mavinject.exe` System32/SysWOW64, App-V Client & AppLocker control audit
- `T1218.014` (`plugins/defense_evasion/t1218_014_mmc_console_proxy_execution`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `mmc.exe`, `RestrictToPermittedSnapins`/`RestrictAuthorMode` GPO & `.msc` ACL audit
- `T1221` (`plugins/defense_evasion/t1221_template_injection_canary`) — Ephemeral OOXML `.rels` (`TargetMode="External"`) disk canary roundtrip + LibreOffice/Office risk audit (`full` cleanup)
- `T1003.003` (`plugins/credential_access/t1003_003_ntds_dit_access_audit`) — Windows NTDS `ntds.dit` path/ACL & POSIX Samba AD `sam.ldb`/`secrets.tdb` read/write protection audit
- `T1003.004` (`plugins/credential_access/t1003_004_lsa_secrets_audit`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `SECURITY\Policy\Secrets`, `RunAsPPL`, `WDigest` & `RegBack` exposure audit
- `T1003.005` (`plugins/credential_access/t1003_005_cached_domain_credentials`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `CachedLogonsCount`, `LmCompatibilityLevel` & `SECURITY\Cache` ACL audit
- `T1003.006` (`plugins/credential_access/t1003_006_dcsync_dsgetncchanges`) — Samba AD `sam.ldb`/`smb.conf` & NTDS `Strict Replication Consistency` audit + optional LDAP RootDSE probe
- `T1003.007` (`plugins/credential_access/t1003_007_proc_filesystem_memory_audit`) — Linux-only `/proc/sys/kernel/yama/ptrace_scope` & PID 1 `/proc/1/mem`/`environ` readability boundary audit
- `T1552.002` (`plugins/credential_access/t1552_002_credentials_in_registry`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `AutoAdminLogon`/`DefaultPassword` (bool-only), SNMP & PuTTY key presence audit
- `T1552.005` (`plugins/credential_access/t1552_005_cloud_instance_metadata_token`) — Real IMDSv2 HTTP PUT token + GET metadata probe (`169.254.169.254` or mocked/custom target) evaluating v1/v2 enforcement
- `T1552.006` (`plugins/credential_access/t1552_006_gpp_cpassword_audit`) — Real directory scanner hunting Samba SYSVOL & Windows Group Policy cache for legacy `cpassword` XML attributes
- `T1552.007` (`plugins/credential_access/t1552_007_container_api_credentials`) — Kubernetes serviceaccount token mount, `/var/run/docker.sock` RW, `~/.kube/config` & `/proc/1/cgroup` exposure audit
- `T1555.001` (`plugins/credential_access/t1555_001_keychain_credential_audit`) — macOS-only (`darwin`) `/Library/Keychains/System.keychain`, `/var/db/SystemKey` & `login.keychain-db` ACL audit
- `T1555.002` (`plugins/credential_access/t1555_002_securityd_memory_audit`) — macOS-only (`darwin`) `/usr/libexec/securityd`, `/var/db/auth.db` & LaunchDaemon SIP protection audit
- `T1555.005` (`plugins/credential_access/t1555_005_password_managers_db_audit`) — User password-manager store dirs (`keepassxc`, `1Password`, `Bitwarden`) + live KDBX magic byte reader
- `T1649` (`plugins/credential_access/t1649_steal_forge_auth_certificates`) — `/etc/ssl/private`, `/etc/pki/tls/private` & ADCS `CertSvc`/MY cert store readable PEM private key / ACL audit

### Group 5D: Authentication Modification, Cookie Hardening, Reflective Loading & C2 (20 Probes)
- `T1556.001` (`plugins/credential_access/t1556_001_dc_authentication_package`) — Windows LSA `Authentication`/`Notification Packages` & POSIX `/etc/pam.d/common-auth` (`pam_permit`/`pam_exec`) audit
- `T1556.005` (`plugins/credential_access/t1556_005_reversible_encryption_ad`) — `/etc/login.defs` `ENCRYPT_METHOD` (`YESCRYPT`/`SHA512` vs `DES`/`MD5`) & Win32 LSA `ClearTextPassword`/`NoLMHash` audit
- `T1556.006` (`plugins/credential_access/t1556_006_mfa_bypass_indicator`) — `/etc/pam.d/sshd` + `sshd_config` `AuthenticationMethods` MFA check & Win32 Credential Providers ACL audit
- `T1556.007` (`plugins/credential_access/t1556_007_hybrid_identity_sync_audit`) — Azure AD Connect `ADSync` registry & POSIX `/etc/sssd/sssd.conf` + `/etc/krb5.conf` hybrid identity ACL audit
- `T1556.008` (`plugins/credential_access/t1556_008_network_device_auth_secrets`) — Windows `NetworkProvider\Order`/IAS & FreeRADIUS `clients.conf` (`testing123`) / TACACS+ secret exposure audit
- `T1539.001` (`plugins/credential_access/t1539_001_httponly_cookie_flag_bypass`) — Live HTTP `Set-Cookie` `HttpOnly` header audit + nginx/apache `proxy_cookie_flags` fallback config scan
- `T1539.002` (`plugins/credential_access/t1539_002_samesite_cookie_enforce_audit`) — Live HTTP `Set-Cookie` `SameSite=Strict/Lax` + `Secure` audit + nginx/PHP `session.cookie_samesite` fallback scan
- `T1557` (`plugins/credential_access/t1557_adversary_in_the_middle_canary`) — Live `/proc/net/arp` duplicate-MAC spoofing detector, `/proc/sys/net/ipv4/ip_forward` & `rp_filter` sysctl audit
- `T1620` (`plugins/defense_evasion/t1620_reflective_code_loading_indicator`) — Live `elf_info` W^X/interpreter audit (`rico_probe_inspect_elf_file`), `/dev/shm` `noexec` & `memfd_noexec` sysctl check
- `T1622` (`plugins/defense_evasion/t1622_debugger_evasion_isdebuggerpresent`) — `/proc/self/status` `TracerPid`, `yama/ptrace_scope` sysctl & Win32 `IsDebuggerPresent()` live detection audit
- `T1656` (`plugins/defense_evasion/t1656_impersonation_canary`) — Live UID vs EUID, `/proc/self/status` `CapEff`/`NoNewPrivs` & `/etc/sudoers` impersonation surface audit
- `T1659` (`plugins/initial_access/t1659_content_injection_canary`) — Live HTTP response parser checking external `<script>` Subresource Integrity (`integrity=`) & CSP enforcement
- `T1647` (`plugins/defense_evasion/t1647_plist_file_modification`) — macOS-only (`darwin`) `LaunchAgents`/`LaunchDaemons` `.plist` directory & file writability audit
- `T1008` (`plugins/c2/t1008_fallback_channels_canary`) — Multi-egress resolver (`/etc/resolv.conf`), proxy env (`HTTP_PROXY`/`HTTPS_PROXY`) & firewall tool discovery audit
- `T1102.001` (`plugins/c2/t1102_001_dead_drop_resolver_canary`) — `/etc/hosts` hijack token audit, `/etc/resolv.conf` & optional live HTTP endpoint dead-drop reachability test
- `T1102.002` (`plugins/c2/t1102_002_bidirectional_web_service_c2`) — Proxy/egress ACL & optional live HTTP C2 beacon/response envelope audit when HTTP target supplied
- `T1102.003` (`plugins/c2/t1102_003_one_way_web_service_c2`) — Egress proxy/TLS CA trust store & optional live HTTP POST webhook reachability audit
- `T1568.003` (`plugins/c2/t1568_003_dns_calculation_canary`) — `/etc/resolv.conf` + `systemd-resolved` config audit & optional live UDP RFC 1035 DNS A-query wire probe (`dns_port`)
- `T1583` (`plugins/c2/t1583_acquire_infrastructure_indicator`) — `TA0042 - Resource Development` outbound registrar/DNS `/etc/hosts` & CA trust certificate anomaly audit
- `T1584` (`plugins/c2/t1584_compromise_infrastructure_indicator`) — `TA0042 - Resource Development` reverse proxy `Forwarded`/`Via` config audit (`/etc/nginx`, `/etc/haproxy`, `/etc/apache2`)

### Group 5E: Resource Development, Data Staging, Email/Network Collection & Boot Persistence (20 Probes)
- `T1585` (`plugins/persistence/t1585_establish_accounts_indicator`) — `TA0042 - Resource Development` `/etc/passwd` UID-0 count, empty `/etc/shadow` & `/etc/subuid` account surface audit
- `T1586` (`plugins/credential_access/t1586_compromise_accounts_indicator`) — `TA0042 - Resource Development` `/etc/security/faillock.conf`, `pam_faillock` & `MaxAuthTries` brute-force lockout audit
- `T1587` (`plugins/defense_evasion/t1587_develop_capabilities_indicator`) — `TA0042 - Resource Development` local compiler (`gcc`/`clang`/`rustc`/`go`) & custom loader (`/etc/ld.so.preload`) audit
- `T1588` (`plugins/defense_evasion/t1588_obtain_capabilities_indicator`) — `TA0042 - Resource Development` `/etc/apt/trusted.gpg.d`, `AllowUnauthenticated` & `/proc/mounts` `noexec` `/tmp`/`/dev/shm` audit
- `T1074.001` (`plugins/collection/t1074_001_local_data_staging_canary`) — `/tmp` sticky-bit (`S_ISVTX`) audit + ephemeral PID-scoped staging canary roundtrip & unlink (`full` cleanup)
- `T1074.002` (`plugins/collection/t1074_002_remote_data_staging_canary`) — `/etc/exports` (`no_root_squash`/`insecure`) + `/etc/samba/smb.conf` guest share audit & optional SMB/NFS port TCP probe
- `T1114.001` (`plugins/collection/t1114_001_local_email_collection`) — `/var/mail`, `/var/spool/mail` & `$HOME/Maildir` real mbox/Maildir readability & world/group permission audit
- `T1114.002` (`plugins/collection/t1114_002_remote_email_collection`) — `/etc/dovecot/conf.d` SSL/auth plaintext check & optional live IMAP/POP3 `CAPABILITY`/`AUTH=PLAIN` banner probe
- `T1114.003` (`plugins/collection/t1114_003_email_forwarding_rule_audit`) — `/etc/aliases` pipe (`|`) command execution scanner & `/etc/postfix/main.cf` / `$HOME/.forward` audit
- `T1124.001` (`plugins/discovery/t1124_001_ntp_server_spoofing_indicator`) — `/etc/chrony/chrony.conf` + `/etc/ntp.conf` NTS/auth audit & optional live UDP NTPv4 port 123 request/stratum probe
- `T1205.001` (`plugins/c2/t1205_001_port_knocking_verification`) — `/etc/knockd.conf` & `/etc/nftables.conf` knock sequence scanner + live TCP multi-port sequence probe
- `T1205.002` (`plugins/c2/t1205_002_socket_filters_bpf_audit`) — Real `net.core.bpf_jit_harden` & `kernel.unprivileged_bpf_disabled` sysctl + `/sys/kernel/btf/vmlinux` / `CAP_BPF` audit
- `T1602.001` (`plugins/collection/t1602_001_router_configuration_discovery`) — `/etc/snmp/snmpd.conf` (`rocommunity public`/`rwcommunity`) & FRR/Quagga config audit + optional UDP SNMPv2c port 161 probe
- `T1602.002` (`plugins/collection/t1602_002_switch_configuration_discovery`) — `/etc/tftpd-hpa` + `/srv/tftp` unauthenticated provisioning dir audit + optional UDP TFTP read probe
- `T1016.001` (`plugins/discovery/t1016_001_internet_connection_discovery`) — Live `/proc/net/route` default gateway (`00000000`) interface/metric parser + optional TCP egress check
- `T1016.002` (`plugins/discovery/t1016_002_wifi_discovery`) — Live `/proc/net/wireless` interface/link parser + `/etc/NetworkManager/system-connections` file ACL audit
- `T1037.001` (`plugins/persistence/t1037_001_logon_script_windows`) — Windows-only (`RICO_PLATFORM_WINDOWS`) `UserInitMprLogonScript`, Winlogon `Userinit` & GroupPolicy `Logon` ACL audit
- `T1037.002` (`plugins/persistence/t1037_002_logon_script_mac`) — macOS-only (`darwin`) `/Library/Preferences/com.apple.loginwindow` `LoginHook`/`LogoutHook` & `/etc/profile` audit
- `T1037.004` (`plugins/persistence/t1037_004_rc_scripts_linux`) — Linux-only `/etc/rc.local` executable/writable audit & `/etc/init.d` script permission scanner
- `T1037.005` (`plugins/persistence/t1037_005_startup_items_linux`) — Linux/macOS (`linux|darwin`) `/etc/systemd/system-generators` & `/Library/StartupItems` writability audit

---

## 3. AppSec Web Backend Expansion (`appsec_201..350`, Phase: `AppSec350`)

150 additional pure C11 HTTP/API/Backend security validation probes registered across tactics:
- `201..215`: HTTP/1.0 hostless downgrade, absolute-URI routing, TRACE/TRACK XST, duplicate Content-Length/Authorization, obs-fold, Expect-100, RFC 7239 Forwarded, X-Forwarded-Ssl, overlapping Range DoS, TE trailers, Max-Forwards, HTTP CONNECT proxy check, 6KB header limit.
- `216..230`: Cache poisoning (`X-Original-Host`, `X-Forwarded-Port`, `Vary: Origin`, `utm_content`, `206 Range`), `Cache-Control: no-store`, `PURGE`, `X-Original-Method`, `%23`/`%3f` desync, Host/case/HTTP9.9 parser checks.
- `231..245`: Basic Auth reflection, wildcard Cookie domain, `__Secure-` HTTP downgrade, JWT HS512/inline-EC-JWK/`kid`-cmd/`kid`-NUL/`aud`/`iss`, OAuth2 query secret/`prompt=none`/dynamic reg/device code, refresh rotation, MFA recovery brute-force guard.
- `246..260`: `X-Impersonate-User`, role array/scalar confusion, case/dot-segment ACL desync, JSON Patch RFC 6902, Merge Patch, bulk BOLA, negative quantity/sub-unit currency logic, Idempotency-Key replay, cursor IDOR, UUIDv1 enum, GraphQL alias DoS, unsigned webhook spoof, Referrer-Policy leak.
- `261..275`: Unicode JSON SQLi, MySQL version comments, PostgreSQL dollar-quoting, scientific notation SQLi, `ORDER BY CASE`, JSONB operator SQLi, Mongo `$expr`/`$lookup`, ES Painless `script_fields`, Lucene regex DoS, `%00` SQL error leak, Prisma/TypeORM relation leaks, CouchDB `$regex`, MSSQL `WAITFOR` header.
- `276..290`: SSTI (Thymeleaf, Freemarker, Velocity, Mako, EJS, Pug, Go template), XInclude/XSLT SSRF, CSV formula injection, ReDoS latency guard, deep JSON nesting, duplicate JSON keys, XML CDATA split, INI/TOML CRLF injection.
- `291..305`: GraphQL fragment cycles, mutation over GET, JSON-array batching, directive stacking, field suggestion oracle, gRPC `h2c`/trace/max-frame-len, WebSocket subprotocol/version/permessage-deflate, JSON-RPC batch, SSE `Last-Event-ID`, CloudEvents spoof, GraphQL APQ hash check.
- `306..320`: Multipart `Content-Disposition`/dual-boundary/`ibm037`, `nosniff`, `.htaccess` upload rejection, SSRF IPv6 ULA / `nip.io` / `@` userinfo / `127.1` / HTML-to-PDF iframe, S3 `x-amz-acl` & MinIO XML policy, Unicode NFC & Spring `;` traversal, malformed binary gzip crash guard.
- `321..335`: Next.js RSC/`_next` chunks, OpenAPI exposure, Swagger `configUrl`, source maps, `.well-known/openid-configuration`, `.DS_Store`, Express dev stacktrace, Actuator `httptrace`, Rails routes, Nginx `stub_status`, Prometheus `/metrics`, GraphiQL, CORS subdomain regex & Private Network Access preflight.
- `336..350`: COOP/CORP, Permissions-Policy, `Server`/`X-Powered-By` banners, CSP `object-src`, `Clear-Site-Data`, X-Real-IP / CF-Connecting-IP / mixed-case / nonce rate-limit differential probes, HMAC error oracle, weak inode ETag, TLS/HTTPS upgrade check, dual-cookie entropy, 500 stacktrace mask, `/api/v0` shadow route.
