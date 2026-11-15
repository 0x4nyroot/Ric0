# 🛡️ Rric00 — 375 Pure C MITRE ATT&CK + 100 AppSec Coverage Matrix (475 Native C Probes)

> **Architecture Status:** Refactor / Production-Readiness Architecture Transformation Stage (per [`GEMINI.md`](../../GEMINI.md))  
> **Compiled Runner Inventory:** `375` MITRE ATT&CK Enterprise techniques + `100` AppSec HTTP/API validation probes = **`475` Pure C11 Native Probes** registered in [`runner/src/probe_catalog_all.c`](../../runner/src/probe_catalog_all.c) and [`runner/src/probe_catalog_appsec.inc`](../../runner/src/probe_catalog_appsec.inc).  
> **Control Plane Catalog:** Unified Go catalog (`control-plane/internal/manifest/`) exposing `464` unique `IsNativeCProbe(id) == true` entries (`364` unique MITRE technique IDs + `100` AppSec IDs; `11` baseline HTTP probes share parent technique IDs such as `T1190` and `T1552.005` with canonical MITRE probes).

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
- `T1578.004` (`plugins/defense_evasion/t1578_004_modify_cloud_instance`) — Cloud instance metadata & revert guardrail audit
- `T1578.005` (`plugins/defense_evasion/t1578_005_delete_cloud_instance_guardrail`) — Cloud compute termination protection audit
- `T1560.001` (`plugins/collection/t1560_001_archive_via_utility_canary`) — Archive via utility (`ustar` header) ephemeral canary + `explicit_bzero` wipe
- `T1560.002` (`plugins/collection/t1560_002_archive_via_library_zlib`) — Archive via library (`zlib` header + Adler-32) canary + wipe
- `T1560.003` (`plugins/collection/t1560_003_archive_via_custom_method`) — Custom XOR-framed archive canary + wipe
- `T1120` (`plugins/discovery/t1120_peripheral_device_discovery`) — USB/PCI/block peripheral sysfs boundary audit
- `T1497` (`plugins/defense_evasion/t1497_virtualization_sandbox_evasion`) — Composite DMI/hypervisor virtualization indicator audit
- `T1534` (`plugins/lateral_movement/t1534_internal_spearphishing_canary`) — RFC 5322 internal spearphishing header & mail spool DAC audit
- `T1559.001` (`plugins/execution/t1559_001_ipc_com_object_audit`) — COM / D-Bus system socket IPC boundary audit
- `T1559.002` (`plugins/execution/t1559_002_dynamic_data_exchange_dde`) — Dynamic Data Exchange (DDE) formula & shared memory IPC audit
- `T1559.003` (`plugins/execution/t1559_003_xpc_services_audit`) — XPC / Unix domain socket RPC DAC audit
- `T1569.001` (`plugins/execution/t1569_001_launchctl_service_execution`) — Launchctl / systemd service definition DAC audit
- `T1548` (`plugins/privilege_escalation/t1548_abuse_elevation_control_mechanism`) — SUID/SGID, sudoers & Polkit elevation control boundary audit
- `T1546.001` (`plugins/persistence/t1546_001_file_association_hijacking`) — MIME handler & file association DAC audit
- `T1546.003` (`plugins/persistence/t1546_003_wmi_event_subscription_canary`) — WMI `__EventFilter`/`CommandLineEventConsumer` & udev rule DAC audit
- `T1546.007` (`plugins/persistence/t1546_007_netsh_helper_dll`) — Netsh helper DLL & NetworkManager dispatcher DAC audit
- `T1546.011` (`plugins/persistence/t1546_011_application_shimming_audit`) — SDB application shim & `binfmt_misc` interpreter DAC audit
- `T1546.014` (`plugins/persistence/t1546_014_emond_persistence`) — macOS `emond` & ACPI event rule DAC audit
- `T1546.016` (`plugins/persistence/t1546_016_installer_packages`) — dpkg/rpm installer hook script directory DAC audit
- `T1547.007` (`plugins/persistence/t1547_007_boot_logon_init_scripts`) — Boot/logon initialization script DAC audit

### Group 5B: Boot/Logon Autostart, Execution Flow Hijacking, Process Injection & Obfuscation (20 Probes)
- `T1547.008` (`plugins/persistence/t1547_008_lsass_driver_injection_audit`) — LSA security package & PAM/NSS module directory DAC audit
- `T1547.010` (`plugins/persistence/t1547_010_port_monitors`) — Print spooler port monitor & CUPS backend DAC audit
- `T1547.013` (`plugins/persistence/t1547_013_xdg_autostart_entries`) — `/etc/xdg/autostart` desktop entry DAC audit
- `T1574.005` (`plugins/privilege_escalation/t1574_005_executable_installer_permissions`) — Installer cache directory DAC audit
- `T1574.008` (`plugins/privilege_escalation/t1574_008_path_interception_search_order`) — `PATH` search order writable directory audit
- `T1574.009` (`plugins/privilege_escalation/t1574_009_path_interception_unquoted`) — Unquoted service binary path & whitespace interception audit
- `T1574.010` (`plugins/privilege_escalation/t1574_010_services_file_permissions`) — Systemd/init service unit file DAC audit
- `T1574.011` (`plugins/privilege_escalation/t1574_011_services_registry_permissions`) — Service registry / drop-in configuration DAC audit
- `T1574.012` (`plugins/privilege_escalation/t1574_012_cor_profiler_env_audit`) — `.NET` `COR_PROFILER` / `CORECLR_PROFILER` environment hijack audit
- `T1574.013` (`plugins/privilege_escalation/t1574_013_kernel_callback_table_hijack`) — `KernelCallbackTable` / `vDSO` dispatch table protection audit
- `T1055.005` (`plugins/defense_evasion/t1055_005_thread_local_storage_tls`) — PE TLS callback & ELF `.init_array` pointer integrity audit
- `T1055.015` (`plugins/defense_evasion/t1055_015_listplanting_indicator`) — `LVM_SORTITEMS` ListPlanting & SysV IPC queue boundary audit
- `T1027.001` (`plugins/defense_evasion/t1027_001_binary_padding_canary`) — Null-byte binary padding canary + secure wipe
- `T1027.002` (`plugins/defense_evasion/t1027_002_software_packing_indicator`) — `UPX!` packed section header & entropy audit
- `T1027.003` (`plugins/defense_evasion/t1027_003_steganography_canary`) — PNG ancillary `tEXt` chunk steganography canary + wipe
- `T1027.006` (`plugins/defense_evasion/t1027_006_html_smuggling_indicator`) — HTML5 `Blob` + `msSaveOrOpenBlob` smuggling canary + wipe
- `T1027.007` (`plugins/defense_evasion/t1027_007_dynamic_api_resolution`) — ROR13 API export hash & dynamic loader boundary audit
- `T1027.008` (`plugins/defense_evasion/t1027_008_stripped_payloads_indicator`) — Stripped ELF `.symtab`/`.strtab` header audit
- `T1027.009` (`plugins/defense_evasion/t1027_009_embedded_payloads_canary`) — EOF overlay embedded payload canary + wipe
- `T1027.010` (`plugins/defense_evasion/t1027_010_command_obfuscation_token`) — Caret/tick/IFS command token obfuscation normalization audit

### Group 5C: System Binary Proxy Execution & Credential Access Deep Sub-Techniques (20 Probes)
- `T1218.007` (`plugins/defense_evasion/t1218_007_msiexec_proxy_execution`) — `msiexec /q /i` remote URL proxy execution policy audit
- `T1218.008` (`plugins/defense_evasion/t1218_008_odbcconf_proxy_execution`) — `odbcconf /a {REGSVR}` & `/etc/odbcinst.ini` DAC audit
- `T1218.009` (`plugins/defense_evasion/t1218_009_regsvcs_regasm_proxy`) — `.NET` `regsvcs`/`regasm` `/codebase` COM registration audit
- `T1218.012` (`plugins/defense_evasion/t1218_012_verclsid_proxy_execution`) — `verclsid.exe /S /C` COM CLSID instantiation audit
- `T1218.013` (`plugins/defense_evasion/t1218_013_mavinject_proxy_execution`) — `mavinject /INJECTRUNNING` & `yama/ptrace_scope` audit
- `T1218.014` (`plugins/defense_evasion/t1218_014_mmc_console_proxy_execution`) — MMC `.msc` `ActiveXControl` snap-in & Polkit DAC audit
- `T1221` (`plugins/defense_evasion/t1221_template_injection_canary`) — OOXML `TargetMode="External"` remote template canary + wipe
- `T1003.003` (`plugins/credential_access/t1003_003_ntds_dit_access_audit`) — Active Directory `ntds.dit` & Samba LDB store DAC audit
- `T1003.004` (`plugins/credential_access/t1003_004_lsa_secrets_audit`) — `SECURITY\Policy\Secrets` & `/etc/krb5.keytab` DAC audit
- `T1003.005` (`plugins/credential_access/t1003_005_cached_domain_credentials`) — `DCC2/MSCacheV2` & SSSD credential cache DAC audit
- `T1003.006` (`plugins/credential_access/t1003_006_dcsync_dsgetncchanges`) — `IDL_DRSGetNCChanges` extended right GUID & replication ACL audit
- `T1003.007` (`plugins/credential_access/t1003_007_proc_filesystem_memory_audit`) — `/proc/<pid>/maps` & `/proc/<pid>/mem` read boundary audit
- `T1552.002` (`plugins/credential_access/t1552_002_credentials_in_registry`) — Registry `Winlogon\DefaultPassword` & config store DAC audit
- `T1552.005` (`plugins/credential_access/t1552_005_cloud_instance_metadata_token`) — Cloud IMDSv2 `X-aws-ec2-metadata-token` enforcement audit
- `T1552.006` (`plugins/credential_access/t1552_006_gpp_cpassword_audit`) — SYSVOL Group Policy Preferences `cpassword` AES-256 audit
- `T1552.007` (`plugins/credential_access/t1552_007_container_api_credentials`) — Kubernetes serviceaccount token & `/etc/kubernetes` DAC audit
- `T1555.001` (`plugins/credential_access/t1555_001_keychain_credential_audit`) — Keychain `.keychain-db` & GNOME keyring DAC audit
- `T1555.002` (`plugins/credential_access/t1555_002_securityd_memory_audit`) — `securityd` / `gnome-keyring` `fs.suid_dumpable` protection audit
- `T1555.005` (`plugins/credential_access/t1555_005_password_managers_db_audit`) — KeePass `.kdbx` (`0x9AA2D903`) vault file DAC audit
- `T1649` (`plugins/credential_access/t1649_steal_forge_auth_certificates`) — AD CS `ESC1` `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` & PKI private key DAC audit

### Group 5D: Authentication Modification, Cookie Hardening, Reflective Loading & C2 (20 Probes)
- `T1556.001` (`plugins/credential_access/t1556_001_dc_authentication_package`) — LSA `Authentication Packages` & `/etc/pam.d` DAC audit
- `T1556.005` (`plugins/credential_access/t1556_005_reversible_encryption_ad`) — AD `UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED` & `/etc/login.defs` SHA-512/yescrypt audit
- `T1556.006` (`plugins/credential_access/t1556_006_mfa_bypass_indicator`) — PAM MFA (`pam_u2f`/`pam_google_authenticator`) fail-closed enforcement audit
- `T1556.007` (`plugins/credential_access/t1556_007_hybrid_identity_sync_audit`) — Azure AD Connect `MSOL_` sync account & SSSD DAC audit
- `T1556.008` (`plugins/credential_access/t1556_008_network_device_auth_secrets`) — TACACS+/RADIUS shared secret & Cisco Type-7 weak hash audit
- `T1539.001` (`plugins/credential_access/t1539_001_httponly_cookie_flag_bypass`) — `Set-Cookie` `HttpOnly` attribute enforcement audit
- `T1539.002` (`plugins/credential_access/t1539_002_samesite_cookie_enforce_audit`) — `Set-Cookie` `SameSite=Strict/Lax` + `Secure` attribute audit
- `T1557` (`plugins/credential_access/t1557_adversary_in_the_middle_canary`) — IPv4 `ip_forward` sysctl & `/proc/net/arp` duplicate MAC audit
- `T1620` (`plugins/defense_evasion/t1620_reflective_code_loading_indicator`) — Reflective ELF/PE loader header & `memfd_create` policy audit
- `T1622` (`plugins/defense_evasion/t1622_debugger_evasion_isdebuggerpresent`) — `/proc/self/status` `TracerPid` & `IsDebuggerPresent` audit
- `T1656` (`plugins/defense_evasion/t1656_impersonation_canary`) — Effective vs real UID/GID & `CapEff` impersonation boundary audit
- `T1659` (`plugins/initial_access/t1659_content_injection_canary`) — Subresource Integrity (`integrity="sha384-..."`) & `Content-Security-Policy` audit
- `T1647` (`plugins/defense_evasion/t1647_plist_file_modification`) — Apple XML `.plist` `ProgramArguments` canary + wipe
- `T1008` (`plugins/c2/t1008_fallback_channels_canary`) — Multi-transport C2 fallback channel failover state machine audit
- `T1102.001` (`plugins/c2/t1102_001_dead_drop_resolver_canary`) — Dead drop resolver token marker extraction & `/etc/hosts` DAC audit
- `T1102.002` (`plugins/c2/t1102_002_bidirectional_web_service_c2`) — Bidirectional REST API C2 JSON envelope inspection audit
- `T1102.003` (`plugins/c2/t1102_003_one_way_web_service_c2`) — One-way webhook fire-and-forget egress inspection audit
- `T1568.003` (`plugins/c2/t1568_003_dns_calculation_canary`) — RFC 1035 DNS A-record IP arithmetic C2 calculation audit
- `T1583` (`plugins/c2/t1583_acquire_infrastructure_indicator`) — Newly Registered Domain (NRD) & Let's Encrypt staging issuer indicator audit
- `T1584` (`plugins/c2/t1584_compromise_infrastructure_indicator`) — Compromised infrastructure `Via`/`X-Forwarded-For` header anomaly audit

### Group 5E: Resource Development, Data Staging, Email/Network Collection & Boot Persistence (20 Probes)
- `T1585` (`plugins/persistence/t1585_establish_accounts_indicator`) — `/etc/passwd` & `/etc/subuid` account creation boundary audit
- `T1586` (`plugins/credential_access/t1586_compromise_accounts_indicator`) — Credential stuffing velocity & `/etc/security/faillock.conf` lockout audit
- `T1587` (`plugins/defense_evasion/t1587_develop_capabilities_indicator`) — Self-signed code signing certificate & `/etc/ld.so.preload` DAC audit
- `T1588` (`plugins/defense_evasion/t1588_obtain_capabilities_indicator`) — Dual-use offensive capability indicator & `/dev/shm` execution boundary audit
- `T1074.001` (`plugins/collection/t1074_001_local_data_staging_canary`) — Local data staging canary file creation, verification & wipe
- `T1074.002` (`plugins/collection/t1074_002_remote_data_staging_canary`) — Remote SMB/NFS share export staging DAC audit
- `T1114.001` (`plugins/collection/t1114_001_local_email_collection`) — `/var/mail` & `/var/spool/mail` mbox/Maildir DAC audit
- `T1114.002` (`plugins/collection/t1114_002_remote_email_collection`) — IMAP/EWS OAuth2 bearer vs cleartext `LOGIN` command audit
- `T1114.003` (`plugins/collection/t1114_003_email_forwarding_rule_audit`) — `/etc/aliases` & Sieve `redirect :copy` auto-forwarding rule audit
- `T1124.001` (`plugins/discovery/t1124_001_ntp_server_spoofing_indicator`) — RFC 5905 NTPv4 Stratum-0 `KISS` KoD spoofing & `chrony.conf` DAC audit
- `T1205.001` (`plugins/c2/t1205_001_port_knocking_verification`) — TCP SYN port-knocking sequence state machine & `nftables.conf` DAC audit
- `T1205.002` (`plugins/c2/t1205_002_socket_filters_bpf_audit`) — `SO_ATTACH_FILTER` classic BPF magic packet & `unprivileged_bpf_disabled` sysctl audit
- `T1602.001` (`plugins/collection/t1602_001_router_configuration_discovery`) — SNMPv2c default `"public"`/`"private"` community vs SNMPv3 `usmUserTable` audit
- `T1602.002` (`plugins/collection/t1602_002_switch_configuration_discovery`) — TFTP RRQ (`opcode 0x0001`) switch config fetch & `/srv/tftp` DAC audit
- `T1016.001` (`plugins/discovery/t1016_001_internet_connection_discovery`) — `/proc/net/route` default gateway (`00000000`) & captive portal probe audit
- `T1016.002` (`plugins/discovery/t1016_002_wifi_discovery`) — `/proc/net/wireless` & `/etc/NetworkManager/system-connections` 802.11 SSID DAC audit
- `T1037.001` (`plugins/persistence/t1037_001_logon_script_windows`) — Windows `UserInitMprLogonScript` & `/etc/profile.d` logon script DAC audit
- `T1037.002` (`plugins/persistence/t1037_002_logon_script_mac`) — macOS `LoginHook` & `/etc/gdm3/PostLogin` script DAC audit
- `T1037.004` (`plugins/persistence/t1037_004_rc_scripts_linux`) — `/etc/rc.local` & `/etc/init.d` RC script DAC audit
- `T1037.005` (`plugins/persistence/t1037_005_startup_items_linux`) — `/Library/StartupItems` & `/etc/systemd/system-generators` DAC audit
