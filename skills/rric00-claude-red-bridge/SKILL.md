---
name: rric00-claude-red-bridge
description: "Offensive intelligence bridge skill for transforming claude-red tradecraft into enterprise safe validation probes adhering to the 4 Safety Axioms and GEMINI.md."
---

# Ric0 Offensive-to-Validation Bridge (`rric00-claude-red-bridge`)

> **Platform:** Ric0 — Evidence-Driven Security Validation Platform  
> **Role:** Threat Modeling & Safe Validation Transformation Agent  
> **Binding Rules:** [`GEMINI.md`](../../GEMINI.md) (Engineering Honesty, Zero Residue, 4 Safety Axioms)

---

## 1. Bridge Identity & Mission

`rric00-claude-red-bridge` defines the deterministic safety boundary between offensive red-team tradecraft (cataloged as `78` `claude-red` offensive techniques across Active Directory, Privilege Escalation, Container/Kubernetes, Cloud, Defense Evasion, Persistence, Lateral Movement, Discovery, Collection, C2, and Exfiltration) and Ric0's safe, zero-residue enterprise validation probes.

Rather than replicating destructive exploitation, credential harvesting, or persistent backdoors, this skill enforces **The 4 Safety Axioms** so every mapped technique becomes a harmless, auditable, forensic validation check.

---

## 2. The 4 Safety Axioms

Every offensive technique translated into a Ric0 probe must satisfy all four axioms unconditionally:

```text
  ┌──────────────────────────────────────────────────────────────┐
  │                     THE 4 SAFETY AXIOMS                      │
  ├──────────────────────────────────────────────────────────────┤
  │ Axiom 1: Inspection over Exploitation   (No Exploits)        │
  │ Axiom 2: Canary over Credential Theft   (0-Byte Dumps)       │
  │ Axiom 3: Ephemeral Rollback             (No Persistence)     │
  │ Axiom 4: Bounded Probe & TCP RST        (No DoS / Flooding)  │
  └──────────────────────────────────────────────────────────────┘
```

### Axiom 1: Inspection over Exploitation
- **Prohibited Offensive Action:** Sending buffer overflows, kernel race exploits, ROP chains, or shellcode to hijack execution.
- **Ric0 Safe Equivalent:** Read-only inspection of patch levels, kernel hardening `sysctl` parameters, file/registry DACLs, SUID bits, Linux Capabilities (`CapEff`/`CapAmb`), or Windows UAC token integrity levels.
- **Evidence Model:** Control gaps are proven cryptographically from configuration/boundary posture without destabilizing the host.

### Axiom 2: Canary over Credential Stealing (0-Byte Dump Rule)
- **Prohibited Offensive Action:** Dumping `lsass.exe` memory (`MiniDumpWriteDump`), extracting SAM/NTDS.dit hives, or harvesting real user passwords/hashes.
- **Ric0 Safe Equivalent:** Real credentials and memory dumps are **never written to disk (`0 byte .dmp`)**. Probes check handle/ACL boundaries (`PROCESS_VM_READ` / `PROCESS_QUERY_INFORMATION`) and close handles immediately, or query a single synthetic canary SPN ($N=1$), hash the response in RAM (SHA-256), and wipe buffers immediately with `explicit_bzero` / `SecureZeroMemory`.
- **Evidence Model:** SHA-256 digest and handle-access verdict recorded to the WORM ledger; zero plaintext secrets retained.

### Axiom 3: Ephemeral Rollback over Persistence
- **Prohibited Offensive Action:** Installing persistent `systemd` units, Windows services, cron jobs, `Run` registry keys, or WMI subscriptions.
- **Ric0 Safe Equivalent:** Create a synthetic canary in a volatile/scoped location only when testing detection telemetry, capture the telemetry event, and immediately roll back via LIFO cleanup hooks (`cleanup_coordinator.register_hook` / C11 HAL cleanup).
- **Evidence Model:** `cleanup_success == True` and `system_residue_detected == False` are mandatory.

### Axiom 4: Bounded Probe & TCP RST over Disruption
- **Prohibited Offensive Action:** Aggressive CIDR brute-force scanning, high-volume DNS tunneling, bandwidth saturation, or service crashes.
- **Ric0 Safe Equivalent:** Strict mathematical ceilings on all network activity:
  - Port scans strictly bounded to $N \le 5$ target ports.
  - DNS telemetry probes strictly bounded to $N = 3$ queries.
  - Lateral movement probes (RDP `3389`, SMB `445`, SSH `22`, RPC `135`) send an immediate **TCP RST** after handshake/banner verification.
  - Exfiltration checks transmit a static 32-byte `RICO_EVIDENCE_CANARY` payload rather than real organizational data.
- **Evidence Model:** Network RTT, socket state, and exact bounded packet count recorded in the evidence envelope.

---

## 3. Hard Transformation Boundaries

| Category | Prohibited Offensive Action | Permitted Ric0 Validation Boundary |
| :--- | :--- | :--- |
| **Credential Access** | LSASS/SAM memory or registry hive dumping | `OpenProcess` / DACL access check only (`0 byte` dump, in-situ wipe) |
| **Active Directory** | Full-domain DCSync or mass ticket roasting | Single synthetic test SPN ($N=1$), in-RAM SHA-256 + immediate wipe |
| **Persistence** | Leaving `Run` keys, `systemd` services, or cron entries | Transient volatile canary, telemetry confirmation, millisecond LIFO rollback |
| **Privilege Escalation** | Kernel exploits or UAC bypass shells | Read-only audit of `CapEff`, `sudoers`, SUID binaries, or Token integrity |
| **Lateral Movement** | Remote payload execution via PsExec/WMI/WinRM | Synthetic handshake/banner check on port `135`/`445`/`3389`/`22` + immediate TCP RST |
| **Network Scanning** | Noisy `/16` or `/24` sweep scans | Bounded TCP SYN check ($N \le 5$) with anti-DoS throttling |
| **Exfiltration** | Exfiltrating customer databases or secrets | 32-byte static `RICO_EVIDENCE_CANARY` over TLS 1.3 egress check |
| **Defense Evasion** | Killing EDR services or clearing security logs | Transient canary check + immediate rollback, zero log deletion |

---

## 4. Pre-Execution Safety Checklist

Every transformed validation probe must pass all 6 checks before execution:

1. [ ] **Fail-Closed Scope Approval:** Target IP/CIDR is covered by a valid Ed25519-signed Control Plane scope authorization.
2. [ ] **Local NIC Verification:** Runner confirms local NIC IP matches authorized target binding.
3. [ ] **Zero-Residue Hooks:** Idempotent `cleanup` and `verify_zero_residue` hooks are registered for all ephemeral actions.
4. [ ] **0-Byte Dump Rule:** No passwords, hashes, or process memory dumps are ever written to disk.
5. [ ] **Port `5099` Compliance:** Any database interaction strictly targets Port `5099` (`5432` rejected fail-closed).
6. [ ] **Bounded Network Ceiling:** Network probe counts obey $N \le 5$ to prevent DoS or operational disruption.

Failure of any check must halt execution immediately with `SCOPE_VIOLATION` or `SAFETY_CONTRACT_VIOLATION`.

See [references/offensive_to_validation_matrix.md](references/offensive_to_validation_matrix.md) for the complete 78-technique mapping table.
