# Security Policy

## Authorized Use Policy

Ric0 is an **Evidence-Driven Security Validation Platform** designed exclusively for authorized security engineering, purple-team control validation, and defensive posture verification.

- You may **only** run Ric0 against infrastructure, applications, networks, and accounts for which you hold explicit written authorization.
- Ric0 is **not** a Command-and-Control (C2) framework, exploit kit, or persistence tool. Capabilities that install persistent backdoors, rootkits, or destructive payloads are architecturally prohibited.
- Contributors and users are solely responsible for complying with applicable laws and organizational policies.

---

## Supported Versions

During the current architecture transformation and pre-1.0 release phase, security fixes are applied to the primary active development branch:

| Version / Branch | Supported |
| :--- | :---: |
| `main` / latest release | Yes |
| Older snapshots / archived code | No |

---

## Reporting a Vulnerability

If you discover a security vulnerability in Ric0 itself — including scope-engine bypasses, cryptographic weaknesses in Wire Protocol v3, memory safety issues in the C11 Ephemeral Runner, command/header injection, or WORM ledger integrity flaws:

1. **Do not** disclose the issue publicly in GitHub Issues, Discussions, or Pull Requests.
2. Report privately using **GitHub Security Advisories** (*Security → Advisories → Report a vulnerability*) on this repository.
3. Provide as much detail as possible:
   - Affected component, file path, or commit SHA
   - Step-by-step minimal reproduction or proof of concept
   - Expected fail-closed behavior vs. observed behavior
   - Impact assessment

### Response Commitments

- **Acknowledgment:** Within 72 hours of receiving a report.
- **Triage & Assessment:** Within 7 days, including severity classification and remediation timeline.
- **Coordinated Disclosure:** Fixes are developed privately and released with full credit (if desired) once a patched release is available.

---

## Security Architecture Reference

For detailed security invariants, trust boundaries, and STRIDE mitigations (Fail-Closed Scope Gatekeeper, Ed25519 + CRL verification, ChaCha20-Poly1305 AEAD, Zero-Residue memory wiping, and mandatory PostgreSQL Port `5099` isolation), see [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md) and [GEMINI.md](GEMINI.md).
