#!/usr/bin/env bash
# 🛡️ Rric00 Security Operator — Purple-Team Posture Evaluation Script
# Adheres strictly to GEMINI.md: PostgreSQL Port 5099, Fail-Closed Scope, Zero Residue.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
CONTROL_PLANE_DIR="${REPO_ROOT}/control-plane"
PLUGINS_DIR="${REPO_ROOT}/plugins"

echo "======================================================================"
echo "🛡️  Rric00 Security Operator — Automated Purple-Team Posture Evaluation"
echo "======================================================================"
echo "Timestamp: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo "Repository Root: ${REPO_ROOT}"

# 1. Environment and Toolchain Verification
echo ""
echo "[1/4] Verifying Toolchain and Runtimes..."
if ! command -v go >/dev/null 2>&1; then
    echo "[-] Error: Go toolchain not found in PATH." >&2
    exit 1
fi
echo "  [+] Go Version: $(go version)"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[-] Error: python3 runtime not found in PATH." >&2
    exit 1
fi
echo "  [+] Python Version: $(python3 --version)"

# 2. Database Connectivity and Port 5099 Verification
echo ""
echo "[2/4] Verifying Database Connectivity (Mandatory Port 5099)..."
cd "${CONTROL_PLANE_DIR}"

if DB_STATUS=$(go run ./cmd/rico db ping 2>&1); then
    echo "  [+] Database Status: CONNECTED on Port 5099"
    echo "  ${DB_STATUS}" | sed 's/^/    /'
else
    echo "  [!] Warning: Database not reachable on Port 5099 (Offline/Container stopped)."
    echo "  ${DB_STATUS}" | sed 's/^/    /'
fi

# 3. Security Validation Plugin Catalog Check
echo ""
echo "[3/4] Verifying 69-Plugin MITRE ATT&CK Catalog..."
CATALOG_OUTPUT=$(go run ./cmd/rico plugin list 2>&1)
PLUGIN_COUNT=$(echo "${CATALOG_OUTPUT}" | grep -E "^plugin-mitre-" | wc -l || true)
echo "  [+] Discovered Verified Plugins: ${PLUGIN_COUNT}"

if [ "${PLUGIN_COUNT}" -lt 69 ]; then
    echo "[-] Error: Catalog incomplete. Expected at least 69 plugins, found ${PLUGIN_COUNT}." >&2
    exit 1
fi
echo "  [+] 69-Plugin Catalog Integrity: VERIFIED"

# 4. Safe Purple Evaluation Execution (Read-Only Discovery Probe)
echo ""
echo "[4/4] Executing Atomic Validation Check (Discovery Probe)..."
SAMPLE_PLUGIN="t1082_system_info"

echo "  [*] Executing Probe: ${SAMPLE_PLUGIN} (--json mode)"
EXEC_JSON=$(go run ./cmd/rico test run -p "${SAMPLE_PLUGIN}" --json 2>/dev/null || true)

if [ -z "${EXEC_JSON}" ]; then
    echo "[-] Error: Failed to obtain JSON output from test run." >&2
    exit 1
fi

STATUS=$(echo "${EXEC_JSON}" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get("status", "UNKNOWN"))')
CLEANUP_OK=$(echo "${EXEC_JSON}" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get("cleanup_success", False))')
RESIDUE_DETECTED=$(echo "${EXEC_JSON}" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get("system_residue_detected", True))')
DURATION_MS=$(echo "${EXEC_JSON}" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get("duration_ms", 0.0))')

echo "  [+] Result Status: ${STATUS}"
echo "  [+] Execution Duration: ${DURATION_MS} ms"
echo "  [+] Cleanup Success: ${CLEANUP_OK}"
echo "  [+] System Residue Detected: ${RESIDUE_DETECTED}"

if [ "${STATUS}" != "SUCCESS" ]; then
    echo "[-] Error: Probe execution did not return SUCCESS (got ${STATUS})." >&2
    exit 1
fi

if [ "${CLEANUP_OK}" != "True" ]; then
    echo "[-] Error: Cleanup was not reported as successful." >&2
    exit 1
fi

if [ "${RESIDUE_DETECTED}" != "False" ]; then
    echo "[-] Error: System residue was detected! Zero-residue policy violated." >&2
    exit 1
fi

# Honest Degradation Metric Check
python3 -c "
duration = float('${DURATION_MS}')
if duration > 1000.0:
    print('  [!] DEGRADATION ALERT: Execution duration exceeds 1000ms threshold.')
else:
    print('  [+] Latency Metric: Normal (< 1000ms threshold)')
"

echo ""
echo "======================================================================"
echo "✅  Purple-Team Posture Evaluation: PASSED (Zero Residue Confirmed)"
echo "======================================================================"
exit 0
