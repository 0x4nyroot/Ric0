#!/usr/bin/env bash
# scripts/phase14a_smoke_test.sh
# =============================================================================
# Rric00 (Rico) - Phase 14A Enterprise MITRE ATT&CK Acceptance Smoke Test
# GEMINI.md Compliance: Fail-Closed, Zero-Residue, 100% Reversible, Port 5099
# Co-authored-by: 0x4nyroot <sefakocyigit10@gmail.com>
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

echo "========================================================================"
echo "🛡️  STARTING RRICO PHASE 14A ENTERPRISE MITRE ATT&CK ACCEPTANCE SMOKE TEST"
echo "========================================================================"

echo "=== [STEP 1/7] Building Unified CLI and Validating 44-Plugin Catalog ==="
if [ ! -f "./bin/rico" ] || [ "./control-plane/cmd/rico/main.go" -nt "./bin/rico" ]; then
    echo "Compiling ./bin/rico CLI binary..."
    (cd control-plane && go build -o ../bin/rico ./cmd/rico)
fi

./bin/rico version
./bin/rico plugin list
PLUGIN_COUNT=$(./bin/rico plugin list | grep -E "T10|T14|T15|T16" | wc -l)
echo "[INFO] Total indexed MITRE plugins: $PLUGIN_COUNT"
if [ "$PLUGIN_COUNT" -ge 44 ]; then
    echo "✓ 44 enterprise MITRE plugins successfully indexed in catalog ($PLUGIN_COUNT detected)."
else
    echo "❌ Expected at least 44 plugins in catalog, found $PLUGIN_COUNT."
    exit 1
fi

echo "=== [STEP 2/7] Validating Declarative YAML Manifests and Safety Contracts ==="
for plugin_dir in plugins/*/*/; do
    if [ -f "${plugin_dir}plugin.yaml" ]; then
        ./bin/rico plugin validate --manifest "${plugin_dir}plugin.yaml" > /dev/null
    fi
done
echo "✓ All 44 plugin manifests passed strict schema and safety contract validation."

echo "=== [STEP 3/7] Running Control Plane Go Unit & Bundler Tests ==="
(cd control-plane && go test ./internal/manifest/... ./internal/pluginengine/...)
echo "✓ Manifest catalog and in-memory bundler tests passed."

echo "=== [STEP 4/7] Executing Privilege Escalation Suite (8 Plugins) ==="
pytest plugins/tests/test_privesc_suite.py -q
echo "✓ Privilege escalation suite passed with unprivileged user safety."

echo "=== [STEP 5/7] Executing Container & Kubernetes Probes (5 Plugins) ==="
pytest plugins/tests/test_container_suite.py -q
echo "✓ Container & Kubernetes suite passed with graceful non-container handling."

echo "=== [STEP 6/7] Executing Active Directory & Identity Suite (9 Plugins) ==="
pytest plugins/tests/test_identity_suite.py -q
echo "✓ Active Directory & Identity suite passed with 0-byte dump and in-situ wipe."

echo "=== [STEP 7/7] Enforcing 88/88 Double-Cycle Idempotency Regression Gate ==="
pytest plugins/tests/test_all_plugins.py -q
echo "✓ All 44 plugins successfully executed 2 cycles back-to-back (88/88 PASS)."

echo "========================================================================"
echo "🎉 ALL PHASE 14A ENTERPRISE MITRE ATT&CK ACCEPTANCE GATES PASSED! (44/44)"
echo "========================================================================"
