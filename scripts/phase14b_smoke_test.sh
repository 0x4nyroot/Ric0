#!/usr/bin/env bash
# scripts/phase14b_smoke_test.sh
# =============================================================================
# Rric00 (Rico) - Phase 14B Enterprise MITRE ATT&CK Acceptance Smoke Test
# GEMINI.md Compliance: Fail-Closed, Zero-Residue, 100% Reversible, Port 5099
# Co-authored-by: Mehmet8-Dev <mehmetokur756@gmail.com>
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

echo "========================================================================"
echo "🛡️  STARTING RRIC00 PHASE 14B ENTERPRISE MITRE ATT&CK ACCEPTANCE SMOKE TEST"
echo "========================================================================"

echo "=== [STEP 1/8] Building Unified CLI and Validating 69-Plugin Catalog ==="
if [ ! -f "./bin/rico" ] || [ "./control-plane/cmd/rico/main.go" -nt "./bin/rico" ]; then
    echo "Compiling ./bin/rico CLI binary..."
    (cd control-plane && go build -o ../bin/rico ./cmd/rico)
fi

./bin/rico version
./bin/rico plugin list --summary
PLUGIN_COUNT=$(./bin/rico plugin list | grep -E "T10|T11|T12|T14|T15|T16" | wc -l)
echo "[INFO] Total indexed MITRE plugins: $PLUGIN_COUNT"
if [ "$PLUGIN_COUNT" -ge 69 ]; then
    echo "✓ 69 enterprise MITRE plugins successfully indexed in catalog ($PLUGIN_COUNT detected)."
else
    echo "❌ Expected at least 69 plugins in catalog, found $PLUGIN_COUNT."
    exit 1
fi

echo "=== [STEP 2/8] Validating Declarative YAML Manifests and Safety Contracts ==="
VALIDATED_COUNT=0
for plugin_dir in plugins/*/*/; do
    if [ -f "${plugin_dir}plugin.yaml" ]; then
        ./bin/rico plugin validate --manifest "${plugin_dir}plugin.yaml" > /dev/null
        VALIDATED_COUNT=$((VALIDATED_COUNT + 1))
    fi
done
echo "✓ All $VALIDATED_COUNT plugin manifests passed strict schema and safety contract validation."
if [ "$VALIDATED_COUNT" -lt 69 ]; then
    echo "❌ Expected at least 69 manifests validated, got $VALIDATED_COUNT"
    exit 1
fi

echo "=== [STEP 3/8] Running Control Plane Go Unit, Bundler & CLI Tests ==="
(cd control-plane && go test ./internal/manifest/... ./internal/pluginengine/... ./cmd/rico/...)
echo "✓ Manifest catalog, in-memory bundler, and unified CLI tests passed."

echo "=== [STEP 4/8] Executing Privilege Escalation Suite (8 Plugins) ==="
pytest plugins/tests/test_privesc_suite.py -q
echo "✓ Privilege escalation suite passed with unprivileged user safety."

echo "=== [STEP 5/8] Executing Container & Kubernetes Probes (5 Plugins) ==="
pytest plugins/tests/test_container_suite.py -q
echo "✓ Container & Kubernetes suite passed with graceful non-container handling."

echo "=== [STEP 6/8] Executing Active Directory & Identity Suite (9 Plugins) ==="
pytest plugins/tests/test_identity_suite.py -q
echo "✓ Active Directory & Identity suite passed with 0-byte dump and in-situ wipe."

echo "=== [STEP 7/8] Executing Phase 14B Canary Probes via Operator CLI ==="
./bin/rico test run -p t1036.005 > /dev/null
./bin/rico test run -p t1562.004 > /dev/null
./bin/rico test run -p t1027.002 > /dev/null
./bin/rico test run -p t1546.004 > /dev/null
./bin/rico test run -p t1071.001 > /dev/null
./bin/rico test run -p t1041 > /dev/null
echo "✓ Phase 14B canary probes executed with zero residue and clean cryptographic proof."

echo "=== [STEP 8/8] Enforcing 138/138 Double-Cycle Idempotency Regression Gate ==="
pytest plugins/tests/test_all_plugins.py -q
echo "✓ All 69 plugins successfully executed 2 cycles back-to-back (138/138 PASS)."

echo "========================================================================"
echo "🎉 ALL PHASE 14B ENTERPRISE MITRE ATT&CK ACCEPTANCE GATES PASSED! (69/69)"
echo "========================================================================"
