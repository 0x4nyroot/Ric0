#!/usr/bin/env bash
# ==============================================================================
# Rric00 Linux Network Namespaces Teardown Script
# ==============================================================================

set -euo pipefail

NS_CP="ns_control_plane"
NS_TARGET="ns_target_host"

if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
elif sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
else
    SUDO=""
fi

echo "[NETNS] Cleaning up isolated namespaces and virtual interfaces..."
$SUDO ip netns del "$NS_CP" 2>/dev/null || true
$SUDO ip netns del "$NS_TARGET" 2>/dev/null || true
echo "✓ Network namespaces removed."
