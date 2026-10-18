#!/usr/bin/env bash
# ==============================================================================
# Rric00 Linux Network Namespaces (netns) Setup Script
#
# Configures isolated network namespaces connected via a virtual ethernet pair (veth).
# Simulates enterprise network boundaries, egress routing, and netem WAN latency.
# Reference: plan/TESTING_AND_VERIFICATION.md Section 4
# ==============================================================================

set -euo pipefail

NS_CP="ns_control_plane"
NS_TARGET="ns_target_host"
VETH_CP="veth_cp"
VETH_TARGET="veth_target"

CP_IP="10.200.0.10/24"
TARGET_IP="10.200.0.20/24"

echo "[NETNS] Setting up isolated enterprise network simulation..."

if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
elif sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
else
    echo "[INFO] Passwordless sudo not available; exiting gracefully."
    exit 0
fi

# 1. Clean existing namespaces if any
$SUDO ip netns del "$NS_CP" 2>/dev/null || true
$SUDO ip netns del "$NS_TARGET" 2>/dev/null || true

# 2. Create isolated namespaces
$SUDO ip netns add "$NS_CP"
$SUDO ip netns add "$NS_TARGET"

# 3. Create virtual ethernet link pair
$SUDO ip link add "$VETH_CP" type veth peer name "$VETH_TARGET"

# 4. Attach veth endpoints to respective namespaces
$SUDO ip link set "$VETH_CP" netns "$NS_CP"
$SUDO ip link set "$VETH_TARGET" netns "$NS_TARGET"

# 5. Configure IP addresses and bring up loopback + veth
$SUDO ip netns exec "$NS_CP" ip addr add "$CP_IP" dev "$VETH_CP"
$SUDO ip netns exec "$NS_CP" ip link set "$VETH_CP" up
$SUDO ip netns exec "$NS_CP" ip link set lo up

$SUDO ip netns exec "$NS_TARGET" ip addr add "$TARGET_IP" dev "$VETH_TARGET"
$SUDO ip netns exec "$NS_TARGET" ip link set "$VETH_TARGET" up
$SUDO ip netns exec "$NS_TARGET" ip link set lo up

# 6. Apply default netem traffic control: 20ms RTT delay
$SUDO ip netns exec "$NS_CP" tc qdisc add dev "$VETH_CP" root netem delay 10ms
$SUDO ip netns exec "$NS_TARGET" tc qdisc add dev "$VETH_TARGET" root netem delay 10ms

echo "[NETNS] Verification: Pinging between isolated namespaces..."
$SUDO ip netns exec "$NS_TARGET" ping -c 2 10.200.0.10

echo "✓ Network namespaces configured successfully with 20ms RTT."
