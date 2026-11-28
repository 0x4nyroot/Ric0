#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 10: Enterprise SSL-Inspection Proxy, Multi-Master
# NAT Soak, Windows HAL & Active Directory / Kerberos + Defender for Identity Matrix
#
# Validates:
#   - Enterprise SSL-Inspection Proxy (TLS-Bump X.509 re-signing, L7 DPI, MITM tamper fail-closed)
#   - Strict Egress Firewall (port whitelist, DPI, conntrack idle reaper & chaos drop recovery)
#   - Multi-Master (Primary/Secondary failover) & Multi-Worker NAT soak (24 workers, 96 runs)
#   - Windows HAL (runner/src/hal/windows/*.c) Job Objects, Unicode envp, Winsock2, ASan/UBSan
#   - Multi-Forest Active Directory & Kerberos Pure C Probes (T1558.001..004, T1003.006,
#     T1482, T1087.002, T1069.002, T1550.002..003) correlated across Microsoft Defender for
#     Identity (MDI), Defender for Endpoint (MDE), and CrowdStrike Falcon XDR
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

export PATH="$HOME/.local/bin:/usr/local/go/bin:$PATH"

log_section "PROD-GRADE TEST 10: ENTERPRISE EGRESS SOAK & MULTI-OS AD/KERBEROS EDR/MDI MATRIX"

log_info "1. Running Windows HAL unit + ASan/UBSan verification (runner/src/hal/windows/*.c)..."
cd "$REPO_ROOT/runner"
make bin/rico-runner bin/test_hal_windows_mock bin/asan_test_hal_windows_mock >/dev/null
./bin/test_hal_windows_mock
./bin/asan_test_hal_windows_mock

log_info "2. Running Enterprise SSL-Inspection Proxy (TLS-Bump) & Strict Egress Firewall tests (-race)..."
cd "$REPO_ROOT/control-plane"
go test -v -race -run "TestEnterpriseEgress" ./pkg/protocol/ -count=1

log_info "3. Running Multi-Master Failover + 3-Slave + 24-NAT-Worker Enterprise Egress Soak test (-race)..."
go test -v -race -run "TestCluster_EnterpriseSSLInspectionProxy_EgressFirewall_NAT_MultiMasterSoak" ./internal/cluster/ -count=1

log_info "4. Running Multi-Forest Active Directory & Kerberos C Probes + Defender for Identity / EDR / XDR Matrix (-race)..."
go test -v -race -run "TestMultiOS_WindowsHAL_And_ActiveDirectoryKerberos_EDR_DefenderForIdentity_Matrix" ./internal/detection/ -count=1

log_pass "Enterprise SSL-Inspection Egress Soak, Windows HAL, and Active Directory / Kerberos + MDI/EDR Matrix passed!"
