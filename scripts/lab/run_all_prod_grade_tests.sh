#!/usr/bin/env bash
# ==============================================================================
# Rric00 (Rico) Master Production-Grade & Performance Test Suite Runner
#
# Orchestrates all 10 rigorous validation test suites:
#   01. REST API Throughput & Latency SLA (QPS & P99)
#   02. Ephemeral Runner Soak & Zero-Leak Endurance Audit
#   03. Forensic Zero-Residue Target System Audit
#   04. Reverse Tunnel & Egress Proxy Mesh
#   05. Network Chaos, TCP RST & Crash Resilience
#   06. Closed-Loop EDR & SIEM Correlation Engine
#   07. Fail-Closed Scope Validation Matrix
#   08. Multi-Target OS Diversity & HAL Validation
#   09. Multi-Hundred-Agent Concurrency, Scale & Port 5099 I/O Benchmark
#   10. Enterprise SSL-Inspection Egress Soak & Multi-Forest AD/Kerberos EDR/MDI Matrix
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

START_LAB=false
STOP_LAB=false

for arg in "$@"; do
    case "$arg" in
        --start-lab)
            START_LAB=true
            ;;
        --stop-lab)
            STOP_LAB=true
            ;;
        --help|-h)
            echo "Usage: $0 [--start-lab] [--stop-lab]"
            echo "  --start-lab   Spin up the Docker Compose lab before testing"
            echo "  --stop-lab    Tear down the Docker Compose lab after testing"
            exit 0
            ;;
    esac
done

if [ "$START_LAB" = true ]; then
    ensure_lab_running
fi

TESTS=(
    "test_01_api_throughput_load.sh:API Throughput & Latency SLA"
    "test_02_runner_soak_endurance.sh:Runner Soak & Zero-Leak Audit"
    "test_03_zero_residue_audit.sh:Forensic Zero-Residue Audit"
    "test_04_reverse_proxy_mesh.sh:Reverse Mesh & Egress Proxy"
    "test_05_network_chaos_rst.sh:Network Chaos & TCP RST"
    "test_06_closed_loop_edr_siem.sh:Closed-Loop EDR/SIEM Engine"
    "test_07_fail_closed_scope_matrix.sh:Fail-Closed Scope Gatekeeper"
    "test_08_multi_target_diversity.sh:Multi-Target OS Diversity & HAL"
    "test_09_concurrency_scale_port5099.sh:Concurrency Scale & Port 5099 I/O"
    "test_10_enterprise_ad_edr_egress_matrix.sh:Enterprise Egress & AD/EDR Matrix"
)

RESULTS=()
START_TOTAL=$(date +%s)

log_section "STARTING RRIC00 PRODUCTION-GRADE VERIFICATION CAMPAIGN (10 SUITES)"

FAILED=0

for item in "${TESTS[@]}"; do
    script_name="${item%%:*}"
    test_title="${item##*:}"
    script_path="$SCRIPT_DIR/$script_name"

    chmod +x "$script_path"
    
    t_start=$(date +%s)
    if bash "$script_path"; then
        t_end=$(date +%s)
        duration=$((t_end - t_start))
        RESULTS+=("PASS|$test_title|${duration}s")
    else
        t_end=$(date +%s)
        duration=$((t_end - t_start))
        RESULTS+=("FAIL|$test_title|${duration}s")
        FAILED=$((FAILED + 1))
    fi
done

END_TOTAL=$(date +%s)
TOTAL_DURATION=$((END_TOTAL - START_TOTAL))

if [ "$STOP_LAB" = true ]; then
    log_info "Stopping lab topology as requested by --stop-lab..."
    docker compose -f "$COMPOSE_FILE" down -v --remove-orphans || true
fi

# Print Summary Table
log_section "PRODUCTION-GRADE TEST SUITE RESULTS SUMMARY"
echo -e "${BOLD}Total Execution Time: ${TOTAL_DURATION} seconds${NC}\n"
printf "%-40s | %-10s | %-10s\n" "Test Suite" "Status" "Duration"
echo "-----------------------------------------+------------+-----------"
for r in "${RESULTS[@]}"; do
    status="$(echo "$r" | cut -d'|' -f1)"
    name="$(echo "$r" | cut -d'|' -f2)"
    dur="$(echo "$r" | cut -d'|' -f3)"
    if [ "$status" == "PASS" ]; then
        printf "%-40s | ${GREEN}%-10s${NC} | %-10s\n" "$name" "$status" "$dur"
    else
        printf "%-40s | ${RED}%-10s${NC} | %-10s\n" "$name" "$status" "$dur"
    fi
done
echo "-----------------------------------------+------------+-----------"

if [ $FAILED -eq 0 ]; then
    echo -e "\n${BOLD}${GREEN}✔ ALL 10 PRODUCTION-GRADE SUITES PASSED EMPIRICALLY (0 ERRORS)${NC}\n"
    exit 0
else
    echo -e "\n${BOLD}${RED}✘ $FAILED OUT OF 10 SUITES FAILED. SEE LOGS ABOVE.${NC}\n"
    exit 1
fi
