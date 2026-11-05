#!/usr/bin/env bash
# ==============================================================================
# Rric00 Lab Test Common Utilities & Assertions
# Strict compliance with GEMINI.md:
#   - PostgreSQL on Port 5099
#   - Zero Residue & Zero Memory Leaks
#   - Fail-Closed Scope Validation
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_FILE="$REPO_ROOT/deployments/docker/docker-compose.lab.yml"

# Colors for terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${BLUE}[INFO]${NC} $*"
}

log_pass() {
    echo -e "${GREEN}[PASS]${NC} $*"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $*"
}

log_fail() {
    echo -e "${RED}[FAIL]${NC} $*"
}

log_section() {
    echo -e "\n${BOLD}${CYAN}=================================================================${NC}"
    echo -e "${BOLD}${CYAN}  $*${NC}"
    echo -e "${BOLD}${CYAN}=================================================================${NC}"
}

# Container execution helper
lab_exec() {
    local container="$1"
    shift
    docker compose -f "$COMPOSE_FILE" exec -T "$container" "$@"
}

# Ensure lab containers are up and healthy
ensure_lab_running() {
    log_info "Verifying Rric00 Lab environment status..."
    if ! docker compose -f "$COMPOSE_FILE" ps | grep -q "rico_lab_control_plane"; then
        log_info "Starting lab topology via docker compose..."
        docker compose -f "$COMPOSE_FILE" up -d
    fi

    # Wait for Control Plane health
    local max_wait=30
    local count=0
    until docker compose -f "$COMPOSE_FILE" exec -T rico-control-plane curl -s -f http://127.0.0.1:8080/health >/dev/null 2>&1 || [ $count -eq $max_wait ]; do
        sleep 1
        count=$((count + 1))
    done

    if [ $count -eq $max_wait ]; then
        log_fail "Timeout waiting for rico-control-plane health!"
        docker compose -f "$COMPOSE_FILE" logs rico-control-plane
        exit 1
    fi
    log_pass "Lab environment healthy and ready."
}
