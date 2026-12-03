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
export PATH="$HOME/.local/bin:/usr/local/go/bin:$PATH"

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

EPHEMERAL_PG5099_DIR=""
EPHEMERAL_PG5099_BIN=""

# Ensure PostgreSQL is running on strict Port 5099 (prefers active Rico lab PG 5099, else host/ephemeral)
ensure_postgres_5099() {
    if command -v docker >/dev/null 2>&1; then
        local lab_pg_ip=""
        lab_pg_ip="$(docker inspect -f '{{if .State.Running}}{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}{{end}}' rico_lab_postgres_5099 2>/dev/null || true)"
        if [ -n "$lab_pg_ip" ] && (echo > "/dev/tcp/$lab_pg_ip/5099") >/dev/null 2>&1; then
            docker exec rico_lab_postgres_5099 psql -U rric00_admin -d rric00_evidence_db -p 5099 -tAc "SELECT 1 FROM pg_database WHERE datname='rric00_test_db'" 2>/dev/null | grep -q 1 || \
                docker exec rico_lab_postgres_5099 createdb -U rric00_admin -p 5099 rric00_test_db >/dev/null 2>&1 || true
            log_info "Detected active Rico Lab PostgreSQL instance on ${lab_pg_ip}:5099."
            export RICO_LIVE_PG_5099=1
            export RICO_DB_HOST="$lab_pg_ip"
            export RICO_DB_PORT=5099
            export RICO_DB_USER="rric00_admin"
            export RICO_DB_PASSWORD="rric00_secure_pass"
            export RICO_DB_NAME="rric00_test_db"
            export RICO_DB_SSLMODE="disable"
            return 0
        fi
    fi

    if (echo > /dev/tcp/127.0.0.1/5099) >/dev/null 2>&1; then
        log_info "Detected active PostgreSQL instance on 127.0.0.1:5099."
        export RICO_LIVE_PG_5099=1
        export RICO_DB_HOST="${RICO_DB_HOST:-127.0.0.1}"
        export RICO_DB_PORT=5099
        export RICO_DB_USER="${RICO_DB_USER:-rric00_admin}"
        export RICO_DB_PASSWORD="${RICO_DB_PASSWORD:-rric00_test_secret_5099}"
        export RICO_DB_NAME="${RICO_DB_NAME:-rric00_test_db}"
        return 0
    fi

    for candidate in /usr/lib/postgresql/16/bin /usr/lib/postgresql/15/bin /usr/lib/postgresql/14/bin; do
        if [ -x "$candidate/initdb" ] && [ -x "$candidate/pg_ctl" ]; then
            EPHEMERAL_PG5099_BIN="$candidate"
            break
        fi
    done

    if [ -z "$EPHEMERAL_PG5099_BIN" ] && command -v initdb >/dev/null 2>&1; then
        EPHEMERAL_PG5099_BIN="$(dirname "$(command -v initdb)")"
    fi

    if [ -z "$EPHEMERAL_PG5099_BIN" ]; then
        log_warn "PostgreSQL binaries not found and 127.0.0.1:5099 is not listening."
        return 1
    fi

    EPHEMERAL_PG5099_DIR="$(mktemp -d /tmp/rico_pg5099_XXXXXX)"
    log_info "Starting ephemeral PostgreSQL cluster on 127.0.0.1:5099 ($EPHEMERAL_PG5099_DIR)..."
    "$EPHEMERAL_PG5099_BIN/initdb" -D "$EPHEMERAL_PG5099_DIR/data" -U rric00_admin --auth=trust --no-instructions >/dev/null 2>&1
    "$EPHEMERAL_PG5099_BIN/pg_ctl" -D "$EPHEMERAL_PG5099_DIR/data" -l "$EPHEMERAL_PG5099_DIR/pg5099.log" \
        -o "-p 5099 -h 127.0.0.1 -k $EPHEMERAL_PG5099_DIR -c max_connections=200 -c shared_buffers=128MB -c fsync=on -c synchronous_commit=on" start >/dev/null
    "$EPHEMERAL_PG5099_BIN/createdb" -h 127.0.0.1 -p 5099 -U rric00_admin rric00_test_db
    "$EPHEMERAL_PG5099_BIN/createdb" -h 127.0.0.1 -p 5099 -U rric00_admin rric00_evidence_db
    "$EPHEMERAL_PG5099_BIN/createdb" -h 127.0.0.1 -p 5099 -U rric00_admin rico_control_plane

    export RICO_LIVE_PG_5099=1
    export RICO_DB_HOST="127.0.0.1"
    export RICO_DB_PORT=5099
    export RICO_DB_USER="rric00_admin"
    export RICO_DB_PASSWORD=""
    export RICO_DB_NAME="rric00_test_db"
    log_pass "Ephemeral PostgreSQL 16 cluster active on 127.0.0.1:5099 (user=rric00_admin, db=rric00_test_db)."
}

stop_ephemeral_postgres_5099() {
    if [ -n "${EPHEMERAL_PG5099_DIR:-}" ] && [ -d "$EPHEMERAL_PG5099_DIR" ]; then
        log_info "Stopping ephemeral PostgreSQL cluster on Port 5099 and wiping temp PGDATA..."
        if [ -n "${EPHEMERAL_PG5099_BIN:-}" ] && [ -d "$EPHEMERAL_PG5099_DIR/data" ]; then
            "$EPHEMERAL_PG5099_BIN/pg_ctl" -D "$EPHEMERAL_PG5099_DIR/data" -m immediate stop >/dev/null 2>&1 || true
        fi
        rm -rf "$EPHEMERAL_PG5099_DIR"
        EPHEMERAL_PG5099_DIR=""
    fi
}
