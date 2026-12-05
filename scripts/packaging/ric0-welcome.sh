#!/usr/bin/env bash
set -euo pipefail

printf '\n'
printf '===================================================================\n'
printf '  Ric0 — Evidence-Driven Security Validation Platform\n'
printf '===================================================================\n'
printf '\n'

if command -v rico >/dev/null 2>&1; then
    rico version || true
    printf '\n'
    printf 'Quick commands:\n'
    printf '  rico doctor --skip-db     Verify installation and catalog\n'
    printf '  rico plugin list          List available validation probes\n'
    printf '  rico mcp serve            Start Native Go MCP server (stdio)\n'
    printf '  rico --help               Show all commands and modes\n'
    printf '\n'
    rico doctor --skip-db || true
else
    printf 'Error: rico binary not found in PATH.\n'
fi

printf '\n'
exec "${SHELL:-/bin/bash}"
