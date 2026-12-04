# Contributing to Ric0

Thank you for your interest in contributing to **Ric0** — an Evidence-Driven Security Validation Platform.

All contributions are governed by the engineering honesty, safety, and quality standards defined in [GEMINI.md](GEMINI.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).

---

## Core Contribution Rules

Before opening a pull request, verify that your changes satisfy these non-negotiable invariants:

1. **Engineering Honesty:** Report empirical measurements accurately ($T = N / \text{Rate}$). Never fabricate benchmarks, suppress failures, weaken tests to make them pass, or make unverified "production-grade" / "undetectable" claims.
2. **Mandatory PostgreSQL Port `5099`:** Never configure or hardcode default port `5432` anywhere in code, Docker files, tests, or docs. PostgreSQL must strictly use **Port `5099`**.
3. **Zero-Residue Ephemeral Execution:** C11 probes and runner components must have zero external runtime dependencies, zero memory leaks, explicit memory wiping (`explicit_bzero` / `SecureZeroMemory`), and idempotent cleanup + `verify_zero_residue` hooks. No persistence, rootkit, or destructive exploit code will be accepted.
4. **Fail-Closed Scope & HTTP Calibration:**
   - Out-of-scope, unsigned, expired, or revoked requests must fail closed with `SCOPE_VIOLATION`.
   - HTTP/AppSec probes must resolve routes dynamically via `rico_probe_resolve_http_path` (`target_path` / `api_prefix`), reject CRLF/control characters, and explicitly handle `HTTP 404` (`ENDPOINT_NOT_FOUND_404`), `HTTP 429` (`RATE_LIMITED_429`), and `HTTP 422` (`INVALID_ID_FORMAT_REJECTED_422`) before producing vulnerability verdicts.

---

## Development Environment

- **Go:** `1.23+`
- **C Compiler:** `gcc` or `clang`, `make` (optional: `musl-tools`, `cppcheck`, `clang-tidy`, `valgrind`)
- **Python:** `3.10+` (`pytest`, `ruff`, `bandit`)
- **Docker:** Docker Engine + Compose v2 (optional for PostgreSQL Port `5099` and lab tests)

```bash
# Build all binaries (rico, rico-server, rico-runner, rico-mcp)
make all

# Run the full test suite
make test
```

---

## Required Verification Gates Before Submitting a PR

Run the relevant local checks matching CI workflows (`.github/workflows/`):

### Go Control Plane (`control-plane/`)
```bash
cd control-plane
go test -race ./...
go vet ./...
golangci-lint run --timeout=5m
```

### C11 Ephemeral Runner (`runner/`)
```bash
make -C runner test
make -C runner test_asan_strict
# If cppcheck & clang-tidy are installed:
make -C runner lint
```

### Python SDK & Skills (`plugins/`, `skills/`)
```bash
pytest skills/ plugins/
ruff check plugins/ skills/
bandit -ll -r skills/ plugins/ -c plugins/sdk/python/pyproject.toml
```

---

## Authoring a New Validation Probe

1. Follow the native C11 SDK v4 contract (`plugins/sdk/c/include/rico_probe_v4.h`) and Schema Version `3.1` manifest (`plugin.yaml`).
2. Implement all 5 lifecycle hooks: `pre_check`, `execute`, `gather_evidence`, `cleanup`, and `verify_zero_residue`.
3. Register the probe in the appropriate `runner/src/probe_catalog_*.inc` and Go Control Plane catalog (`control-plane/internal/manifest/`).
4. Add unit/regression tests verifying both expected control outcomes and fail-closed edge cases (`404`/`429`/`422`, zero leaks under ASan/UBSan).

---

## Pull Request Process

1. Fork the repository and create a focused branch (`feat/...`, `fix/...`, `docs/...`).
2. Keep commits concise using Conventional Commits (e.g., `fix(runner): ...`, `feat(mcp): ...`, `docs: ...`).
3. Ensure all CI gates (Go tests & `golangci-lint`, C ASan/UBSan & `cppcheck`/`clang-tidy`, Python `ruff`/`bandit`/`pytest`) pass with zero warnings.
4. Describe what changed, why, and how it was verified in the PR description.
