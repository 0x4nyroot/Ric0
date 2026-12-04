## Summary

<!-- Describe what this pull request changes and why. -->

## Related Issue

<!-- Link any related issue(s): Closes #123 -->

## Type of Change

- [ ] Bug fix (non-breaking fix for an issue)
- [ ] New validation probe / DAG playbook
- [ ] Feature / Control Plane / MCP enhancement
- [ ] Documentation / build / CI update

## Engineering & Safety Checklist (`GEMINI.md`)

- [ ] **Port `5099` Compliance:** Zero hardcoded or configured PostgreSQL `5432` ports.
- [ ] **Fail-Closed Scope:** Out-of-scope, unsigned, expired, or revoked requests fail closed with `SCOPE_VIOLATION`.
- [ ] **Zero-Residue & Cleanup:** Any new/modified C11 probe implements idempotent `cleanup` + `verify_zero_residue`, wipes sensitive buffers (`explicit_bzero` / `SecureZeroMemory`), and installs zero persistence.
- [ ] **HTTP / AppSec Calibration (if applicable):** Supports dynamic `target_path` / `api_prefix` and classifies `HTTP 404` / `429` / `422` fail-closed before vulnerability verdicts.
- [ ] **Engineering Honesty:** No fabricated metrics, weakened tests, or unsubstantiated claims.

## Verification

<!-- List the exact commands and observed results used to verify this change. -->

- [ ] Go Control Plane (`cd control-plane && go test -race ./... && go vet ./...`)
- [ ] C11 Ephemeral Runner (`make -C runner test` / `make -C runner test_asan_strict`)
- [ ] Static Analysis (`golangci-lint`, `cppcheck`, `clang-tidy`)
- [ ] Python SDK / Skills (`pytest skills/ plugins/`, `ruff`, `bandit`)
