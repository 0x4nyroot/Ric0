# Ric0 — Top-Level Test Suites

This directory contains platform-level, multi-tier test suites for the **Ric0 Evidence-Driven Security Validation Platform**:

```text
tests/
├── e2e/            # Cross-language live & Zero-DB end-to-end validation suites
├── integration/    # Multi-service network, KPI validator & load testing suites
├── security/       # Threat model attack-surface, Port 5099 & scope violation tests
├── fuzz/           # Wire Protocol v3 binary frame fuzzers (libFuzzer / AFL++)
├── scripts/        # Valgrind threshold gate & helper script unit tests
└── test_integration.sh
```

See [docs/security/THREAT_MODEL.md](../docs/security/THREAT_MODEL.md) and [docs/VERIFICATION_LAB.md](../docs/VERIFICATION_LAB.md) for full security and lab verification details.

## Running Tests

- **Run all Go, C, and Python test suites:**
  ```bash
  make test
  ```

- **Run Go Control Plane tests with race detection:**
  ```bash
  cd control-plane && go test -race ./...
  ```

- **Run C11 Ephemeral Runner tests under strict ASan + UBSan:**
  ```bash
  make -C runner test_asan_strict
  ```

- **Run Zero-DB in-memory E2E test:**
  ```bash
  cd control-plane && go test -v ./tests/e2e/ -run TestDevMode_EndToEndExecution_ZeroDB
  ```

- **Run Live PostgreSQL Port `5099` E2E test:**
  ```bash
  cd control-plane && go test -v ./tests/e2e/ -run TestPhysicalPostgres_EndToEndLifecycle_Port5099
  ```

- **Run Python AI Skills & SDK suites:**
  ```bash
  pytest skills/ plugins/
  ```
