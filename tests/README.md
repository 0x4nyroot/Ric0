# 🧪 Rric00 (Rico) — Top-Level Test Suites (v3 Architecture)

This directory contains platform-level and multi-tier test suites for the **Evidence-Driven Security Validation Platform (v3)**:

```
tests/
├── e2e/            # Cross-language Physical & Zero-DB E2E validation tests
├── integration/    # Multi-service network and load testing suites
├── security/       # THREAT_MODEL.md attack surface and penetration tests
├── fuzz/           # Wire Protocol v3 frame fuzzers (AFL++ / libFuzzer)
└── test_integration.sh
```

## Running Tests

- **Run all unit & integration tests:**
  ```bash
  make test
  ```

- **Run Zero-DB in-memory E2E test:**
  ```bash
  cd control-plane && go test -v ./tests/e2e/ -run TestDevMode_EndToEndExecution_ZeroDB
  ```

- **Run Live PostgreSQL 5099 E2E test:**
  ```bash
  cd control-plane && go test -v ./tests/e2e/ -run TestPhysicalPostgres_EndToEndLifecycle_Port5099
  ```

- **Run single-command plugin test via CLI:**
  ```bash
  ./bin/rico test run --plugin t1082
  ```

> Note: Legacy v1/v2 C2 tests have been isolated to `legacy/v2/tests/`.
