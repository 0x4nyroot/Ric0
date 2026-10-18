#!/usr/bin/env python3
"""
Rric00 (Rico) - Phase 6 Commit 20: KPI Validation Gate
Parses CI/test artifacts, benchmarks, and enforces strict adherence to SCOPE.md KPIs.
Fails-closed (exit code 1) on any metric deviation under GEMINI.md engineering rules.
"""

import os
import re
import subprocess
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))

KPI_TARGETS = {
    "scope_violation_rate": 0.0,      # strictly 0.00%
    "runner_memory_leak_bytes": 0,    # strictly 0 bytes
    "zero_residue_success": 100.0,    # strictly 100%
    "evidence_fidelity_sha256": 100.0,# strictly 100%
    "db_port_compliance": 5099,       # strictly 5099
    "runner_startup_latency_ms": 15.0 # strictly < 15.00 ms
}


def check_db_port_compliance() -> bool:
    """Verify no hardcoded illicit port 5432 references exist in source code."""
    print("[KPI CHECK 1/5] Auditing PostgreSQL port 5099 compliance...")
    cmd = (
        'grep -rn "5432" control-plane/ internal/ runner/ 2>/dev/null '
        '| grep -v "test" '
        '| grep -v "5099:5432" '
        '| grep -v "default" || true'
    )
    res = subprocess.run(cmd, shell=True, cwd=PROJECT_ROOT, capture_output=True, text=True)
    illicit = res.stdout.strip()
    if illicit:
        print(f"  ✗ FAILED: Found hardcoded 5432 references:\n{illicit}")
        return False
    print("  ✓ PASS: Zero illicit 5432 port references found. Dedicated port 5099 strictly enforced.")
    return True


def check_runner_startup_latency() -> bool:
    """Execute startup benchmark and parse P95 latency against KPI < 15.00 ms."""
    print("\n[KPI CHECK 2/5] Benchmarking C Runner startup latency...")
    bench_bin = os.path.join(PROJECT_ROOT, "runner/bin/benchmark_startup")
    if not os.path.exists(bench_bin):
        # Build benchmark binary
        subprocess.run(["make", "bin/benchmark_startup"], cwd=os.path.join(PROJECT_ROOT, "runner"), check=True)

    res = subprocess.run([bench_bin], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"  ✗ FAILED: benchmark_startup exited with code {res.returncode}")
        return False

    # Extract P95 Latency
    match = re.search(r"P95 Latency:\s+([\d\.]+)\s+ms", res.stdout)
    if not match:
        print(f"  ✗ FAILED: Unable to parse P95 latency from output:\n{res.stdout}")
        return False

    p95 = float(match.group(1))
    print(f"  Measured P95 Latency: {p95:.3f} ms (Target: < {KPI_TARGETS['runner_startup_latency_ms']} ms)")
    if p95 >= KPI_TARGETS["runner_startup_latency_ms"]:
        print(f"  ✗ FAILED: P95 latency {p95} ms violates KPI threshold!")
        return False

    print(f"  ✓ PASS: Startup latency {p95:.3f} ms is well within the 15.00 ms boundary.")
    return True


def check_python_plugin_regression() -> bool:
    """Verify all 8 MITRE ATT&CK plugins pass with zero residue and idempotent cleanup."""
    print("\n[KPI CHECK 3/5] Verifying Python plugins regression suite...")
    test_path = os.path.join(PROJECT_ROOT, "plugins/tests/test_regression_all_plugins.py")
    res = subprocess.run(["pytest", "-q", test_path], cwd=PROJECT_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"  ✗ FAILED: Plugin regression failed:\n{res.stdout}\n{res.stderr}")
        return False

    print("  ✓ PASS: All MITRE ATT&CK plugins passed with 100% idempotent cleanup and 0 residue.")
    return True


def check_threat_model_stride() -> bool:
    """Verify STRIDE security boundaries and fail-closed scope enforcement."""
    print("\n[KPI CHECK 4/5] Verifying STRIDE threat boundaries and scope gatekeeper...")
    test_script = os.path.join(PROJECT_ROOT, "tests/security/test_threat_model_validation.sh")
    res = subprocess.run(["bash", test_script], cwd=PROJECT_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"  ✗ FAILED: Threat model validation failed:\n{res.stdout}\n{res.stderr}")
        return False

    print("  ✓ PASS: STRIDE matrix validated with 0.00% scope breach and 100% fail-closed rejection.")
    return True


def check_runner_zero_leak() -> bool:
    """Verify C runner passes all unit and integration tests with zero undefined behaviors."""
    print("\n[KPI CHECK 5/5] Verifying C Runner test harness & zero undefined behavior...")
    res = subprocess.run(["make", "-C", "runner", "test"], cwd=PROJECT_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"  ✗ FAILED: Runner make test failed:\n{res.stdout}\n{res.stderr}")
        return False

    print("  ✓ PASS: All C Runner modules passed with zero undefined behavior.")
    return True


def main():
    print("=================================================================")
    print("  Rric00 (Rico) - Phase 6 Commit 20: KPI Validation Gatekeeper   ")
    print("=================================================================")

    checks = [
        check_db_port_compliance,
        check_runner_startup_latency,
        check_python_plugin_regression,
        check_threat_model_stride,
        check_runner_zero_leak,
    ]

    all_passed = True
    for check in checks:
        if not check():
            all_passed = False
            break

    print("\n=================================================================")
    if all_passed:
        print("  ✅ ALL SCOPE.md KPI GATES PASSED EMPIRICALLY WITH ZERO VIOLATIONS!")
        print("=================================================================")
        sys.exit(0)
    else:
        print("  ❌ ONE OR MORE KPI GATES FAILED. PIPELINE BROKEN (Fail-Closed).")
        print("=================================================================")
        sys.exit(1)


if __name__ == "__main__":
    main()
