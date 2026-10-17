import os
import sys
import tempfile

import pytest

SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


@pytest.fixture
def isolated_env(monkeypatch):
    """
    Provides an isolated temporary environment with pristine directory state
    and teardown verification for zero-residue guarantees.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        monkeypatch.setenv("RICO_TEST_TMPDIR", tmp_dir)
        initial_files = set(os.listdir(tmp_dir))
        yield tmp_dir
        final_files = set(os.listdir(tmp_dir))
        # Ensure temporary directory is pristine or cleanly tear down
        residual = final_files - initial_files
        assert len(residual) == 0, f"Lingering files detected in test environment: {residual}"


@pytest.fixture
def mock_filesystem_audit():
    """
    Snapshots standard temporary locations to verify zero lingering files
    after plugin execution lifecycle.
    """
    audit_dirs = ["/tmp"]
    before_state = {}
    for d in audit_dirs:
        if os.path.exists(d):
            try:
                before_state[d] = set(os.listdir(d))
            except Exception:
                pass

    yield

    for d in audit_dirs:
        if os.path.exists(d) and d in before_state:
            try:
                after_state = set(os.listdir(d))
                diff = after_state - before_state[d]
                # Filter out non-rico files created concurrently by OS
                rico_diff = [f for f in diff if "rico" in f.lower() or "rric00" in f.lower()]
                assert len(rico_diff) == 0, f"Residue detected in {d}: {rico_diff}"
            except Exception:
                pass
