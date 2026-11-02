"""
Unit tests for Recommender CLI Bridge (train & run).
Adheres strictly to GEMINI.md: Deterministic validation, zero residue, port 5099 compliance.
"""

import json
import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest
from recommender.cli import main


def test_cli_help(capsys):
    with pytest.raises(SystemExit) as exc:
        sys.argv = ["recommender.cli", "--help"]
        main()
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "Rric00 Recommender CLI Bridge" in captured.out


def test_cli_run_linux_web_dmz_json(capsys):
    sys.argv = [
        "recommender.cli",
        "run",
        "--scenario",
        "linux_web_dmz",
        "--approve",
        "--operator",
        "0x4nyroot",
        "--json",
    ]
    exit_code = main()
    assert exit_code == 0

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["scenario_id"] == "linux_web_dmz"
    assert data["verdict"] == "CONFIRMED"
    assert data["recommended_plugin"] == "plugin-mitre-t1059-004-unix-shell"
    assert "execution_intent" in data
    assert data["execution_intent"]["operator_approval"] == "APPROVED"
    assert data["execution_intent"]["approved_by"] == "0x4nyroot"


def test_cli_run_honeypot_json(capsys):
    sys.argv = [
        "recommender.cli",
        "run",
        "--scenario",
        "ambiguous_honeypot",
        "--json",
    ]
    exit_code = main()
    assert exit_code == 0

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["scenario_id"] == "ambiguous_honeypot"
    assert data["verdict"] == "CORRECT_ABSTAIN"
    assert data["recommended_plugin"] == "NONE"
