"""
Unit and deterministic integrity tests for local ThreatIntelligenceStore.
Verifies offline CVE, EPSS, and MITRE enrichment without network connectivity.
"""

import json
import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest
from recommender.intel import ThreatIntelligenceStore, DEFAULT_INTEL_DIR


@pytest.fixture
def store():
    return ThreatIntelligenceStore(DEFAULT_INTEL_DIR)


def test_threat_intel_manifest_integrity(store):
    assert os.path.isfile(store.manifest_path)
    assert os.path.isfile(store.nvd_db_path)
    assert os.path.isfile(store.epss_db_path)

    with open(store.manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    assert manifest["schema_version"] == "1.0.0"
    assert manifest["offline_mode_enforced"] is True
    assert "components" in manifest
    assert "nvd_cve" in manifest["components"]
    assert "epss" in manifest["components"]

    # Verify SHA-256 match
    current_nvd_hash = store._file_hash(store.nvd_db_path)
    assert manifest["components"]["nvd_cve"]["sha256"] == current_nvd_hash


def test_query_service_cves(store):
    cves = store.query_service_cves("http")
    assert len(cves) >= 2
    cve_ids = [c.cve_id for c in cves]
    assert "CVE-2021-41773" in cve_ids
    assert all(c.cvss_v3 > 0.0 for c in cves)
    assert all(c.service_name == "http" for c in cves)


def test_epss_score_lookup(store):
    score = store.get_epss_score("CVE-2021-41773")
    assert 0.0 <= score <= 1.0
    assert score >= 0.90  # known high exploitation probability

    # Unindexed CVE returns baseline default
    default_score = store.get_epss_score("CVE-9999-99999")
    assert default_score == 0.05


def test_enrich_environment_aggregation(store):
    res = store.enrich_environment(["http", "smb", "kerberos"])

    assert res.cve_count >= 4
    assert res.max_cvss == 10.0  # SMBGhost / Zerologon
    assert res.max_epss >= 0.90
    assert "CVE-2020-0796" in res.matched_cves or "CVE-2021-41773" in res.matched_cves

    # MITRE techniques derived
    assert "T1190" in res.suggested_mitre_techniques
    assert "T1021.002" in res.suggested_mitre_techniques
    assert "T1558.003" in res.suggested_mitre_techniques


def test_enrich_environment_empty_or_unknown_service(store):
    res = store.enrich_environment(["unknown_custom_service_xyz"])
    assert res.cve_count == 0
    assert res.max_cvss == 0.0
    assert res.max_epss == 0.0
    assert res.suggested_mitre_techniques == []


if __name__ == "__main__":
    pytest.main(["-v", __file__])
