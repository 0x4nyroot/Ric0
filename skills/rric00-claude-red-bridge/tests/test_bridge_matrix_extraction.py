import os
import re
import pytest

MATRIX_PATH = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "../references/offensive_to_validation_matrix.md",
    )
)


def parse_matrix():
    """Parse the 78-skill Markdown table from offensive_to_validation_matrix.md."""
    assert os.path.isfile(MATRIX_PATH), f"Matrix file not found at {MATRIX_PATH}"

    with open(MATRIX_PATH, "r", encoding="utf-8") as f:
        lines = f.readlines()

    entries = []
    # Match markdown table row: | # | Skill | Category | MITRE ID | Offensive | Safe Probe | Axiom | Residue Guarantee |
    row_pattern = re.compile(
        r"^\|\s*(?:\*\*)?(\d+)(?:\*\*)?\s*\|\s*`([^`]+)`\s*\|\s*([^|]+)\s*\|\s*([^|]+)\s*\|\s*([^|]+)\s*\|\s*([^|]+)\s*\|\s*([^|]+)\s*\|\s*([^|]+)\s*\|"
    )

    for line in lines:
        match = row_pattern.match(line.strip())
        if match:
            entries.append(
                {
                    "index": int(match.group(1)),
                    "skill": match.group(2).strip(),
                    "category": match.group(3).strip(),
                    "mitre_id": match.group(4).strip(),
                    "offensive_action": match.group(5).strip(),
                    "safe_probe": match.group(6).strip(),
                    "axiom": match.group(7).strip(),
                    "residue_guarantee": match.group(8).strip(),
                }
            )

    return entries


def test_matrix_total_skills_count():
    """Verify that exactly 78 offensive techniques are documented and mapped."""
    entries = parse_matrix()
    assert len(entries) == 78, f"Expected 78 mapped skills, found {len(entries)}"

    # Indices must be sequential from 1 to 78
    indices = [e["index"] for e in entries]
    assert indices == list(range(1, 79))


def test_matrix_active_directory_skills_coverage():
    """Verify that Active Directory category has comprehensive coverage (>= 15 skills)."""
    entries = parse_matrix()
    ad_entries = [e for e in entries if e["category"] == "Active Directory"]
    assert len(ad_entries) >= 15, f"Expected at least 15 AD skills, got {len(ad_entries)}"

    ad_skills = [e["skill"] for e in ad_entries]
    expected_ad = [
        "ad-kerberoasting",
        "ad-asreproast",
        "ad-dcsync",
        "ad-golden-ticket",
        "ad-silver-ticket",
        "ad-skeleton-key",
        "ad-unconstrained-delegation",
        "ad-constrained-delegation",
        "ad-domain-recon",
        "ad-group-recon",
        "ad-llmnr-poisoning",
        "ad-gpo-abuse",
        "ad-sam-dump",
        "ad-shadow-credentials",
        "ad-bloodhound-collect",
    ]
    for expected in expected_ad:
        assert expected in ad_skills, f"Missing AD skill mapping: {expected}"

    # Verify zero password dumps and safe residue guarantees for AD techniques
    safe_residue_keywords = [
        "0 byte", "read-only", "volatile", "never written", "zero",
        "no hashes", "no tickets", "unchanged", "no memory"
    ]
    for e in ad_entries:
        assert any(
            keyword in e["residue_guarantee"].lower()
            for keyword in safe_residue_keywords
        ), f"Residue guarantee missing for AD technique {e['skill']}: {e['residue_guarantee']}"


def test_matrix_container_and_k8s_coverage():
    """Verify that Container & Kubernetes category has comprehensive coverage (>= 8 skills)."""
    entries = parse_matrix()
    k8s_entries = [e for e in entries if "Container" in e["category"]]
    assert len(k8s_entries) >= 8, f"Expected at least 8 Container skills, got {len(k8s_entries)}"

    k8s_skills = [e["skill"] for e in k8s_entries]
    expected_k8s = [
        "k8s-kubelet-api-exploit",
        "k8s-sa-token-theft",
        "k8s-container-exec",
        "k8s-privileged-pod",
        "k8s-hostpath-mount",
        "k8s-rbac-cluster-admin",
        "k8s-etcd-dump",
        "k8s-daemonset-persistence",
    ]
    for expected in expected_k8s:
        assert expected in k8s_skills, f"Missing K8s skill mapping: {expected}"


def test_matrix_privesc_and_cloud_coverage():
    """Verify Privilege Escalation and Cloud coverage."""
    entries = parse_matrix()
    privesc_entries = [e for e in entries if e["category"] == "Privilege Escalation"]
    cloud_entries = [e for e in entries if e["category"] == "Cloud Infrastructure"]

    assert len(privesc_entries) >= 12, f"Expected >= 12 PrivEsc skills, got {len(privesc_entries)}"
    assert len(cloud_entries) >= 8, f"Expected >= 8 Cloud skills, got {len(cloud_entries)}"


def test_matrix_valid_mitre_ids_and_axioms():
    """Verify all entries have valid MITRE ATT&CK IDs and valid axiom references."""
    entries = parse_matrix()
    mitre_pattern = re.compile(r"^T\d{4}(\.\d{3})?$")

    for e in entries:
        assert mitre_pattern.match(e["mitre_id"]), f"Invalid MITRE ID: {e['mitre_id']} in {e['skill']}"
        # Axiom must reference 1, 2, 3, or 4
        axioms = [a.strip() for a in e["axiom"].split(",")]
        assert all(a in ["1", "2", "3", "4"] for a in axioms), f"Invalid axiom {e['axiom']} in {e['skill']}"
