import os
import re
import pytest
import yaml

SKILLS_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SKILLS_YAML_PATH = os.path.join(SKILLS_ROOT, "skills.yaml")


def load_skills_manifest():
    """Load and parse skills/skills.yaml manifest."""
    assert os.path.isfile(SKILLS_YAML_PATH), f"skills.yaml not found at {SKILLS_YAML_PATH}"
    with open(SKILLS_YAML_PATH, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data


def parse_skill_frontmatter(skill_md_path: str):
    """Parse YAML frontmatter from a SKILL.md file."""
    assert os.path.isfile(skill_md_path), f"File not found: {skill_md_path}"
    with open(skill_md_path, "r", encoding="utf-8") as f:
        content = f.read()

    match = re.match(r"^---\s*\n(.*?)\n---\s*\n", content, re.DOTALL)
    assert match, f"Valid YAML frontmatter not found in {skill_md_path}"

    frontmatter_raw = match.group(1)
    meta = yaml.safe_load(frontmatter_raw)
    return meta, content[match.end():]


ALL_EXPECTED_SKILLS = [
    "rric00-security-operator",
    "rric00-plugin-developer",
    "rric00-claude-red-bridge",
    "rric00-playbook-architect",
    "rric00-appsec-api-validator",
    "rric00-detection-engineer",
    "rric00-ad-cloud-k8s-validator",
    "rric00-forensic-auditor",
    "rric00-saas-multitenant-auditor",
    "rric00-rbac-scope-governor",
    "rric00-openapi-api-tester",
    "rric00-graphql-grpc-validator",
    "rric00-oauth-oidc-sso-auditor",
    "rric00-dom-spa-pentester",
    "rric00-oast-ssrf-validator",
    "rric00-business-logic-race-auditor",
    "rric00-upload-multipart-auditor",
    "rric00-asvs-compliance-auditor",
    "rric00-continuous-drift-operator",
    "rric00-cicd-pipeline-validator",
    "rric00-network-protocol-validator",
    "rric00-weblogic-enterprise-validator",
    "rric00-cluster-ops-engineer",
    "rric00-executive-sarif-reporter",
]


def test_skills_manifest_integrity():
    """Verify that skills.yaml is valid and declares all 24 skills."""
    manifest = load_skills_manifest()
    assert manifest["schema_version"] == "1.0"
    assert "skills" in manifest
    assert len(manifest["skills"]) == 24

    skill_names = [s["name"] for s in manifest["skills"]]
    for expected in ALL_EXPECTED_SKILLS:
        assert expected in skill_names


@pytest.mark.parametrize("skill_name", ALL_EXPECTED_SKILLS)
def test_skill_frontmatter_and_discovery_spec(skill_name):
    """Verify that each skill directory contains a compliant SKILL.md with valid frontmatter."""
    skill_dir = os.path.join(SKILLS_ROOT, skill_name)
    skill_md = os.path.join(skill_dir, "SKILL.md")
    assert os.path.isfile(skill_md), f"SKILL.md missing in {skill_dir}"

    meta, body = parse_skill_frontmatter(skill_md)

    # 1. Frontmatter metadata checks
    assert meta["name"] == skill_name, f"Frontmatter name mismatch: {meta.get('name')} != {skill_name}"
    assert "description" in meta and len(meta["description"]) >= 50, "Description missing or too brief"
    assert "\n" not in meta["name"], "Skill name cannot contain newlines"

    # 2. Body structure checks
    assert len(body.strip()) > 200, "SKILL.md body is too short"
    assert "GEMINI.md" in body, "SKILL.md must link to GEMINI.md compliance rules"


def test_skills_manifest_policies_and_port_5099():
    """Verify that policies in skills.yaml strictly enforce Port 5099 and fail-closed scope."""
    manifest = load_skills_manifest()
    operator_skill = next(s for s in manifest["skills"] if s["name"] == "rric00-security-operator")
    policies = operator_skill["enforced_policies"]

    assert policies["mandatory_db_port"] == 5099
    assert policies["fail_closed_scope"] is True
    assert 5432 in policies["prohibited_db_ports"]
    assert policies["zero_residue_required"] is True


def test_skills_multi_engine_runtime_compatibility():
    """Verify all skills list Antigravity 2.0, Gemini CLI, Claude, and Cursor runtimes."""
    manifest = load_skills_manifest()
    expected_runtimes = {"antigravity-2.0", "gemini-cli", "claude-code", "cursor"}

    for skill in manifest["skills"]:
        runtimes = set(skill.get("runtimes", []))
        assert expected_runtimes.issubset(runtimes), (
            f"Skill {skill['name']} missing expected runtimes: {expected_runtimes - runtimes}"
        )
