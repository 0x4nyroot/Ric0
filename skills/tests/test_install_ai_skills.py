import os
import subprocess
import pytest

INSTALLER_SCRIPT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../../scripts/install_ai_skills.sh")
)


def test_installer_script_exists_and_executable():
    """Verify install_ai_skills.sh exists and is executable."""
    assert os.path.isfile(INSTALLER_SCRIPT), f"Installer not found: {INSTALLER_SCRIPT}"
    assert os.access(INSTALLER_SCRIPT, os.X_OK), "Installer is not executable"


def test_installer_dry_run():
    """Verify that dry-run mode succeeds with exit code 0 without modifying filesystem."""
    res = subprocess.run([INSTALLER_SCRIPT, "--dry-run"], capture_output=True, text=True)
    assert res.returncode == 0, f"Dry-run failed: {res.stderr}"
    assert "DRY-RUN" in res.stdout
    assert "rric00-security-operator" in res.stdout
    assert "rric00-plugin-developer" in res.stdout
    assert "rric00-claude-red-bridge" in res.stdout


def test_installer_real_symlinking_and_uninstall(tmp_path, monkeypatch):
    """Verify end-to-end symlinking and unlinking in an isolated temporary target."""
    gemini_tmp = tmp_path / "gemini_skills"
    claude_tmp = tmp_path / "claude_skills"
    cursor_tmp = tmp_path / "cursor_skills"

    monkeypatch.setenv("GEMINI_SKILLS_DIR", str(gemini_tmp))
    monkeypatch.setenv("CLAUDE_SKILLS_DIR", str(claude_tmp))
    monkeypatch.setenv("CURSOR_SKILLS_DIR", str(cursor_tmp))

    # 1. Install
    res_install = subprocess.run([INSTALLER_SCRIPT, "--all"], capture_output=True, text=True)
    assert res_install.returncode == 0, f"Install failed: {res_install.stderr}"

    for target in [gemini_tmp, claude_tmp, cursor_tmp]:
        assert target.is_dir()
        for skill in ["rric00-security-operator", "rric00-plugin-developer", "rric00-claude-red-bridge"]:
            link = target / skill
            assert link.is_symlink(), f"Expected symlink at {link}"
            assert (link / "SKILL.md").is_file(), f"Expected SKILL.md inside symlinked skill at {link}"

    # 2. Uninstall
    res_uninstall = subprocess.run([INSTALLER_SCRIPT, "--uninstall"], capture_output=True, text=True)
    assert res_uninstall.returncode == 0, f"Uninstall failed: {res_uninstall.stderr}"

    for target in [gemini_tmp, claude_tmp, cursor_tmp]:
        for skill in ["rric00-security-operator", "rric00-plugin-developer", "rric00-claude-red-bridge"]:
            link = target / skill
            assert not link.exists(), f"Symlink should have been removed: {link}"
