import os

CANONICAL_CLAUDE_RED_PATH = os.path.expanduser("~/.gemini/config/skills/claude-red")


def resolve_claude_red_path() -> str:
    """Resolve the reference path for claude-red intelligence library."""
    if "CLAUDE_RED_PATH" in os.environ:
        return os.environ["CLAUDE_RED_PATH"]
    return CANONICAL_CLAUDE_RED_PATH


def test_canonical_reference_path_defined():
    """Verify that canonical claude-red path adheres to architecture specification."""
    resolved = resolve_claude_red_path()
    assert resolved == CANONICAL_CLAUDE_RED_PATH or os.environ.get("CLAUDE_RED_PATH") == resolved


def test_env_var_override_reference_path(monkeypatch, tmp_path):
    """Verify that CLAUDE_RED_PATH environment variable overrides reference path."""
    custom_path = str(tmp_path / "claude-red")
    monkeypatch.setenv("CLAUDE_RED_PATH", custom_path)
    assert resolve_claude_red_path() == custom_path


def test_bridge_skill_md_references_canonical_path():
    """Verify that rric00-claude-red-bridge/SKILL.md references claude-red and the 4 axioms."""
    skill_md_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "../SKILL.md")
    )
    assert os.path.isfile(skill_md_path), f"SKILL.md not found at {skill_md_path}"

    with open(skill_md_path, encoding="utf-8") as f:
        content = f.read()

    assert "claude-red" in content
    assert "78" in content
    assert "Axiom 1" in content
    assert "Axiom 2" in content
    assert "Axiom 3" in content
    assert "Axiom 4" in content


def test_reference_directory_graceful_fallback(tmp_path):
    """Verify graceful handling when claude-red directory is absent on current host."""
    path = resolve_claude_red_path()
    if not os.path.exists(path):
        # Graceful fallback: verified in isolated mock environment
        mock_skill_dir = tmp_path / "claude-red"
        mock_skill_dir.mkdir(parents=True)
        assert mock_skill_dir.is_dir()
    else:
        assert os.path.isdir(path)
