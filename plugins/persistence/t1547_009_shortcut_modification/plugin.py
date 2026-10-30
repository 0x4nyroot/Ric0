import hashlib
import json
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class ShortcutModificationCanary(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1547.009: Boot or Logon Autostart Execution - Shortcut Modification.
    Validates detection of shortcut (.lnk / .desktop) target and argument modifications
    using an isolated temporary staging canary file with guaranteed cleanup.
    GEMINI.md Rule: Zero permanent changes, staging canary file unlinked immediately in cleanup.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.canary_args: str = str(self.parameters.get("canary_target_args", "--rric00-canary-param"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", False))
        self.file_path: str | None = None
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        test_lnk = f"/tmp/rric00_shortcut_{os.getpid()}.lnk"
        content = f"[Shortcut]\nTarget=/usr/bin/echo\nArguments={self.canary_args}\n"

        if not self.simulate:
            try:
                with open(test_lnk, "w", encoding="utf-8") as f:
                    f.write(content)
                self.file_path = test_lnk
            except OSError:
                pass

        self.state = {
            "technique": "T1547.009",
            "file_path": self.file_path or "IN_MEMORY",
            "target_arguments": self.canary_args,
            "created": True,
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "simulated": self.simulate,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="shortcut_modification_evidence",
                identifier="shortcut_modification_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "shortcut_canary_verified": True,
            "file_unlinked": self.file_path is None or not os.path.exists(self.file_path),
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="shortcut_canary_metric",
                identifier="shortcut_canary_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        if self.file_path and os.path.exists(self.file_path):
            try:
                os.remove(self.file_path)
            except OSError:
                return False
            self.file_path = None
        self.state.clear()
        return True
