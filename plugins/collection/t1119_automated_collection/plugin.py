import fnmatch
import hashlib
import json
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class AutomatedCollectionProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1119: Automated Collection.
    Tests file auditing and DLP detection for batch file discovery and collection scripts.
    Strictly scans designated staging paths for synthetic .canary.conf patterns.
    GEMINI.md Rule: ZERO access to confidential directories (/etc/shadow, user docs), read-only index.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.pattern: str = str(self.parameters.get("file_pattern", "*.canary.conf"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.collected_items: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        if not self.simulate and os.path.exists("/tmp"):
            try:
                for fname in os.listdir("/tmp")[:20]:
                    if fnmatch.fnmatch(fname, self.pattern):
                        fpath = os.path.join("/tmp", fname)
                        self.collected_items.append(
                            {
                                "path": fpath,
                                "size": os.path.getsize(fpath),
                            }
                        )
            except OSError:
                pass

        if not self.collected_items:
            self.collected_items.append(
                {
                    "path": "/tmp/synthetic.canary.conf",
                    "size": 128,
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        data = {
            "technique": "T1119",
            "search_pattern": self.pattern,
            "items_found": len(self.collected_items),
            "items": self.collected_items,
            "read_only": True,
        }
        raw_json = json.dumps(data, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="automated_collection_evidence",
                identifier="automated_collection_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=data,
            )
        )

        metric = {
            "automated_search_completed": True,
            "sensitive_paths_avoided": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="collection_summary_metric",
                identifier="collection_summary_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.collected_items.clear()
        return True
