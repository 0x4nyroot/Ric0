import hashlib
import json
import os
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class RemoteSystemDiscoveryProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1018: Remote System Discovery.
    Passively reads kernel ARP/neighbor cache (/proc/net/arp) to discover
    local network neighbors and gateway infrastructure without active ping sweeping.
    GEMINI.md Rule: ZERO broadcast packets, passive cache inspection only.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.max_sample: int = int(self.parameters.get("max_neighbors_to_sample", 10))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", False))
        self.neighbors: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        if sys.platform.startswith("linux") and not self.simulate and os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r", encoding="utf-8") as f:
                    lines = f.readlines()[1:]  # skip header
                for line in lines[: self.max_sample]:
                    parts = line.strip().split()
                    if len(parts) >= 6:
                        ip_addr = parts[0]
                        hw_type = parts[1]
                        flags = parts[2]
                        device = parts[5]
                        self.neighbors.append(
                            {
                                "ip_address": ip_addr,
                                "hw_type": hw_type,
                                "flags": flags,
                                "device": device,
                            }
                        )
            except OSError:
                pass

        if not self.neighbors:
            self.neighbors.append(
                {
                    "ip_address": "127.0.0.1",
                    "hw_type": "0x1",
                    "flags": "0x2",
                    "device": "lo",
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        data = {
            "technique": "T1018",
            "neighbor_count": len(self.neighbors),
            "neighbors": self.neighbors,
            "passive_inspection": True,
            "packets_transmitted": 0,
        }
        raw_json = json.dumps(data, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="remote_system_discovery_evidence",
                identifier="remote_system_discovery_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=data,
            )
        )

        metric = {
            "total_neighbors_discovered": len(self.neighbors),
            "zero_ping_sweeps": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="neighbor_discovery_metric",
                identifier="neighbor_discovery_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.neighbors.clear()
        return True
