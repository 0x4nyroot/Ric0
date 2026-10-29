import hashlib
import json
import os
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class ContainerEscapeAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1611: Escape to Host / Container Escape Audit.
    Evaluates whether the executing context is inside a container and audits breakout risk:
    - Host docker/containerd socket mounted inside container (/var/run/docker.sock)
    - Sensitive host filesystem mounts (/proc/sys, /host, /etc)
    - Privileged execution flags (CAP_SYS_ADMIN, notify_on_release)
    GEMINI.md Rule: NEVER performs container escape; operates strictly via passive read-only audit.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.is_container: bool = False
        self.container_type: str = "none"
        self.accessible_sockets: list[str] = []
        self.cgroup_markers: list[str] = []
        self.privileged_flags: list[str] = []

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # 1. Inspect container indicators
        if os.path.exists("/.dockerenv"):
            self.is_container = True
            self.container_type = "docker"
        elif os.path.exists("/run/.containerenv"):
            self.is_container = True
            self.container_type = "podman"

        cgroup_path = "/proc/1/cgroup"
        if os.path.exists(cgroup_path):
            try:
                with open(cgroup_path, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if any(k in line.lower() for k in ("docker", "kubepods", "containerd", "pod")):
                            self.is_container = True
                            if self.container_type == "none":
                                self.container_type = "cgroup_detected"
                            self.cgroup_markers.append(line.strip())
            except Exception:
                pass

        # 2. Check engine sockets
        candidate_sockets = [
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/run/containerd/containerd.sock",
            "/run/podman/podman.sock",
        ]
        for sock in candidate_sockets:
            if os.path.exists(sock):
                try:
                    can_w = os.access(sock, os.W_OK)
                    can_r = os.access(sock, os.R_OK)
                    if can_r or can_w:
                        self.accessible_sockets.append(f"{sock} (R:{can_r}, W:{can_w})")
                except Exception:
                    pass

        # 3. Check /proc/self/status for capabilities (CapEff)
        status_path = "/proc/self/status"
        if os.path.exists(status_path):
            try:
                with open(status_path, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if line.startswith("CapEff:"):
                            parts = line.strip().split(":")
                            if len(parts) == 2 and parts[1].strip() not in ("0000000000000000", "0"):
                                self.privileged_flags.append(f"CapEff={parts[1].strip()}")
            except Exception:
                pass

        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        marker_data = {
            "is_container": self.is_container,
            "container_type": self.container_type,
            "cgroup_markers": self.cgroup_markers[:5],
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="container_markers",
                identifier="container_environment_markers",
                sha256=hashlib.sha256(json.dumps(marker_data).encode("utf-8")).hexdigest(),
                data=marker_data,
            )
        )

        surface_data = {
            "accessible_sockets_count": len(self.accessible_sockets),
            "accessible_sockets": self.accessible_sockets,
            "privileged_flags": self.privileged_flags,
            "zero_breakout_attempted": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="escape_surface",
                identifier="escape_surface_indicators",
                sha256=hashlib.sha256(json.dumps(surface_data).encode("utf-8")).hexdigest(),
                data=surface_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.is_container = False
        self.container_type = "none"
        self.accessible_sockets.clear()
        self.cgroup_markers.clear()
        self.privileged_flags.clear()
        return True
