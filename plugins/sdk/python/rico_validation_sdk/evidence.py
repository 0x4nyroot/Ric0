from dataclasses import dataclass, field, asdict
import hashlib
import json
import os
from typing import Any, Dict, List, Optional


class ArtifactType:
    STDOUT = "stdout"
    STDERR = "stderr"
    FILE_DIGEST = "file_digest"
    NETWORK_SOCKET = "network_socket"
    KERNEL_LOG = "kernel_log"
    PROCESS_TREE = "process_tree"
    TELEMETRY = "telemetry"


@dataclass
class EvidenceArtifact:
    artifact_type: str  # stdout, stderr, file_digest, network_socket, kernel_log, process_tree
    identifier: str
    sha256: str
    data: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        """Convert artifact to canonical dictionary for WORM ledger and JSON serialization."""
        return asdict(self)


@dataclass
class ValidationResult:
    plugin_id: str
    status: str  # 'SUCCESS', 'FAILED', 'PRECHECK_FAILED', 'BLOCKED_BY_DEFENSE', 'ERROR', 'TIMEOUT'
    start_time: float
    end_time: float
    duration_ms: float
    evidence: List[EvidenceArtifact] = field(default_factory=list)
    cleanup_success: bool = False
    system_residue_detected: bool = False
    message: str = ""
    telemetry: Dict[str, Any] = field(default_factory=dict)
    degradation_report: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert validation result to dictionary representation."""
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        """Produce uniform canonical JSON matching Control Plane and WORM ledger schemas."""
        return json.dumps(self.to_dict(), indent=indent)


class EvidenceCollector:
    """
    Forensic evidence aggregator.
    Collects execution artifacts and computes cryptographic SHA-256 hashes
    conforming strictly to the Rric00 Evidence Fidelity specification.
    """

    def __init__(self):
        self._artifacts: List[EvidenceArtifact] = []

    def get_artifacts(self) -> List[EvidenceArtifact]:
        return list(self._artifacts)

    def add_stdout_artifact(self, identifier: str, text: str) -> EvidenceArtifact:
        """Normalize UTF-8 stdout text, compute SHA-256 digest, and record artifact."""
        normalized = text.encode("utf-8")
        digest = hashlib.sha256(normalized).hexdigest()
        art = EvidenceArtifact(
            artifact_type=ArtifactType.STDOUT,
            identifier=identifier,
            sha256=digest,
            data={"text": text, "length": len(text)},
        )
        self._artifacts.append(art)
        return art

    def add_stderr_artifact(self, identifier: str, text: str) -> EvidenceArtifact:
        """Normalize UTF-8 stderr text, compute SHA-256 digest, and record artifact."""
        normalized = text.encode("utf-8")
        digest = hashlib.sha256(normalized).hexdigest()
        art = EvidenceArtifact(
            artifact_type=ArtifactType.STDERR,
            identifier=identifier,
            sha256=digest,
            data={"text": text, "length": len(text)},
        )
        self._artifacts.append(art)
        return art

    def add_file_artifact(self, path: str, identifier: Optional[str] = None) -> EvidenceArtifact:
        """
        Stream file content in 64KB chunks to calculate cryptographic SHA-256
        without loading entire file content into memory.
        """
        hasher = hashlib.sha256()
        chunk_size = 64 * 1024  # 64 KB
        file_size = 0
        file_mode = 0

        stat = os.stat(path)
        file_size = stat.st_size
        file_mode = stat.st_mode

        with open(path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)

        digest = hasher.hexdigest()
        ident = identifier or os.path.basename(path)
        art = EvidenceArtifact(
            artifact_type=ArtifactType.FILE_DIGEST,
            identifier=ident,
            sha256=digest,
            data={
                "path": os.path.abspath(path),
                "size_bytes": file_size,
                "mode": oct(file_mode),
            },
        )
        self._artifacts.append(art)
        return art

    def add_socket_artifact(
        self,
        proto: str,
        laddr: str,
        raddr: str,
        state: str = "ESTABLISHED",
        identifier: Optional[str] = None,
    ) -> EvidenceArtifact:
        """Record forensic network socket observation with canonical SHA-256 hash."""
        canonical_str = f"{proto.lower()}:{laddr}->{raddr}:{state.upper()}".encode("utf-8")
        digest = hashlib.sha256(canonical_str).hexdigest()
        ident = identifier or f"{proto}_{laddr}_{raddr}"
        art = EvidenceArtifact(
            artifact_type=ArtifactType.NETWORK_SOCKET,
            identifier=ident,
            sha256=digest,
            data={
                "proto": proto.lower(),
                "laddr": laddr,
                "raddr": raddr,
                "state": state.upper(),
            },
        )
        self._artifacts.append(art)
        return art

    def add_kernel_log_artifact(self, identifier: str, log_snippet: str) -> EvidenceArtifact:
        """Record kernel/dmesg log artifact with SHA-256 digest."""
        normalized = log_snippet.encode("utf-8")
        digest = hashlib.sha256(normalized).hexdigest()
        art = EvidenceArtifact(
            artifact_type=ArtifactType.KERNEL_LOG,
            identifier=identifier,
            sha256=digest,
            data={"snippet": log_snippet, "length": len(log_snippet)},
        )
        self._artifacts.append(art)
        return art

    def add_process_tree_artifact(
        self,
        identifier: str,
        processes: List[Dict[str, Any]],
    ) -> EvidenceArtifact:
        """Record process tree artifact with canonical JSON SHA-256 digest."""
        canonical_json = json.dumps(processes, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(canonical_json).hexdigest()
        art = EvidenceArtifact(
            artifact_type=ArtifactType.PROCESS_TREE,
            identifier=identifier,
            sha256=digest,
            data={"processes": processes, "count": len(processes)},
        )
        self._artifacts.append(art)
        return art
