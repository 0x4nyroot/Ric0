from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class EvidenceArtifact:
    artifact_type: str  # 'stdout', 'file_digest', 'telemetry', 'network_socket'
    identifier: str
    sha256: str
    data: Dict[str, Any]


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

