import hashlib
import json
import socket
import time
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

# Fixed 32-byte non-sensitive canary payload
CANARY_PAYLOAD = b"RICO_EVIDENCE_CANARY_T1048_TEST!"
assert len(CANARY_PAYLOAD) == 32

MAX_PACKET_CAP = 3


class AlternativeProtocolExfiltrationProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1048: Exfiltration Over Alternative Protocol.
    Transmits a synthetic 32-byte canary payload to an authorized scope destination
    to audit perimeter firewall egress rules, EDR network flows, and DLP inspections.
    GEMINI.md Rule: Strictly synthetic data (NEVER real files or credentials),
    hard packet ceiling (maximum 3 packets), clean socket disposal, zero system residue.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_host: str = str(
            self.parameters.get("target_host", "127.0.0.1")
        )
        self.target_port: int = int(self.parameters.get("target_port", 5353))
        self.protocol: str = str(self.parameters.get("protocol", "UDP")).upper()

        requested_packets = int(self.parameters.get("packet_count", 1))
        self.packet_count: int = min(max(1, requested_packets), MAX_PACKET_CAP)

        self.payload_size: int = len(CANARY_PAYLOAD)
        self.payload_sha256: str = hashlib.sha256(CANARY_PAYLOAD).hexdigest()
        self.packets_transmitted: int = 0
        self.egress_status: str = "PENDING"
        self.os_error_code: int = 0
        self._active_sockets: list[socket.socket] = []

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        self.cleanup_coordinator.register_hook(
            self._close_sockets_safe, name="exfil_socket_cleanup"
        )

        success_count = 0
        blocked_count = 0

        for _ in range(self.packet_count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.0)
            self._active_sockets.append(sock)

            try:
                sent = sock.sendto(CANARY_PAYLOAD, (self.target_host, self.target_port))
                if sent == self.payload_size:
                    self.packets_transmitted += 1
                    success_count += 1
                    self.egress_status = "DELIVERED"
            except (PermissionError, socket.error) as ex:
                self.os_error_code = getattr(ex, "errno", -1)
                self.egress_status = "BLOCKED_BY_DEFENSE"
                blocked_count += 1
            finally:
                sock.close()
                if sock in self._active_sockets:
                    self._active_sockets.remove(sock)

        if blocked_count == self.packet_count and success_count == 0:
            return PluginStatus.BLOCKED_BY_DEFENSE

        return PluginStatus.SUCCESS

    def _close_sockets_safe(self) -> None:
        for s in list(self._active_sockets):
            try:
                s.close()
            except Exception:
                pass
        self._active_sockets.clear()

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "target_host": self.target_host,
            "target_port": self.target_port,
            "protocol": self.protocol,
            "payload_size": self.payload_size,
            "payload_sha256": self.payload_sha256,
            "packets_transmitted": self.packets_transmitted,
            "egress_status": self.egress_status,
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="network_probe",
                identifier="alternative_protocol_canary",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._close_sockets_safe()
        return True

    def verify_zero_residue(self) -> bool:
        return len(self._active_sockets) == 0
