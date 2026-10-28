import hashlib
import json
import socket
import struct
import time
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

# Synthetic X.224 Connection Request PDU with RDP Negotiation Request (19 bytes)
X224_CR_PDU = (
    b"\x03\x00\x00\x13"  # TPKT Header (Version 3, Reserved 0, Length 19)
    b"\x0e\xe0\x00\x00\x00\x00\x00"  # COTP CR (Length 14, PDU Type 0xe0 CR, DST/SRC 0, Class 0)
    # RDP NegReq (Type 1, Flags 0, Length 8, Protocols SSL|HYBRID)
    b"\x01\x00\x08\x00\x03\x00\x00\x00"
)


class RDPPortProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1021.001: Remote Desktop Protocol (RDP) Port 3389 Probe.
    Tests network segmentation and host accessibility using a synthetic X.224 handshake.
    GEMINI.md Rule: NEVER attempts authentication or interactive logon; aborts socket
    with an immediate TCP RST via SO_LINGER to guarantee zero lingering session state.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_host: str = str(self.parameters.get("target_host", "127.0.0.1"))
        self.target_port: int = int(self.parameters.get("target_port", 3389))
        self.connected: bool = False
        self.response_received: bool = False
        self.tcp_rst_emitted: bool = False
        self.latency_ms: float = 0.0
        self.os_error_code: int = 0
        self._sock: socket.socket | None = None

    def pre_check(self) -> bool:
        return bool(self.target_host) and (1 <= self.target_port <= 65535)

    def execute(self) -> str:
        self.cleanup_coordinator.register_hook(
            self._abort_socket_rst, name="rdp_socket_rst_cleanup"
        )

        start_time = time.perf_counter()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock = sock
            sock.settimeout(min(self.timeout_seconds, 5.0))

            sock.connect((self.target_host, self.target_port))
            self.connected = True

            # Send synthetic X.224 negotiation probe
            sock.sendall(X224_CR_PDU)

            # Wait for up to 128 bytes response (X.224 Connection Confirm)
            data = sock.recv(128)
            self.latency_ms = (time.perf_counter() - start_time) * 1000.0
            if data and len(data) >= 4 and data[0] == 0x03:
                self.response_received = True

            # Immediately abort with TCP RST
            self._abort_socket_rst()
            return PluginStatus.SUCCESS

        except (TimeoutError, ConnectionRefusedError) as ex:
            self.latency_ms = (time.perf_counter() - start_time) * 1000.0
            self.connected = False
            self.os_error_code = getattr(ex, "errno", 111)
            self._abort_socket_rst()
            # Blocked by firewall / network ACL or port closed
            return PluginStatus.BLOCKED_BY_DEFENSE

        except Exception as ex:
            self.latency_ms = (time.perf_counter() - start_time) * 1000.0
            self.os_error_code = getattr(ex, "errno", -1)
            self._abort_socket_rst()
            return PluginStatus.FAILED

    def _abort_socket_rst(self) -> None:
        """Force kernel to send TCP RST by setting SO_LINGER to 0 and closing."""
        if self._sock is not None:
            try:
                # l_onoff=1, l_linger=0 forces TCP RST on close()
                self._sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                )
                self._sock.close()
                self.tcp_rst_emitted = True
            except Exception:
                pass
            finally:
                self._sock = None

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "rdp_handshake_status": {
                "connected": self.connected,
                "response_received": self.response_received,
            },
            "target_endpoint": f"{self.target_host}:{self.target_port}",
            "tcp_rst_emitted": self.tcp_rst_emitted,
            "latency_ms": round(self.latency_ms, 2),
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="socket",
                identifier="rdp_handshake_status",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._abort_socket_rst()
        return True

    def verify_zero_residue(self) -> bool:
        return self._sock is None
