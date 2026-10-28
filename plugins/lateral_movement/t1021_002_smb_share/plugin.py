import hashlib
import json
import socket
import struct
import time
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

# Synthetic SMB2 Negotiate Protocol Request Packet (68 bytes NetBIOS + SMB2 frame)
# Header: 64 bytes, Negotiate request body: 36 bytes (Dialect count 2: 0x0202, 0x0210)
SMB2_NEGOTIATE_PACKET = (
    b"\x00\x00\x00\x68"  # NetBIOS Session Service Header (Length: 104 bytes)
    b"\xfe\x53\x4d\x42"  # SMB2 Protocol ID (\xfeSMB)
    b"\x40\x00"  # Structure Size (64)
    b"\x00\x00"  # Credit Charge (0)
    b"\x00\x00\x00\x00"  # Status (0)
    b"\x00\x00"  # Command: SMB2_NEGOTIATE (0x0000)
    b"\x1f\x00"  # Credits Requested (31)
    b"\x00\x00\x00\x00"  # Flags (0)
    b"\x00\x00\x00\x00"  # Next Command (0)
    b"\x01\x00\x00\x00\x00\x00\x00\x00"  # Message ID (1)
    b"\x00\x00\x00\x00"  # Reserved
    b"\x00\x00\x00\x00"  # Tree ID (0)
    b"\x00\x00\x00\x00\x00\x00\x00\x00"  # Session ID (0)
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"  # Signature (16 zeros)
    # Negotiate Request (36 bytes):
    b"\x24\x00"  # Structure Size (36)
    b"\x02\x00"  # Dialect Count (2)
    b"\x01\x00"  # Security Mode (0x01: Signing enabled)
    b"\x00\x00"  # Reserved
    b"\x00\x00\x00\x00"  # Capabilities (0)
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"  # Client GUID
    b"\x00\x00\x00\x00\x00\x00\x00\x00"  # NegotiateContextOffset / Count
    b"\x02\x02"  # Dialect: SMB 2.0.2 (0x0202)
    b"\x10\x02"  # Dialect: SMB 2.1 (0x0210)
)


class SMBShareProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1021.002: SMB Administration Shares IPC$ and C$ Connectivity Probe.
    Tests network reachability and SMB2 protocol response on TCP port 445.
    GEMINI.md Rule: NEVER accesses files, NEVER mounts shares, NEVER attempts
    password cracking; immediately closes socket with zero residual trace.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_host: str = str(self.parameters.get("target_host", "127.0.0.1"))
        self.target_port: int = int(self.parameters.get("target_port", 445))
        self.connected: bool = False
        self.smb_response_received: bool = False
        self.negotiate_dialect: str = "none"
        self.latency_ms: float = 0.0
        self.os_error_code: int = 0
        self._sock: socket.socket | None = None

    def pre_check(self) -> bool:
        return bool(self.target_host) and (1 <= self.target_port <= 65535)

    def execute(self) -> str:
        self.cleanup_coordinator.register_hook(
            self._close_socket, name="smb_socket_cleanup"
        )

        start_time = time.perf_counter()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock = sock
            sock.settimeout(min(self.timeout_seconds, 5.0))

            sock.connect((self.target_host, self.target_port))
            self.connected = True

            # Send synthetic SMB2 Negotiate Request
            sock.sendall(SMB2_NEGOTIATE_PACKET)

            # Receive SMB2 Negotiate Response (up to 256 bytes)
            resp = sock.recv(256)
            self.latency_ms = (time.perf_counter() - start_time) * 1000.0

            if resp and len(resp) >= 8:
                # Check for NetBIOS + SMB2 magic header \xfeSMB
                if resp[4:8] == b"\xfeSMB":
                    self.smb_response_received = True
                    # Parse dialect revision if response length permits
                    # (offset 68: StructureSize 65, SecurityMode, DialectRevision at 72)
                    if len(resp) >= 74:
                        dialect_rev = struct.unpack("<H", resp[72:74])[0]
                        self.negotiate_dialect = f"0x{dialect_rev:04x}"
                    else:
                        self.negotiate_dialect = "smb2_detected"

            self._close_socket()
            return PluginStatus.SUCCESS

        except (TimeoutError, ConnectionRefusedError) as ex:
            self.latency_ms = (time.perf_counter() - start_time) * 1000.0
            self.connected = False
            self.os_error_code = getattr(ex, "errno", 111)
            self._close_socket()
            return PluginStatus.BLOCKED_BY_DEFENSE

        except Exception as ex:
            self.latency_ms = (time.perf_counter() - start_time) * 1000.0
            self.os_error_code = getattr(ex, "errno", -1)
            self._close_socket()
            return PluginStatus.FAILED

    def _close_socket(self) -> None:
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                self._sock.close()
            except Exception:
                pass
            finally:
                self._sock = None

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "smb_probe_status": {
                "connected": self.connected,
                "smb_response_received": self.smb_response_received,
            },
            "target_endpoint": f"{self.target_host}:{self.target_port}",
            "negotiate_dialect": self.negotiate_dialect,
            "latency_ms": round(self.latency_ms, 2),
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="socket",
                identifier="smb_probe_status",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._close_socket()
        return True

    def verify_zero_residue(self) -> bool:
        return self._sock is None
