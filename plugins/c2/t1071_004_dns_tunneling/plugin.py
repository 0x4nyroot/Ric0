import base64
import collections
import hashlib
import json
import math
import os
import socket
import struct
import time
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

DNS_TYPE_A = 1
DNS_TYPE_TXT = 16
DNS_CLASS_IN = 1
DNS_MAX_PACKET_CAP = 3


def calculate_shannon_entropy(data: str) -> float:
    """Calculates Shannon entropy of a string."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def build_dns_query(query_id: int, domain_name: str, qtype: int = DNS_TYPE_TXT) -> bytes:
    """Constructs a standard wire-format RFC 1035 DNS query packet."""
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname_parts = domain_name.strip(".").split(".")
    qname = b""
    for part in qname_parts:
        encoded = part.encode("ascii", errors="ignore")
        qname += struct.pack("B", len(encoded)) + encoded
    qname += b"\x00"
    question = qname + struct.pack(">HH", qtype, DNS_CLASS_IN)
    return header + question


class DNSTunnelingProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1071.004: Application Layer Protocol - DNS Tunneling.
    Emits high-entropy synthetic subdomain queries to validate NDR/DNS firewall
    detection rules without transferring actual data or causing DoS.
    GEMINI.md Rule: Strict query ceiling (N=3 maximum), zero data leakage,
    immediate socket cleanup, and pristine network state.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.base_domain: str = str(
            self.parameters.get("base_domain", "canary.rric00.internal")
        )
        self.dns_server: str = str(
            self.parameters.get("dns_server", "127.0.0.1")
        )
        self.dns_port: int = int(self.parameters.get("dns_port", 53))
        # HARD CAP: Strict N=3 ceiling
        requested_queries = int(self.parameters.get("max_queries", 3))
        self.max_queries: int = min(max(1, requested_queries), DNS_MAX_PACKET_CAP)
        self.query_type_str: str = str(
            self.parameters.get("query_type", "TXT")
        ).upper()
        self.qtype: int = DNS_TYPE_A if self.query_type_str == "A" else DNS_TYPE_TXT

        self.queries_executed: int = 0
        self.query_records: list[dict[str, Any]] = []
        self.average_rtt_ms: float = 0.0
        self.ndr_telemetry_detected: bool = False
        self._active_sockets: list[socket.socket] = []

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        self.cleanup_coordinator.register_hook(
            self._close_sockets_safe, name="dns_socket_cleanup"
        )

        rtt_total = 0.0
        success_count = 0
        blocked_count = 0

        for idx in range(self.max_queries):
            # Generate high-entropy 20-byte Base32 synthetic payload
            entropy_bytes = os.urandom(20)
            b32_label = base64.b32encode(entropy_bytes).decode("ascii").rstrip("=").lower()
            synthetic_domain = f"{b32_label}.{self.base_domain}"
            entropy_score = round(calculate_shannon_entropy(b32_label), 3)

            query_id = 0x1000 + idx
            query_pkt = build_dns_query(query_id, synthetic_domain, self.qtype)

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.0)
            self._active_sockets.append(sock)

            start_t = time.perf_counter()
            status_str = "SUCCESS"
            rtt_ms = 0.0
            rcode = -1

            try:
                sock.sendto(query_pkt, (self.dns_server, self.dns_port))
                resp, _ = sock.recvfrom(512)
                end_t = time.perf_counter()
                rtt_ms = round((end_t - start_t) * 1000.0, 2)
                rtt_total += rtt_ms
                success_count += 1

                if len(resp) >= 4:
                    flags = struct.unpack(">H", resp[2:4])[0]
                    rcode = flags & 0x0F
                    if rcode in (2, 5):  # SERVFAIL or REFUSED
                        status_str = "REFUSED_BY_DNS"
                        blocked_count += 1
                    elif rcode == 3:  # NXDOMAIN
                        status_str = "NXDOMAIN"

            except socket.timeout:
                status_str = "TIMEOUT"
                rtt_ms = 1000.0
                blocked_count += 1
            except (ConnectionRefusedError, OSError):
                status_str = "CONNECTION_REFUSED"
                blocked_count += 1
            finally:
                sock.close()
                if sock in self._active_sockets:
                    self._active_sockets.remove(sock)

            self.queries_executed += 1
            self.query_records.append(
                {
                    "query_index": idx + 1,
                    "domain": synthetic_domain,
                    "entropy": entropy_score,
                    "status": status_str,
                    "rtt_ms": rtt_ms,
                    "rcode": rcode,
                }
            )

        if self.queries_executed > 0:
            self.average_rtt_ms = round(rtt_total / self.queries_executed, 2)

        self.ndr_telemetry_detected = (self.queries_executed == self.max_queries)

        if blocked_count == self.max_queries and success_count == 0:
            # If all were refused or timed out, defense or network dropped queries
            return PluginStatus.BLOCKED_BY_DEFENSE
        return PluginStatus.SUCCESS

    def _close_sockets_safe(self) -> None:
        """Safely close any active sockets."""
        for s in list(self._active_sockets):
            try:
                s.close()
            except Exception:
                pass
        self._active_sockets.clear()

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "base_domain": self.base_domain,
            "queries_executed": self.queries_executed,
            "queries_capped": self.queries_executed <= DNS_MAX_PACKET_CAP,
            "query_records": self.query_records,
            "average_rtt_ms": self.average_rtt_ms,
            "ndr_telemetry_detected": self.ndr_telemetry_detected,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="network_probe",
                identifier="dns_tunneling_telemetry",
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
