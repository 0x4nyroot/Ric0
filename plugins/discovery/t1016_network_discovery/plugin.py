import hashlib
import os
import platform
from typing import List
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class NetworkConfigDiscovery(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1016: System Network Configuration Discovery.
    Discovers local interfaces (/sys/class/net), routing tables (/proc/net/route),
    and DNS resolver config (/etc/resolv.conf) without emitting any outbound network traffic.
    """

    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.interfaces = []
        self.routes = ""
        self.dns_servers = []

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # 1. Discover local network interfaces via /sys/class/net
        if os.path.exists("/sys/class/net"):
            try:
                self.interfaces = sorted(os.listdir("/sys/class/net"))
            except Exception:
                self.interfaces = []

        # 2. Inspect routing table if requested
        if self.parameters.get("inspect_routes", True) and os.path.exists("/proc/net/route"):
            try:
                with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as f:
                    self.routes = f.read().strip()
            except Exception:
                self.routes = ""

        # 3. Inspect DNS resolver configuration if requested
        if self.parameters.get("inspect_dns", True) and os.path.exists("/etc/resolv.conf"):
            try:
                with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as f:
                    nameservers = []
                    for line in f:
                        line = line.strip()
                        if line.startswith("nameserver"):
                            parts = line.split()
                            if len(parts) >= 2:
                                nameservers.append(parts[1])
                    self.dns_servers = nameservers
            except Exception:
                self.dns_servers = []

        return "SUCCESS"

    def gather_evidence(self) -> List[EvidenceArtifact]:
        evidence = []

        # Interface list artifact
        iface_str = ",".join(self.interfaces)
        iface_digest = hashlib.sha256(iface_str.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="network_interfaces",
                sha256=iface_digest,
                data={"interfaces": list(self.interfaces), "count": len(self.interfaces)},
            )
        )

        # Routing table artifact
        route_digest = hashlib.sha256(self.routes.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="routing_table",
                sha256=route_digest,
                data={"length": len(self.routes), "content": self.routes[:500]},
            )
        )

        # DNS resolver artifact
        dns_str = ",".join(self.dns_servers)
        dns_digest = hashlib.sha256(dns_str.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="dns_configuration",
                sha256=dns_digest,
                data={"nameservers": list(self.dns_servers), "count": len(self.dns_servers)},
            )
        )

        return evidence

    def cleanup(self) -> bool:
        # In-situ zero-residue cleanup: wipe memory collections
        self.interfaces.clear()
        self.routes = ""
        self.dns_servers.clear()
        return True
