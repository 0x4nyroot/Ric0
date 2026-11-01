"""
Local Versioned SQLite Threat Intelligence Store for Rric00 POMDP Recommender.
Provides deterministic, offline CVE, EPSS, and MITRE ATT&CK enrichment.
Strictly adheres to GEMINI.md: Zero internet dependency during runtime, reproducible hashing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
import sqlite3
from typing import Any

DEFAULT_INTEL_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../data/threat_intel")
)


@dataclass
class CVERecord:
    cve_id: str
    service_name: str
    cvss_v3: float
    description: str
    mitre_technique: str


@dataclass
class ThreatEnrichmentResult:
    max_cvss: float = 0.0
    max_epss: float = 0.0
    cve_count: int = 0
    matched_cves: list[str] = field(default_factory=list)
    suggested_mitre_techniques: list[str] = field(default_factory=list)


SEED_CVE_RECORDS: list[tuple[str, str, float, str, str]] = [
    ("CVE-2021-41773", "http", 7.5, "Apache HTTP Server Path Traversal and RCE", "T1190"),
    ("CVE-2021-42013", "http", 9.8, "Apache HTTP Server Remote Code Execution", "T1190"),
    ("CVE-2020-0796", "smb", 10.0, "Windows SMBv3 Compression Remote Code Execution (SMBGhost)", "T1021.002"),
    ("CVE-2017-0144", "smb", 8.1, "Windows SMBv1 Remote Code Execution (EternalBlue)", "T1021.002"),
    ("CVE-2020-1472", "kerberos", 10.0, "Netlogon Elevation of Privilege (Zerologon)", "T1558.001"),
    ("CVE-2021-34527", "rpc", 8.8, "Windows Print Spooler Remote Code Execution (PrintNightmare)", "T1021.003"),
    ("CVE-2020-14750", "http", 9.8, "Oracle WebLogic Server Unauthenticated RCE", "T1190"),
    ("CVE-2021-44228", "http", 10.0, "Apache Log4j2 JNDI RCE (Log4Shell)", "T1190"),
    ("CVE-2023-38606", "kubelet", 8.8, "Kubernetes Kubelet API Unauthenticated Access", "T1021.006"),
    ("CVE-2020-8260", "rdp", 8.1, "Windows RDP Client Elevation of Privilege", "T1021.001"),
    ("CVE-2021-4034", "ssh", 7.8, "Polkit pkexec Local Privilege Escalation (PwnKit)", "T1548.001"),
    ("CVE-2022-0847", "ssh", 7.8, "Linux Kernel Dirty Pipe Local Privilege Escalation", "T1068"),
]

SEED_EPSS_SCORES: list[tuple[str, float, float]] = [
    ("CVE-2021-41773", 0.942, 0.991),
    ("CVE-2021-42013", 0.935, 0.988),
    ("CVE-2020-0796", 0.884, 0.975),
    ("CVE-2017-0144", 0.974, 0.999),
    ("CVE-2020-1472", 0.925, 0.985),
    ("CVE-2021-34527", 0.912, 0.982),
    ("CVE-2020-14750", 0.931, 0.987),
    ("CVE-2021-44228", 0.975, 0.999),
    ("CVE-2023-38606", 0.650, 0.910),
    ("CVE-2020-8260", 0.540, 0.870),
    ("CVE-2021-4034", 0.820, 0.960),
    ("CVE-2022-0847", 0.890, 0.978),
]

SEED_MITRE_MAP: dict[str, list[str]] = {
    "http": ["T1190", "T1059.004", "T1071.001"],
    "https": ["T1190", "T1071.001"],
    "smb": ["T1021.002", "T1003.002"],
    "rpc": ["T1021.003", "T1059.001"],
    "rdp": ["T1021.001", "T1078"],
    "ssh": ["T1021.004", "T1548.003", "T1059.004"],
    "ftp": ["T1071.002"],
    "sftp": ["T1071.002", "T1021.004"],
    "kubelet": ["T1021.006", "T1613", "T1609"],
    "kerberos": ["T1558.003", "T1558.004", "T1558.001", "T1556"],
    "ldap": ["T1087.002", "T1069.002"],
    "dns": ["T1071.004"],
}


class ThreatIntelligenceStore:
    """
    Manages local SQLite database files for offline threat enrichment.
    Never initiates outbound network traffic during validation runs.
    """

    def __init__(self, data_dir: str = DEFAULT_INTEL_DIR):
        self.data_dir = os.path.abspath(data_dir)
        self.nvd_db_path = os.path.join(self.data_dir, "nvd_cve.sqlite")
        self.epss_db_path = os.path.join(self.data_dir, "epss.sqlite")
        self.manifest_path = os.path.join(self.data_dir, "manifest.json")
        self.mitre_map_path = os.path.join(self.data_dir, "mitre_attack_map.json")

        self.ensure_initialized()

    def ensure_initialized(self) -> None:
        """Ensure directories and SQLite seed databases exist and are valid."""
        os.makedirs(self.data_dir, exist_ok=True)

        if not os.path.exists(self.nvd_db_path):
            self._init_nvd_db()

        if not os.path.exists(self.epss_db_path):
            self._init_epss_db()

        if not os.path.exists(self.mitre_map_path):
            with open(self.mitre_map_path, "w", encoding="utf-8") as f:
                json.dump(SEED_MITRE_MAP, f, indent=2)

        if not os.path.exists(self.manifest_path):
            self._write_manifest()

    def _init_nvd_db(self) -> None:
        conn = sqlite3.connect(self.nvd_db_path)
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS cve_records (
                        cve_id TEXT PRIMARY KEY,
                        service_name TEXT NOT NULL,
                        cvss_v3 REAL NOT NULL,
                        description TEXT NOT NULL,
                        mitre_technique TEXT NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_cve_service ON cve_records(service_name)")
                conn.executemany(
                    "INSERT OR REPLACE INTO cve_records VALUES (?, ?, ?, ?, ?)",
                    SEED_CVE_RECORDS,
                )
        finally:
            conn.close()

    def _init_epss_db(self) -> None:
        conn = sqlite3.connect(self.epss_db_path)
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS epss_scores (
                        cve_id TEXT PRIMARY KEY,
                        epss_score REAL NOT NULL,
                        percentile REAL NOT NULL
                    )
                    """
                )
                conn.executemany(
                    "INSERT OR REPLACE INTO epss_scores VALUES (?, ?, ?)",
                    SEED_EPSS_SCORES,
                )
        finally:
            conn.close()

    def _write_manifest(self) -> None:
        # Calculate SHA-256 digests of databases
        nvd_hash = self._file_hash(self.nvd_db_path)
        epss_hash = self._file_hash(self.epss_db_path)
        map_hash = self._file_hash(self.mitre_map_path)

        manifest_data = {
            "schema_version": "1.0.0",
            "snapshot_id": "intel-snap-20261101-v1",
            "generated_at": "2026-11-01T12:00:00Z",
            "offline_mode_enforced": True,
            "components": {
                "nvd_cve": {"file": "nvd_cve.sqlite", "sha256": nvd_hash, "records": len(SEED_CVE_RECORDS)},
                "epss": {"file": "epss.sqlite", "sha256": epss_hash, "records": len(SEED_EPSS_SCORES)},
                "mitre_map": {"file": "mitre_attack_map.json", "sha256": map_hash},
            },
        }
        with open(self.manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest_data, f, indent=2)

    @staticmethod
    def _file_hash(path: str) -> str:
        if not os.path.exists(path):
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()

    def query_service_cves(self, service: str) -> list[CVERecord]:
        """Query offline SQLite for known CVEs associated with service."""
        conn = sqlite3.connect(self.nvd_db_path)
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT cve_id, service_name, cvss_v3, description, mitre_technique "
                "FROM cve_records WHERE service_name = ? ORDER BY cvss_v3 DESC",
                (service.lower().strip(),),
            )
            rows = cursor.fetchall()
            return [
                CVERecord(
                    cve_id=r["cve_id"],
                    service_name=r["service_name"],
                    cvss_v3=float(r["cvss_v3"]),
                    description=r["description"],
                    mitre_technique=r["mitre_technique"],
                )
                for r in rows
            ]
        finally:
            conn.close()

    def get_epss_score(self, cve_id: str) -> float:
        """Fetch offline EPSS score for a given CVE ID."""
        conn = sqlite3.connect(self.epss_db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT epss_score FROM epss_scores WHERE cve_id = ?", (cve_id.strip(),))
            row = cursor.fetchone()
            if row:
                return float(row[0])
            return 0.05  # baseline default for unindexed CVEs
        finally:
            conn.close()

    def enrich_environment(self, detected_services: list[str]) -> ThreatEnrichmentResult:
        """
        Enrich detected services with highest CVSS, highest EPSS, and suggested MITRE techniques.
        """
        max_cvss = 0.0
        max_epss = 0.0
        matched_cves: list[str] = []
        suggested_techniques: set[str] = set()

        # Load MITRE attack mapping
        mitre_map = {}
        if os.path.exists(self.mitre_map_path):
            with open(self.mitre_map_path, "r", encoding="utf-8") as f:
                mitre_map = json.load(f)

        for s in detected_services:
            clean_s = s.lower().strip()
            # Map techniques from JSON map
            for tech in mitre_map.get(clean_s, []):
                suggested_techniques.add(tech)

            # Query CVEs
            cves = self.query_service_cves(clean_s)
            for c in cves:
                matched_cves.append(c.cve_id)
                if c.cvss_v3 > max_cvss:
                    max_cvss = c.cvss_v3
                if c.mitre_technique:
                    suggested_techniques.add(c.mitre_technique)

                epss = self.get_epss_score(c.cve_id)
                if epss > max_epss:
                    max_epss = epss

        return ThreatEnrichmentResult(
            max_cvss=max_cvss,
            max_epss=max_epss,
            cve_count=len(matched_cves),
            matched_cves=sorted(list(set(matched_cves))),
            suggested_mitre_techniques=sorted(list(suggested_techniques)),
        )
