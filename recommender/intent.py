"""
Cryptographically Signed ExecutionIntent and Policy Gate for Rric00 Recommender.
Adheres strictly to GEMINI.md:
- Mandatory PostgreSQL Port 5099 compliance.
- Fail-Closed Scope Validation.
- Human-in-the-loop Ed25519 signature enforcement.
- Zero-Residue operational guarantees.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
import hashlib
import json
import uuid
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from recommender.spaces import INDEXED_PLUGIN_IDS, PLUGIN_TARGET_OS


MANDATORY_DB_PORT: int = 5099


class PortPolicyViolationError(Exception):
    """Raised when any database configuration violates mandatory Port 5099 rule."""
    pass


class SecurityScopeViolationError(Exception):
    """Raised when execution intent violates authorized scope, time window, or integrity."""
    pass


@dataclass
class ExecutionIntent:
    """
    Immutable, cryptographically signed operational intent to execute a validated probe.
    Must receive explicit human operator approval before being dispatched to C Runner.
    """
    intent_id: str = field(default_factory=lambda: f"intent-{uuid.uuid4().hex[:12]}")
    target_host: str = "127.0.0.1"
    target_os: str = "linux"
    plugin_id: str = "plugin-mitre-t1059-004-unix-shell"
    trajectory_steps: list[int] = field(default_factory=list)
    evidence_expected: str = "WORM_SHA256_COMMAND_AUDIT"
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    expires_at: str = field(
        default_factory=lambda: (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
    )
    operator_approval: str = "PENDING"  # PENDING, APPROVED, REJECTED
    approved_by: str = ""
    approval_timestamp: str = ""
    signature_hex: str = ""
    signer_pubkey_hex: str = ""

    def canonical_bytes(self) -> bytes:
        """
        Produce deterministic canonical UTF-8 bytes for cryptographic signing.
        Excludes signature_hex and signer_pubkey_hex from signature payload.
        """
        payload = {
            "intent_id": self.intent_id,
            "target_host": self.target_host,
            "target_os": self.target_os,
            "plugin_id": self.plugin_id,
            "trajectory_steps": self.trajectory_steps,
            "evidence_expected": self.evidence_expected,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "operator_approval": self.operator_approval,
            "approved_by": self.approved_by,
            "approval_timestamp": self.approval_timestamp,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PolicyGate:
    """
    Enforces GEMINI.md compliance:
    1. PostgreSQL Port 5099 validation.
    2. OS & Scope boundaries.
    3. Human Operator Ed25519 signing and verification.
    """

    def __init__(self, db_port: int = MANDATORY_DB_PORT) -> None:
        self.verify_db_port_policy(db_port)
        self.db_port = db_port

    @staticmethod
    def verify_db_port_policy(db_port: int) -> None:
        """Strictly asserts that database port equals 5099."""
        if db_port != MANDATORY_DB_PORT:
            raise PortPolicyViolationError(
                f"GEMINI.md Violation: PostgreSQL port must strictly be {MANDATORY_DB_PORT}, got {db_port}."
            )

    @staticmethod
    def create_intent_from_trajectory(
        target_host: str,
        target_os: str,
        plugin_id: str,
        trajectory: list[int],
    ) -> ExecutionIntent:
        """Factory creating a PENDING ExecutionIntent from agent trajectory."""
        if plugin_id not in INDEXED_PLUGIN_IDS:
            raise SecurityScopeViolationError(f"Plugin {plugin_id} is not in certified catalog.")

        allowed_os = PLUGIN_TARGET_OS.get(plugin_id, ["linux", "windows"])
        if target_os.lower() not in allowed_os:
            raise SecurityScopeViolationError(
                f"Target OS {target_os} incompatible with plugin {plugin_id} (allowed: {allowed_os})."
            )

        return ExecutionIntent(
            target_host=target_host,
            target_os=target_os,
            plugin_id=plugin_id,
            trajectory_steps=list(trajectory),
        )

    @staticmethod
    def approve_and_sign_intent(
        intent: ExecutionIntent,
        private_key: ed25519.Ed25519PrivateKey,
        operator_id: str,
    ) -> ExecutionIntent:
        """
        Record explicit human operator approval and seal intent with Ed25519 signature.
        """
        if not operator_id.strip():
            raise SecurityScopeViolationError("Human approval requires valid non-empty operator_id.")

        intent.operator_approval = "APPROVED"
        intent.approved_by = operator_id
        intent.approval_timestamp = datetime.now(timezone.utc).isoformat()

        # Sign canonical payload
        payload_bytes = intent.canonical_bytes()
        sig = private_key.sign(payload_bytes)
        pub = private_key.public_key()

        intent.signature_hex = sig.hex()
        intent.signer_pubkey_hex = pub.public_bytes_raw().hex()
        return intent

    @staticmethod
    def verify_and_dispatch(
        intent: ExecutionIntent,
        trusted_pubkey: ed25519.Ed25519PublicKey | None = None,
    ) -> bool:
        """
        Fail-closed verification before dispatching intent to C Runner HAL.
        Asserts human approval, expiration window, and cryptographic Ed25519 signature.
        """
        # 1. Human Approval Check
        if intent.operator_approval != "APPROVED":
            raise SecurityScopeViolationError(
                f"Intent {intent.intent_id} rejected: approval status is '{intent.operator_approval}' (must be APPROVED)."
            )

        if not intent.approved_by:
            raise SecurityScopeViolationError(f"Intent {intent.intent_id} lacks human approver ID.")

        # 2. Expiration Check
        now = datetime.now(timezone.utc)
        exp = datetime.fromisoformat(intent.expires_at)
        if now >= exp:
            raise SecurityScopeViolationError(f"Intent {intent.intent_id} has expired at {intent.expires_at}.")

        # 3. Signature Verification
        if not intent.signature_hex or not intent.signer_pubkey_hex:
            raise SecurityScopeViolationError(f"Intent {intent.intent_id} lacks Ed25519 signature or public key.")

        sig_bytes = bytes.fromhex(intent.signature_hex)
        pub_bytes = bytes.fromhex(intent.signer_pubkey_hex)

        pubkey_to_verify = trusted_pubkey or ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        canonical_payload = intent.canonical_bytes()

        try:
            pubkey_to_verify.verify(sig_bytes, canonical_payload)
        except InvalidSignature as e:
            raise SecurityScopeViolationError(
                f"Intent {intent.intent_id} failed cryptographic Ed25519 verification (tampered payload)."
            ) from e

        return True
