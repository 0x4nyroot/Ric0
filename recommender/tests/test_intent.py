"""
Unit tests for ExecutionIntent, Ed25519 Cryptographic Signing, and Port 5099 Enforcement.
Adheres strictly to GEMINI.md:
- Mandatory PostgreSQL Port 5099.
- Fail-Closed Scope Verification.
- Human Operator Ed25519 attestation.
"""

from datetime import datetime, timezone, timedelta
import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from recommender.intent import (
    ExecutionIntent,
    PolicyGate,
    PortPolicyViolationError,
    SecurityScopeViolationError,
    MANDATORY_DB_PORT,
)


def test_mandatory_port_5099_enforcement():
    """GEMINI.md Rule: PostgreSQL port must strictly be 5099."""
    # Port 5099 must succeed
    gate = PolicyGate(db_port=5099)
    assert gate.db_port == 5099

    # Standard port 5432 or any other port must be strictly rejected
    with pytest.raises(PortPolicyViolationError):
        PolicyGate(db_port=5432)

    with pytest.raises(PortPolicyViolationError):
        PolicyGate.verify_db_port_policy(8080)


def test_intent_creation_and_os_compatibility_gate():
    """Verify that incompatible OS or unindexed plugin fails during intent construction."""
    # Compatible: Linux with Linux Unix Shell plugin
    intent = PolicyGate.create_intent_from_trajectory(
        target_host="10.0.0.5",
        target_os="linux",
        plugin_id="plugin-mitre-t1059-004-unix-shell",
        trajectory=[0, 29, 1, 2, 3, 4],
    )
    assert intent.operator_approval == "PENDING"
    assert intent.target_os == "linux"

    # Incompatible: Linux with Windows-only Registry Run plugin
    with pytest.raises(SecurityScopeViolationError, match="incompatible"):
        PolicyGate.create_intent_from_trajectory(
            target_host="10.0.0.5",
            target_os="linux",
            plugin_id="plugin-mitre-t1547-001-registry-run",
            trajectory=[0, 72, 1],
        )


def test_ed25519_approval_and_verification_happy_path():
    """Verify end-to-end human approval, Ed25519 signing, and verification."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()

    intent = PolicyGate.create_intent_from_trajectory(
        target_host="192.168.1.100",
        target_os="windows",
        plugin_id="plugin-mitre-t1547-001-registry-run",
        trajectory=[0, 72, 1, 2, 3, 4],
    )

    signed_intent = PolicyGate.approve_and_sign_intent(
        intent=intent,
        private_key=priv,
        operator_id="0x4nyroot",
    )

    assert signed_intent.operator_approval == "APPROVED"
    assert signed_intent.approved_by == "0x4nyroot"
    assert len(signed_intent.signature_hex) == 128  # 64-byte Ed25519 hex
    assert len(signed_intent.signer_pubkey_hex) == 64  # 32-byte Ed25519 hex

    # Verification must succeed
    verified = PolicyGate.verify_and_dispatch(signed_intent, trusted_pubkey=pub)
    assert verified is True


def test_tampered_intent_fails_closed():
    """Assert that modifying any signed parameter causes fail-closed verification error."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()

    intent = PolicyGate.create_intent_from_trajectory(
        target_host="10.0.1.50",
        target_os="linux",
        plugin_id="plugin-mitre-t1059-004-unix-shell",
        trajectory=[0, 29, 1, 2, 3, 4],
    )
    signed = PolicyGate.approve_and_sign_intent(intent, priv, operator_id="0x4nyroot")

    # Tamper with target host
    signed.target_host = "10.0.1.99"
    with pytest.raises(SecurityScopeViolationError, match="failed cryptographic Ed25519 verification"):
        PolicyGate.verify_and_dispatch(signed, trusted_pubkey=pub)


def test_unapproved_or_rejected_intent_fails_closed():
    """Assert that PENDING or REJECTED intent is never dispatched."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()

    intent = PolicyGate.create_intent_from_trajectory(
        target_host="10.0.1.50",
        target_os="linux",
        plugin_id="plugin-mitre-t1059-004-unix-shell",
        trajectory=[0, 29, 1],
    )

    # 1. PENDING intent
    with pytest.raises(SecurityScopeViolationError, match="approval status is 'PENDING'"):
        PolicyGate.verify_and_dispatch(intent, trusted_pubkey=pub)

    # 2. Explicitly REJECTED intent
    intent.operator_approval = "REJECTED"
    with pytest.raises(SecurityScopeViolationError, match="approval status is 'REJECTED'"):
        PolicyGate.verify_and_dispatch(intent, trusted_pubkey=pub)


def test_expired_intent_fails_closed():
    """Assert that intent past expiration window fails closed."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()

    intent = PolicyGate.create_intent_from_trajectory(
        target_host="10.0.1.50",
        target_os="linux",
        plugin_id="plugin-mitre-t1059-004-unix-shell",
        trajectory=[0, 29, 1, 2, 3, 4],
    )
    # Set expiration in past
    intent.expires_at = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
    signed = PolicyGate.approve_and_sign_intent(intent, priv, operator_id="0x4nyroot")

    with pytest.raises(SecurityScopeViolationError, match="has expired"):
        PolicyGate.verify_and_dispatch(signed, trusted_pubkey=pub)
