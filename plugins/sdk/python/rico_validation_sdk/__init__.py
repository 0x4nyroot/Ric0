"""
Rric00 Security Validation SDK (Python 3.10+)
Zero external dependencies. Pure standard library.
"""

__version__ = "1.0.0"

from .base import (
    SecurityValidationPlugin,
    PluginStatus,
    PluginTimeoutException,
    PluginInterruptedException,
)
from .evidence import (
    ArtifactType,
    EvidenceArtifact,
    EvidenceCollector,
    ValidationResult,
)
from .telemetry import SystemTelemetryCollector
from .cleanup import (
    CleanupCoordinator,
    RollbackHook,
    get_default_coordinator,
    register_rollback,
)
from .sandbox import (
    RestrictedExecutionSandbox,
    SandboxSecurityViolation,
)

__all__ = [
    "__version__",
    "SecurityValidationPlugin",
    "PluginStatus",
    "PluginTimeoutException",
    "PluginInterruptedException",
    "ArtifactType",
    "EvidenceArtifact",
    "EvidenceCollector",
    "ValidationResult",
    "SystemTelemetryCollector",
    "CleanupCoordinator",
    "RollbackHook",
    "register_rollback",
    "get_default_coordinator",
    "RestrictedExecutionSandbox",
    "SandboxSecurityViolation",
]
