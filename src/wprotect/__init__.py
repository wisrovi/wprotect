"""Corporate IP protection, model encryption, and hardening platform for AI microservices."""

from wprotect.exceptions import (
    IntegrityTamperError,
    ModelEncryptionError,
    PathBoundaryError,
    SecretValidationError,
    SourceMutationError,
    UnsupportedPersistenceError,
    WProtectError,
)

__version__: str = "1.0.0"

__all__ = [
    "IntegrityTamperError",
    "ModelEncryptionError",
    "PathBoundaryError",
    "SecretValidationError",
    "SourceMutationError",
    "UnsupportedPersistenceError",
    "WProtectError",
    "__version__",
]
