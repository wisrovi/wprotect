"""Domain exception hierarchy for the wprotect security and hardening platform."""

from collections.abc import Sequence


class WProtectError(Exception):
    """Base exception raised by all wprotect security and build subsystems."""


class SourceMutationError(WProtectError):
    """Raised when an operation mutates, adds, or deletes files in the original source folder."""


class PathBoundaryError(WProtectError):
    """Raised when a target write path escapes the authorized protected output directory."""


class ModelEncryptionError(WProtectError):
    """Raised when AES-256-GCM key parsing, model encryption, or header parsing fails."""


class IntegrityTamperError(WProtectError):
    """Raised when SHA-256 digests, Ed25519 signatures, or GCM authentication tags fail."""


class SecretValidationError(WProtectError):
    """Raised when mandatory runtime secrets are missing or invalid without exposing values.

    Attributes:
        missing_keys (tuple[str, ...]): Immutable tuple of missing or invalid secret names.
    """

    def __init__(self, missing_keys: Sequence[str], message: str | None = None) -> None:
        """Initialize SecretValidationError with sanitized variable names only.

        Args:
            missing_keys (Sequence[str]): Names of missing or invalid secret variables.
            message (str | None): Optional sanitized summary overriding the default message.
        """
        cleaned_keys = tuple(str(key_name) for key_name in missing_keys)
        self.missing_keys: tuple[str, ...] = cleaned_keys
        joined = ", ".join(cleaned_keys)
        safe_message = message or f"Mandatory runtime secrets missing or invalid: {joined}"
        super().__init__(safe_message)


class UnsupportedPersistenceError(WProtectError):
    """Raised when an AI framework requires disk persistence prohibited by zero-disk policy."""
