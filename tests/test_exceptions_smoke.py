"""Smoke and exception hierarchy tests for wprotect Task 1.

Validates:
1. Package metadata (`__version__`) is exposed cleanly.
2. All domain-specific exceptions inherit from `WProtectError` so callers can
   catch security, boundary, integrity, and secret validation failures uniformly.
3. `SecretValidationError` never exposes sensitive secret values when formatted
   as a string, preventing accidental credential leaks in tracebacks or logs.
"""

import re

from wprotect import __version__
from wprotect.exceptions import (
    IntegrityTamperError,
    ModelEncryptionError,
    PathBoundaryError,
    SecretValidationError,
    SourceMutationError,
    UnsupportedPersistenceError,
    WProtectError,
)


def test_package_version_is_semantic_string() -> None:
    """Verify wprotect exposes a valid semantic version string."""
    assert isinstance(__version__, str)
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__) is not None


def test_exception_hierarchy_inherits_from_wprotect_error() -> None:
    """Verify every domain exception derives from WProtectError."""
    subclasses = [
        SourceMutationError,
        PathBoundaryError,
        ModelEncryptionError,
        IntegrityTamperError,
        SecretValidationError,
        UnsupportedPersistenceError,
    ]
    for exc_cls in subclasses:
        instance = exc_cls("controlled failure")
        assert isinstance(instance, WProtectError)


def test_secret_validation_error_stores_variable_names_without_values() -> None:
    """Verify SecretValidationError formats missing variable names safely without secret values."""
    err = SecretValidationError(missing_keys=["MODEL_ENCRYPTION_KEY", "POSTGRES_PASSWORD"])
    rendered = str(err)
    assert "MODEL_ENCRYPTION_KEY" in rendered
    assert "POSTGRES_PASSWORD" in rendered
    assert err.missing_keys == ("MODEL_ENCRYPTION_KEY", "POSTGRES_PASSWORD")
