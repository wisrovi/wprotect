"""Fail-secure runtime secret loader (Kubernetes ESO / Vault) and log redaction filter."""

import logging
import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from wprotect.exceptions import SecretValidationError
from wprotect.utils.redaction import redact_sensitive_text


class SecretRedactingFilter(logging.Filter):
    """Python logging filter that scrubs registered secret values from log records.

    Attributes:
        sensitive_values (tuple[str, ...]): Immutable collection of secret strings to scrub.
    """

    def __init__(self, sensitive_values: Sequence[str]) -> None:
        """Initialize filter with sensitive strings to redact.

        Args:
            sensitive_values (Sequence[str]): Secret strings that must never appear in logs.
        """
        super().__init__()
        self.sensitive_values: tuple[str, ...] = tuple(
            val for val in sensitive_values if val and len(val) >= 4
        )

    def filter(self, record: logging.LogRecord) -> bool:
        """Scrub secret values from `record.msg` and `record.args` in place.

        Args:
            record (logging.LogRecord): Outgoing Python log record.

        Returns:
            bool: Always True after sanitizing message fields.
        """
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg, self.sensitive_values)
        if isinstance(record.args, tuple):
            record.args = tuple(
                (
                    redact_sensitive_text(item, self.sensitive_values)
                    if isinstance(item, str)
                    else item
                )
                for item in record.args
            )
        return True


def _read_secret_candidate(
    key_name: str,
    secrets_dir: Path,
    env_map: Mapping[str, str],
) -> str:
    """Read a secret value prioritizing ESO-mounted files before environment variables.

    Args:
        key_name (str): Logical secret variable name.
        secrets_dir (Path): Directory containing Kubernetes/ESO secret files.
        env_map (Mapping[str, str]): Process environment variable mapping.

    Returns:
        str: Stripped secret string or empty string when absent.
    """
    for candidate_name in (key_name, key_name.lower()):
        secret_file = secrets_dir / candidate_name
        if secret_file.is_file():
            return secret_file.read_text(encoding="utf-8").strip()
    return env_map.get(key_name, "").strip()


def load_and_validate_secrets(
    required_keys: Sequence[str],
    *,
    secrets_dir: Path = Path("/run/secrets"),
    env: Mapping[str, str] | None = None,
) -> dict[str, bytearray]:
    """Load mandatory secrets into mutable `bytearray` buffers or fail securely.

    Args:
        required_keys (Sequence[str]): Secret names required before starting the service.
        secrets_dir (Path): Mounted Kubernetes External Secrets directory.
        env (Mapping[str, str] | None): Optional environment mapping override.

    Returns:
        dict[str, bytearray]: Mapping of secret name to mutable UTF-8 `bytearray`.

    Raises:
        SecretValidationError: If any mandatory secret is missing or empty.
    """
    env_map = os.environ if env is None else env
    loaded: dict[str, bytearray] = {}
    missing: list[str] = []

    for key_name in required_keys:
        value = _read_secret_candidate(key_name, secrets_dir, env_map)
        if not value:
            missing.append(key_name)
        else:
            loaded[key_name] = bytearray(value.encode("utf-8"))

    if missing:
        raise SecretValidationError(missing_keys=missing)
    return loaded
