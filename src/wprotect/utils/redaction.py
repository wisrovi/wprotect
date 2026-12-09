"""Sensitive value scrubbing and credential line masking helpers."""

import re
from collections.abc import Sequence

_CREDENTIAL_KEY_PATTERN = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ENCRYPTION_KEY|AUTH)",
    re.IGNORECASE,
)


def redact_sensitive_text(text: str, sensitive_values: Sequence[str]) -> str:
    """Replace known sensitive values in arbitrary log or exception text with `[REDACTED]`.

    Args:
        text (str): Input string that may contain secret substrings.
        sensitive_values (Sequence[str]): Secret values to scrub when non-empty.

    Returns:
        str: Sanitized text with all sensitive substrings replaced.
    """
    sanitized = text
    ordered = sorted(
        (val for val in sensitive_values if val and len(val) >= 4),
        key=len,
        reverse=True,
    )
    for secret in ordered:
        sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


def mask_credential_assignment(line: str) -> str:
    """Mask the value side of a `KEY=VALUE` assignment when `KEY` looks sensitive.

    Args:
        line (str): Raw configuration or environment assignment line.

    Returns:
        str: Masked `KEY=<REDACTED>` string if sensitive, otherwise original line.
    """
    stripped = line.strip()
    if "=" not in stripped or stripped.startswith("#"):
        return line
    key_part, _ = stripped.split("=", 1)
    if _CREDENTIAL_KEY_PATTERN.search(key_part):
        return f"{key_part.strip()}=<REDACTED>"
    return line
