"""Helper functions for the standalone `encrypt-models` Click CLI."""

import fnmatch
import os
from pathlib import Path

import click

from wprotect.exceptions import WProtectError
from wprotect.services.crypto.key_utils import parse_aes_key


def resolve_cli_key(key_file: Path | None, key_env: str) -> bytearray:
    """Load and parse the 256-bit AES key from `--key-file` or environment variable.

    Args:
        key_file (Path | None): Optional path to a secret file containing the key.
        key_env (str): Environment variable name holding the key when `key_file` is None.

    Returns:
        bytearray: Validated 32-byte mutable key buffer.

    Raises:
        click.ClickException: If no key is provided or key validation fails.
    """
    if key_file is not None:
        if not key_file.is_file():
            raise click.ClickException(f"Key file not found: {key_file}")
        raw_value = key_file.read_text(encoding="utf-8").strip()
    else:
        raw_value = os.environ.get(key_env, "").strip()

    if not raw_value:
        raise click.ClickException(f"Missing encryption key: set {key_env} or pass --key-file.")
    try:
        return parse_aes_key(raw_value)
    except WProtectError as exc:
        raise click.ClickException(str(exc)) from exc


def is_excluded_file(rel_posix: str, filename: str, patterns: tuple[str, ...]) -> bool:
    """Return True if a relative path or filename matches any glob exclusion pattern.

    Args:
        rel_posix (str): Relative POSIX file path.
        filename (str): Base filename.
        patterns (tuple[str, ...]): Glob exclusion patterns.

    Returns:
        bool: True when excluded.
    """
    return any(
        fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(filename, pat) for pat in patterns
    )


def collect_input_files(input_path: Path, exclude: tuple[str, ...]) -> list[tuple[Path, str]]:
    """Collect single or recursive model files along with relative POSIX paths.

    Args:
        input_path (Path): Input model file or root directory.
        exclude (tuple[str, ...]): Glob patterns to skip.

    Returns:
        list[tuple[Path, str]]: Sorted `(absolute_path, relative_posix)` pairs.
    """
    if input_path.is_file():
        return [(input_path, input_path.name)]

    collected: list[tuple[Path, str]] = []
    for root, dirs, files in os.walk(input_path):
        dirs.sort()
        for fname in sorted(files):
            full = Path(root) / fname
            rel_posix = full.relative_to(input_path).as_posix()
            if not is_excluded_file(rel_posix, fname, exclude) and not fname.endswith(".enc"):
                collected.append((full, rel_posix))
    return collected
