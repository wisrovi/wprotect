"""AES-256 key parsing, generation, RAM wiping, and streaming file digest helpers."""

import base64
import binascii
import ctypes
import hashlib
import os
from pathlib import Path

from wprotect.exceptions import ModelEncryptionError


def wipe_buffer(buf: bytearray) -> None:
    """Zero a mutable bytearray in-place using `ctypes.memset`.

    Args:
        buf (bytearray): Mutable buffer whose bytes will be overwritten with zero.
    """
    if len(buf) > 0:
        char_array = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(char_array, 0, len(buf))


def generate_aes_key_hex() -> str:
    """Generate a cryptographically random 256-bit AES key as 64 hexadecimal chars.

    Returns:
        str: Hexadecimal 256-bit AES key string.
    """
    return os.urandom(32).hex()


def parse_aes_key(raw_key: bytes | bytearray | str) -> bytearray:
    """Parse a 256-bit AES key from raw 32 bytes, 64-char hex, or Base64 text.

    Args:
        raw_key (bytes | bytearray | str): Input key material.

    Returns:
        bytearray: Mutable 32-byte AES-256 key buffer.

    Raises:
        ModelEncryptionError: If the key cannot be decoded to exactly 32 bytes.
    """
    if isinstance(raw_key, (bytes, bytearray)):
        if len(raw_key) != 32:
            raise ModelEncryptionError("Binary AES-256 key must be exactly 32 bytes.")
        return bytearray(raw_key)

    cleaned = raw_key.strip()
    if not cleaned:
        raise ModelEncryptionError("AES-256 key string is empty.")

    if len(cleaned) == 64:
        try:
            return bytearray(bytes.fromhex(cleaned))
        except ValueError as exc:
            raise ModelEncryptionError("Invalid hexadecimal AES-256 key format.") from exc

    try:
        padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ModelEncryptionError("Invalid Base64 AES-256 key format.") from exc

    if len(decoded) != 32:
        raise ModelEncryptionError("Decoded AES-256 key must be exactly 32 bytes.")
    return bytearray(decoded)


def measure_file_digest_and_size(path: Path) -> tuple[str, int]:
    """Stream-hash a file in 64 KiB blocks without loading the whole file into memory.

    Args:
        path (Path): Input file path to measure.

    Returns:
        tuple[str, int]: Hexadecimal SHA-256 digest and total byte size.
    """
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            block = handle.read(65536)
            if not block:
                break
            hasher.update(block)
            size += len(block)
    return hasher.hexdigest(), size
