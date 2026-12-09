"""Binary `WENC` v2 framing, nonce derivation, AAD construction, and header parsing."""

import json
import struct
from pathlib import Path
from typing import Any, BinaryIO

from wprotect.exceptions import IntegrityTamperError

WENC_MAGIC: bytes = b"WENC\x02"
DEFAULT_CHUNK_SIZE: int = 4 * 1024 * 1024
_MAX_HEADER_BYTES: int = 65536


def derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """Derive a unique 96-bit per-chunk nonce via counter XOR on the 64-bit tail.

    Args:
        base_nonce (bytes): Random 12-byte file base nonce.
        chunk_index (int): Zero-based sequential chunk index.

    Returns:
        bytes: Unique 12-byte chunk nonce.
    """
    tail = int.from_bytes(base_nonce[4:], "big") ^ chunk_index
    return base_nonce[:4] + tail.to_bytes(8, "big")


def build_chunk_aad(header_bytes: bytes, chunk_index: int, is_final: bool) -> bytes:
    """Construct per-chunk AEAD associated data binding header, sequence, and end marker.

    Args:
        header_bytes (bytes): Canonical UTF-8 JSON header bytes.
        chunk_index (int): Zero-based sequential chunk index.
        is_final (bool): True when this chunk terminates the stream.

    Returns:
        bytes: Concatenated associated authenticated data bytes.
    """
    return header_bytes + struct.pack(">QB", chunk_index, 1 if is_final else 0)


def encode_preamble(
    chunk_size: int,
    base_nonce: bytes,
    model_id: str,
    orig_sha256: str,
    orig_size: int,
) -> tuple[bytes, bytes]:
    """Serialize the `WENC` v2 binary preamble and canonical JSON header bytes.

    Args:
        chunk_size (int): Plaintext block size in bytes.
        base_nonce (bytes): Random 12-byte base nonce.
        model_id (str): Logical model identifier.
        orig_sha256 (str): Hexadecimal SHA-256 digest of plaintext.
        orig_size (int): Plaintext byte count.

    Returns:
        tuple[bytes, bytes]: Full binary preamble and raw JSON header bytes.
    """
    header_dict = {
        "alg": "AES-256-GCM",
        "model_id": model_id,
        "original_sha256": orig_sha256,
        "original_size": orig_size,
        "version": 2,
    }
    header_bytes = json.dumps(header_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    preamble = (
        WENC_MAGIC
        + struct.pack(">I", chunk_size)
        + base_nonce
        + struct.pack(">I", len(header_bytes))
        + header_bytes
    )
    return preamble, header_bytes


def read_and_parse_header(handle: BinaryIO) -> tuple[int, bytes, bytes, dict[str, Any]]:
    """Read and validate the `WENC` v2 binary preamble from an open stream.

    Args:
        handle (BinaryIO): Readable binary stream positioned at offset zero.

    Returns:
        tuple[int, bytes, bytes, dict[str, Any]]: Chunk size, base nonce, raw header, dict.

    Raises:
        IntegrityTamperError: If the magic, preamble lengths, or JSON fields are invalid.
    """
    preamble = handle.read(25)
    if len(preamble) < 25 or preamble[:5] != WENC_MAGIC:
        raise IntegrityTamperError("Invalid or corrupted WENC v2 magic header.")

    chunk_size = struct.unpack(">I", preamble[5:9])[0]
    base_nonce = preamble[9:21]
    header_len = struct.unpack(">I", preamble[21:25])[0]
    if chunk_size == 0 or header_len == 0 or header_len > _MAX_HEADER_BYTES:
        raise IntegrityTamperError("Invalid WENC v2 header dimensions.")

    header_bytes = handle.read(header_len)
    if len(header_bytes) != header_len:
        raise IntegrityTamperError("Truncated WENC v2 JSON metadata header.")

    try:
        parsed: dict[str, Any] = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityTamperError("Malformed WENC v2 JSON metadata header.") from exc

    if parsed.get("version") != 2 or parsed.get("alg") != "AES-256-GCM":
        raise IntegrityTamperError("Unsupported WENC header version or cipher algorithm.")
    return chunk_size, base_nonce, header_bytes, parsed


def inspect_encrypted_header(encrypted_path: Path) -> dict[str, Any]:
    """Read public metadata from a `.enc` file header without decrypting weights.

    Args:
        encrypted_path (Path): Path to the `.enc` model file.

    Returns:
        dict[str, Any]: Parsed header metadata dictionary.

    Raises:
        IntegrityTamperError: If the file header is malformed or truncated.
    """
    with encrypted_path.open("rb") as handle:
        _, _, _, parsed = read_and_parse_header(handle)
    return parsed
