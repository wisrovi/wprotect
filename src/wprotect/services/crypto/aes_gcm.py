"""Streaming chunked AES-256-GCM encryption and zero-disk RAM decryption (`WENC` v2)."""

import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from wprotect.dto.model_manifest_entry_dto import ModelManifestEntryDTO
from wprotect.exceptions import IntegrityTamperError, ModelEncryptionError
from wprotect.services.crypto.key_utils import (
    generate_aes_key_hex,
    measure_file_digest_and_size,
    parse_aes_key,
    wipe_buffer,
)
from wprotect.services.crypto.wenc_format import (
    DEFAULT_CHUNK_SIZE,
    WENC_MAGIC,
    encode_preamble,
    inspect_encrypted_header,
    read_and_parse_header,
)
from wprotect.services.crypto.wenc_stream_io import (
    StreamCipherParams,
    decrypt_frames_into_buffer,
    stream_encrypt_chunks,
)


def _write_encrypted_file(
    input_path: Path,
    output_path: Path,
    preamble: bytes,
    params: StreamCipherParams,
) -> tuple[str, int]:
    """Write preamble and encrypted frames while computing the `.enc` SHA-256 digest.

    Args:
        input_path (Path): Source plaintext file path.
        output_path (Path): Destination `.enc` file path.
        preamble (bytes): Serialized `WENC` v2 preamble bytes.
        params (StreamCipherParams): Active stream cipher parameters.

    Returns:
        tuple[str, int]: Encrypted SHA-256 hex digest and total `.enc` byte length.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    enc_hasher = hashlib.sha256()
    with input_path.open("rb") as src_h, output_path.open("wb") as dst_h:
        dst_h.write(preamble)
        enc_hasher.update(preamble)
        total_enc = len(preamble) + stream_encrypt_chunks(src_h, dst_h, params, enc_hasher)
    return enc_hasher.hexdigest(), total_enc


def encrypt_file(
    input_path: Path,
    output_path: Path,
    key: bytes | bytearray | str,
    *,
    model_id: str | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    source_rel_path: str | None = None,
    encrypted_rel_path: str | None = None,
) -> ModelManifestEntryDTO:
    """Encrypt a model file using bounded-RAM streaming AES-256-GCM (`WENC` v2).

    Args:
        input_path (Path): Read-only plaintext model path.
        output_path (Path): Destination `.enc` file path.
        key (bytes | bytearray | str): 256-bit AES key.
        model_id (str | None): Logical identifier bound into AAD (defaults to stem).
        chunk_size (int): Plaintext block size in bytes for streaming AEAD.
        source_rel_path (str | None): Optional relative source path for manifest entry.
        encrypted_rel_path (str | None): Optional relative output path for manifest entry.

    Returns:
        ModelManifestEntryDTO: Cryptographic digests and sizes for the manifest.

    Raises:
        ModelEncryptionError: If `chunk_size <= 0`, key is invalid, or source is missing.
    """
    if chunk_size <= 0:
        raise ModelEncryptionError("chunk_size must be a positive integer.")
    if not input_path.is_file():
        raise ModelEncryptionError(f"Input model file does not exist: {input_path}")

    key_buf = parse_aes_key(key)
    resolved_id = model_id or input_path.stem
    orig_sha256, orig_size = measure_file_digest_and_size(input_path)
    try:
        nonce = os.urandom(12)
        preamble, header_bytes = encode_preamble(
            chunk_size, nonce, resolved_id, orig_sha256, orig_size
        )
        params = StreamCipherParams(
            aesgcm=AESGCM(bytes(key_buf)),
            base_nonce=nonce,
            header_bytes=header_bytes,
            chunk_size=chunk_size,
            orig_size=orig_size,
        )
        enc_sha256, total_enc = _write_encrypted_file(input_path, output_path, preamble, params)
    finally:
        wipe_buffer(key_buf)

    return ModelManifestEntryDTO(
        model_id=resolved_id,
        source_rel_path=source_rel_path or input_path.name,
        encrypted_rel_path=encrypted_rel_path or output_path.name,
        original_sha256=orig_sha256,
        encrypted_sha256=enc_sha256,
        original_size=orig_size,
        encrypted_size=total_enc,
        chunk_size=chunk_size,
    )


def decrypt_to_bytearray(
    encrypted_path: Path,
    key: bytes | bytearray | str,
    expected_model_id: str | None = None,
) -> bytearray:
    """Decrypt and authenticate a `WENC` v2 `.enc` model strictly into a RAM `bytearray`.

    Args:
        encrypted_path (Path): Path to the `.enc` file on read-only storage.
        key (bytes | bytearray | str): 256-bit AES decryption key.
        expected_model_id (str | None): Optional model identifier verified against AAD.

    Returns:
        bytearray: Authenticated plaintext model bytes residing solely in RAM.

    Raises:
        IntegrityTamperError: If any GCM tag, sequence, AAD `model_id`, or SHA-256 fails.
        ModelEncryptionError: If key parsing fails or the `.enc` path is missing.
    """
    if not encrypted_path.is_file():
        raise ModelEncryptionError(f"Encrypted model file not found: {encrypted_path}")

    key_buf = parse_aes_key(key)
    output = bytearray()
    try:
        aesgcm = AESGCM(bytes(key_buf))
        with encrypted_path.open("rb") as handle:
            _, base_nonce, header_bytes, parsed = read_and_parse_header(handle)
            if expected_model_id is not None and parsed.get("model_id") != expected_model_id:
                raise IntegrityTamperError(
                    f"Encrypted model_id '{parsed.get('model_id')}' != '{expected_model_id}'."
                )
            params = StreamCipherParams(
                aesgcm=aesgcm,
                base_nonce=base_nonce,
                header_bytes=header_bytes,
            )
            decrypt_frames_into_buffer(handle, params, output)

        digest = hashlib.sha256(output).hexdigest()
        if len(output) != parsed.get("original_size") or digest != parsed.get("original_sha256"):
            raise IntegrityTamperError("Decrypted payload failed final size or SHA-256 check.")
        return output
    except IntegrityTamperError:
        wipe_buffer(output)
        raise
    finally:
        wipe_buffer(key_buf)


__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "WENC_MAGIC",
    "decrypt_to_bytearray",
    "encrypt_file",
    "generate_aes_key_hex",
    "inspect_encrypted_header",
    "parse_aes_key",
]
