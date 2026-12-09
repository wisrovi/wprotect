"""Low-level authenticated chunk frame read/write streaming helpers for `WENC` v2."""

import struct
from dataclasses import dataclass
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from wprotect.exceptions import IntegrityTamperError
from wprotect.services.crypto.wenc_format import build_chunk_aad, derive_chunk_nonce


@dataclass(frozen=True)
class StreamCipherParams:
    """Parameters governing per-chunk AEAD frame encryption or decryption.

    Attributes:
        aesgcm (AESGCM): Initialized AES-256-GCM cipher instance.
        base_nonce (bytes): Random 12-byte file base nonce.
        header_bytes (bytes): Raw UTF-8 JSON header bytes bound into AAD.
        chunk_size (int): Maximum plaintext bytes per frame.
        orig_size (int): Total expected plaintext byte count.
    """

    aesgcm: AESGCM
    base_nonce: bytes
    header_bytes: bytes
    chunk_size: int = 0
    orig_size: int = 0


def stream_encrypt_chunks(
    src_h: BinaryIO,
    dst_h: BinaryIO,
    params: StreamCipherParams,
    enc_hasher: Any,
) -> int:
    """Encrypt plaintext stream in bounded chunks and write authenticated frames.

    Args:
        src_h (BinaryIO): Open readable plaintext stream.
        dst_h (BinaryIO): Open writable `.enc` stream.
        params (StreamCipherParams): Cipher, nonce, header, and size parameters.
        enc_hasher (Any): Incremental SHA-256 hasher for the `.enc` stream.

    Returns:
        int: Total encrypted frame bytes written.
    """
    written = 0
    processed = 0
    chunk_idx = 0
    while True:
        plain_chunk = src_h.read(params.chunk_size)
        processed += len(plain_chunk)
        is_final = processed >= params.orig_size
        nonce = derive_chunk_nonce(params.base_nonce, chunk_idx)
        aad = build_chunk_aad(params.header_bytes, chunk_idx, is_final)
        ciphertext = params.aesgcm.encrypt(nonce, plain_chunk, aad)
        frame = struct.pack(">IB", len(ciphertext), 1 if is_final else 0) + ciphertext
        dst_h.write(frame)
        enc_hasher.update(frame)
        written += len(frame)
        chunk_idx += 1
        if is_final:
            break
    return written


def decrypt_frames_into_buffer(
    handle: BinaryIO,
    params: StreamCipherParams,
    output: bytearray,
) -> None:
    """Read, authenticate, and append sequential AEAD frames into `output`.

    Args:
        handle (BinaryIO): Open `.enc` binary stream positioned at first chunk frame.
        params (StreamCipherParams): Cipher, base nonce, and raw JSON header bytes.
        output (bytearray): Destination mutable RAM buffer.

    Raises:
        IntegrityTamperError: On truncation, invalid GCM tag, or trailing bytes.
    """
    chunk_idx = 0
    saw_final = False
    while not saw_final:
        frame_hdr = handle.read(5)
        if len(frame_hdr) != 5:
            raise IntegrityTamperError("Truncated encrypted frame header.")
        cipher_len, final_flag = struct.unpack(">IB", frame_hdr)
        if cipher_len < 16 or final_flag not in (0, 1):
            raise IntegrityTamperError("Invalid encrypted frame metadata.")
        ciphertext = handle.read(cipher_len)
        if len(ciphertext) != cipher_len:
            raise IntegrityTamperError("Truncated encrypted frame payload.")
        is_final = final_flag == 1
        nonce = derive_chunk_nonce(params.base_nonce, chunk_idx)
        aad = build_chunk_aad(params.header_bytes, chunk_idx, is_final)
        try:
            output.extend(params.aesgcm.decrypt(nonce, ciphertext, aad))
        except InvalidTag as exc:
            raise IntegrityTamperError(f"AES-256-GCM tag failed at chunk {chunk_idx}.") from exc
        saw_final = is_final
        chunk_idx += 1

    if handle.read(1):
        raise IntegrityTamperError("Unexpected trailing bytes after final authenticated chunk.")
