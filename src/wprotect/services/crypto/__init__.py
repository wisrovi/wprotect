"""Authenticated AES-256-GCM model encryption and Ed25519 manifest signing services."""

from wprotect.services.crypto.aes_gcm import (
    WENC_MAGIC,
    decrypt_to_bytearray,
    encrypt_file,
    generate_aes_key_hex,
    inspect_encrypted_header,
    parse_aes_key,
)
from wprotect.services.crypto.signing import (
    generate_ed25519_keypair,
    sign_manifest_bytes,
    verify_manifest_bytes,
)

__all__ = [
    "WENC_MAGIC",
    "decrypt_to_bytearray",
    "encrypt_file",
    "generate_aes_key_hex",
    "generate_ed25519_keypair",
    "inspect_encrypted_header",
    "parse_aes_key",
    "sign_manifest_bytes",
    "verify_manifest_bytes",
]
