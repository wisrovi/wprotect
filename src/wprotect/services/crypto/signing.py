"""Ed25519 asymmetric key generation, signing, and verification for integrity manifests."""

import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from wprotect.exceptions import IntegrityTamperError


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh Ed25519 private/public PEM keypair for manifest signing.

    Returns:
        tuple[bytes, bytes]: Tuple of `(private_key_pem, public_key_pem)` byte strings.
    """
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def sign_manifest_bytes(payload: bytes, private_key_pem: bytes) -> str:
    """Sign canonical manifest bytes using an Ed25519 PEM private key.

    Args:
        payload (bytes): Raw manifest bytes to sign.
        private_key_pem (bytes): PKCS8 PEM-encoded Ed25519 private key.

    Returns:
        str: ASCII Base64-encoded 64-byte Ed25519 signature.

    Raises:
        IntegrityTamperError: If the private key is not a valid Ed25519 PEM key.
    """
    try:
        loaded = serialization.load_pem_private_key(private_key_pem, password=None)
    except ValueError as exc:
        raise IntegrityTamperError("Invalid Ed25519 private key PEM.") from exc

    if not isinstance(loaded, Ed25519PrivateKey):
        raise IntegrityTamperError("Provided private key is not an Ed25519 key.")

    signature = loaded.sign(payload)
    return base64.b64encode(signature).decode("ascii")


def verify_manifest_bytes(payload: bytes, signature_b64: str, public_key_pem: bytes) -> None:
    """Verify an Ed25519 Base64 signature over `payload` using a PEM public key.

    Args:
        payload (bytes): Raw manifest bytes to authenticate.
        signature_b64 (str): Base64-encoded Ed25519 signature string.
        public_key_pem (bytes): SubjectPublicKeyInfo PEM-encoded Ed25519 public key.

    Raises:
        IntegrityTamperError: If key parsing, Base64 decoding, or Ed25519 verification fails.
    """
    try:
        loaded = serialization.load_pem_public_key(public_key_pem)
    except ValueError as exc:
        raise IntegrityTamperError("Invalid Ed25519 public key PEM.") from exc

    if not isinstance(loaded, Ed25519PublicKey):
        raise IntegrityTamperError("Provided public key is not an Ed25519 key.")

    try:
        raw_sig = base64.b64decode(signature_b64.strip(), validate=True)
    except binascii.Error as exc:
        raise IntegrityTamperError("Malformed Base64 manifest signature.") from exc

    try:
        loaded.verify(raw_sig, payload)
    except InvalidSignature as exc:
        raise IntegrityTamperError("Manifest Ed25519 signature verification failed.") from exc
