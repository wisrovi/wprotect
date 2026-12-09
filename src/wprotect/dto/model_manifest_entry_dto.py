"""Manifest entry DTO for encrypted AI model artifacts."""

from pydantic import BaseModel, ConfigDict


class ModelManifestEntryDTO(BaseModel):
    """Cryptographic metadata describing a single AES-256-GCM encrypted model file.

    Attributes:
        model_id (str): Logical identifier bound into the AEAD associated data.
        source_rel_path (str): Relative path of the original plaintext model file.
        encrypted_rel_path (str): Relative path of the generated `.enc` artifact.
        original_sha256 (str): Hexadecimal SHA-256 digest of the plaintext model.
        encrypted_sha256 (str): Hexadecimal SHA-256 digest of the `.enc` file.
        original_size (int): Plaintext byte length.
        encrypted_size (int): Encrypted `.enc` file byte length.
        chunk_size (int): Plaintext chunk size in bytes used during streaming AEAD.
    """

    model_config = ConfigDict(validate_assignment=True)

    model_id: str
    source_rel_path: str
    encrypted_rel_path: str
    original_sha256: str
    encrypted_sha256: str
    original_size: int
    encrypted_size: int
    chunk_size: int
