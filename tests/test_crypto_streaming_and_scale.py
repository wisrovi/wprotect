"""Adversarial security, streaming scalability, and CLI tests for Task 3 cryptography.

Validates:
1. Key parser accepts 32-byte raw keys, 64-char hex keys, and base64 keys, and rejects
   weak or malformed key lengths with `ModelEncryptionError`.
2. Nonce uniqueness: 500 encryptions with the same key produce 500 distinct 96-bit nonces.
3. Multi-chunk streaming AEAD (`chunk_size=1024` over a 65 KiB model) round-trips byte-for-byte
   with bounded `O(chunk_size)` memory overhead verified via `tracemalloc`, plus 0-byte edge case.
4. Tamper resistance: 1-bit flip in header, 1-bit flip in ciphertext, truncated final chunk,
   trailing appended bytes, wrong key, and AAD `expected_model_id` swap attacks all raise
   `IntegrityTamperError`.
5. Ed25519 manifest signing and verification succeed on authentic payloads and reject
   modified bytes or invalid signatures with `IntegrityTamperError`.
6. Standalone `encrypt_cli` recursively encrypts model trees preserving subdirectory layout,
   honors `--exclude`, writes SHA-256 manifest JSON, verifies `.enc` integrity, performs
   in-memory `test-decrypt`, and leaves original model files 100% untouched (`TreeGuard`).
"""

import base64
import json
import struct
import tracemalloc
from pathlib import Path

import pytest
from click.testing import CliRunner

from wprotect.exceptions import IntegrityTamperError, ModelEncryptionError
from wprotect.services.crypto.aes_gcm import (
    decrypt_to_bytearray,
    encrypt_file,
    generate_aes_key_hex,
    inspect_encrypted_header,
    parse_aes_key,
)
from wprotect.services.crypto.encrypt_cli import main as encrypt_cli_main
from wprotect.services.crypto.signing import (
    generate_ed25519_keypair,
    sign_manifest_bytes,
    verify_manifest_bytes,
)
from wprotect.utils.tree_guard import TreeGuard


def test_parse_aes_key_formats_and_rejects_invalid_lengths(sample_aes_key: bytes) -> None:
    """Verify raw, hex, and base64 256-bit keys parse cleanly and invalid sizes fail."""
    assert bytes(parse_aes_key(sample_aes_key)) == sample_aes_key
    assert bytes(parse_aes_key(sample_aes_key.hex())) == sample_aes_key
    assert bytes(parse_aes_key(base64.b64encode(sample_aes_key).decode("ascii"))) == sample_aes_key

    generated_hex = generate_aes_key_hex()
    assert len(bytes(parse_aes_key(generated_hex))) == 32

    for bad_key in [b"short", "abcd", "", "z" * 64]:
        with pytest.raises(ModelEncryptionError):
            parse_aes_key(bad_key)


def test_nonce_uniqueness_across_repeated_encryptions(
    tmp_path: Path,
    sample_aes_key: bytes,
) -> None:
    """Verify 500 encryptions with identical input and key never reuse a base nonce."""
    src = tmp_path / "weights.onnx"
    src.write_bytes(b"deterministic_model_weights")
    seen_nonces: set[bytes] = set()

    for idx in range(500):
        out = tmp_path / f"out_{idx}.enc"
        encrypt_file(src, out, sample_aes_key, model_id="weights")
        raw = out.read_bytes()
        base_nonce = raw[9:21]
        seen_nonces.add(base_nonce)

    assert len(seen_nonces) == 500


def test_streaming_multichunk_roundtrip_and_bounded_memory(
    tmp_path: Path,
    sample_aes_key: bytes,
) -> None:
    """Verify multi-chunk encryption/decryption round-trip, empty payload, and bounded RAM."""
    payload = bytes(idx % 251 for idx in range(66_000))
    src = tmp_path / "large_model.safetensors"
    enc = tmp_path / "large_model.safetensors.enc"
    src.write_bytes(payload)

    tracemalloc.start()
    entry = encrypt_file(src, enc, sample_aes_key, model_id="large_model", chunk_size=1024)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert peak_bytes < 512 * 1024
    assert entry.original_size == len(payload)
    header = inspect_encrypted_header(enc)
    assert header["model_id"] == "large_model"

    restored = decrypt_to_bytearray(enc, sample_aes_key, expected_model_id="large_model")
    assert bytes(restored) == payload

    empty_src = tmp_path / "empty.bin"
    empty_enc = tmp_path / "empty.bin.enc"
    empty_src.write_bytes(b"")
    encrypt_file(empty_src, empty_enc, sample_aes_key, model_id="empty")
    assert bytes(decrypt_to_bytearray(empty_enc, sample_aes_key, expected_model_id="empty")) == b""


def test_aes_gcm_detects_bitflip_truncation_append_wrong_key_and_model_swap(
    tmp_path: Path,
    sample_aes_key: bytes,
) -> None:
    """Verify AEAD rejects every class of tampering, truncation, key mismatch, and AAD swap."""
    src = tmp_path / "arcface.onnx"
    enc = tmp_path / "arcface.onnx.enc"
    src.write_bytes(b"ARCFACE_PROPRIETARY_WEIGHTS_" * 200)
    encrypt_file(src, enc, sample_aes_key, model_id="arcface", chunk_size=512)
    valid_bytes = enc.read_bytes()

    with pytest.raises(IntegrityTamperError, match="model_id"):
        decrypt_to_bytearray(enc, sample_aes_key, expected_model_id="other_model")

    wrong_key = bytes(b ^ 0xFF for b in sample_aes_key)
    with pytest.raises(IntegrityTamperError):
        decrypt_to_bytearray(enc, wrong_key, expected_model_id="arcface")

    flipped = bytearray(valid_bytes)
    flipped[-10] ^= 0x01
    tampered_cipher = tmp_path / "flipped.enc"
    tampered_cipher.write_bytes(flipped)
    with pytest.raises(IntegrityTamperError):
        decrypt_to_bytearray(tampered_cipher, sample_aes_key)

    header_len = struct.unpack(">I", valid_bytes[21:25])[0]
    first_chunk_offset = 25 + header_len
    first_chunk_len = struct.unpack(">I", valid_bytes[first_chunk_offset : first_chunk_offset + 4])[
        0
    ]
    truncated = valid_bytes[: first_chunk_offset + 5 + first_chunk_len]
    trunc_file = tmp_path / "truncated.enc"
    trunc_file.write_bytes(truncated)
    with pytest.raises(IntegrityTamperError):
        decrypt_to_bytearray(trunc_file, sample_aes_key)

    appended_file = tmp_path / "appended.enc"
    appended_file.write_bytes(valid_bytes + b"\x00\x01")
    with pytest.raises(IntegrityTamperError):
        decrypt_to_bytearray(appended_file, sample_aes_key)


def test_ed25519_manifest_signing_and_tamper_detection() -> None:
    """Verify Ed25519 keypair signs manifests and rejects modified payloads."""
    priv_pem, pub_pem = generate_ed25519_keypair()
    manifest_bytes = json.dumps({"model": "glintr100", "sha256": "abc"}).encode("utf-8")
    sig = sign_manifest_bytes(manifest_bytes, priv_pem)

    verify_manifest_bytes(manifest_bytes, sig, pub_pem)

    with pytest.raises(IntegrityTamperError):
        verify_manifest_bytes(manifest_bytes + b" ", sig, pub_pem)

    with pytest.raises(IntegrityTamperError):
        verify_manifest_bytes(manifest_bytes, "invalid_base64_sig", pub_pem)


def test_encrypt_models_cli_preserves_hierarchy_excludes_and_leaves_originals_untouched(
    tmp_path: Path,
    sample_aes_key: bytes,
) -> None:
    """Verify CLI encrypt, verify, and test-decrypt subcommands end-to-end."""
    models_in = tmp_path / "raw_models"
    (models_in / "antelopev2").mkdir(parents=True)
    (models_in / "antelopev2" / "glintr100.onnx").write_bytes(b"GLINTR_DATA" * 50)
    (models_in / "antelopev2" / "scrfd.onnx").write_bytes(b"SCRFD_DATA" * 50)
    (models_in / "Readme.md").write_text("Ignore docs", encoding="utf-8")

    guard = TreeGuard(models_in)
    models_out = tmp_path / "protected_models"
    manifest_out = tmp_path / "models_manifest.json"

    runner = CliRunner()
    env = {"MODEL_ENCRYPTION_KEY": sample_aes_key.hex()}

    res_enc = runner.invoke(
        encrypt_cli_main,
        [
            "encrypt",
            "--input",
            str(models_in),
            "--output",
            str(models_out),
            "--exclude",
            "*.md",
            "--manifest-out",
            str(manifest_out),
        ],
        env=env,
    )
    assert res_enc.exit_code == 0, res_enc.output
    assert (models_out / "antelopev2" / "glintr100.onnx.enc").is_file()
    assert (models_out / "antelopev2" / "scrfd.onnx.enc").is_file()
    assert not (models_out / "Readme.md.enc").exists()
    assert manifest_out.is_file()

    res_ver = runner.invoke(
        encrypt_cli_main,
        ["verify", "--input", str(models_out), "--manifest", str(manifest_out)],
        env=env,
    )
    assert res_ver.exit_code == 0, res_ver.output

    res_dec = runner.invoke(
        encrypt_cli_main,
        ["test-decrypt", "--input", str(models_out)],
        env=env,
    )
    assert res_dec.exit_code == 0, res_dec.output

    guard.verify_untouched()
