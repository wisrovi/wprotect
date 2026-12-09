"""Ed25519-signed runtime artifact integrity manifest builder and boot verifier."""

import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wprotect.exceptions import IntegrityTamperError
from wprotect.services.crypto.key_utils import measure_file_digest_and_size
from wprotect.services.crypto.signing import sign_manifest_bytes, verify_manifest_bytes


def create_signed_runtime_manifest(
    root_dir: Path,
    artifact_rel_paths: Sequence[str],
    private_key_pem: bytes,
    metadata: Mapping[str, str] | None = None,
) -> tuple[bytes, str]:
    """Build and sign a canonical SHA-256 manifest covering `.so`, `.enc`, and launcher files.

    Args:
        root_dir (Path): Root bundle directory containing protected runtime artifacts.
        artifact_rel_paths (Sequence[str]): Relative POSIX paths to include in the manifest.
        private_key_pem (bytes): Ed25519 PEM private key used to sign the manifest.
        metadata (Mapping[str, str] | None): Build provenance metadata (commit, version).

    Returns:
        tuple[bytes, str]: Canonical UTF-8 manifest JSON bytes and Base64 signature.

    Raises:
        IntegrityTamperError: If any referenced artifact is missing or signing fails.
    """
    artifacts: dict[str, dict[str, Any]] = {}
    for rel_path in sorted(set(artifact_rel_paths)):
        full_path = root_dir / rel_path
        if not full_path.is_file():
            raise IntegrityTamperError(f"Cannot sign missing runtime artifact: {rel_path}")
        sha256_hex, size_bytes = measure_file_digest_and_size(full_path)
        artifacts[rel_path] = {"sha256": sha256_hex, "size": size_bytes}

    manifest_doc = {
        "artifacts": artifacts,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "metadata": dict(metadata or {}),
        "schema_version": 1,
    }
    manifest_bytes = json.dumps(manifest_doc, indent=2, sort_keys=True).encode("utf-8")
    signature_b64 = sign_manifest_bytes(manifest_bytes, private_key_pem)
    return manifest_bytes, signature_b64


def verify_runtime_artifacts(
    manifest_path: Path,
    signature_path: Path,
    public_key_pem: bytes,
    root_dir: Path,
) -> dict[str, Any]:
    """Authenticate manifest signature and verify SHA-256 hashes of all runtime artifacts.

    Args:
        manifest_path (Path): Path to `integrity_manifest.json`.
        signature_path (Path): Path to `integrity_manifest.sig`.
        public_key_pem (bytes): Embedded Ed25519 PEM public key.
        root_dir (Path): Runtime root directory containing the protected files.

    Returns:
        dict[str, Any]: Parsed and verified manifest dictionary.

    Raises:
        IntegrityTamperError: If signature verification or any file SHA-256 check fails.
    """
    if not manifest_path.is_file() or not signature_path.is_file():
        raise IntegrityTamperError("Missing runtime integrity manifest or signature file.")

    manifest_bytes = manifest_path.read_bytes()
    signature_b64 = signature_path.read_text(encoding="utf-8").strip()
    verify_manifest_bytes(manifest_bytes, signature_b64, public_key_pem)

    try:
        parsed: dict[str, Any] = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityTamperError("Authenticated manifest contains invalid JSON.") from exc

    artifacts = parsed.get("artifacts")
    if not isinstance(artifacts, dict):
        raise IntegrityTamperError("Integrity manifest missing 'artifacts' dictionary.")

    for rel_path, spec in artifacts.items():
        target = root_dir / str(rel_path)
        if not target.is_file():
            raise IntegrityTamperError(f"Protected runtime artifact missing: {rel_path}")
        actual_sha, actual_size = measure_file_digest_and_size(target)
        if actual_sha != spec.get("sha256") or actual_size != spec.get("size"):
            raise IntegrityTamperError(f"Runtime SHA-256 mismatch detected in '{rel_path}'.")
    return parsed
