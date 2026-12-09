"""Standalone CLI engine (`encrypt_models`) for AES-256-GCM model encryption and verification."""

import hashlib
import json
from pathlib import Path

import click

from wprotect.dto.model_manifest_entry_dto import ModelManifestEntryDTO
from wprotect.exceptions import WProtectError
from wprotect.services.crypto.aes_gcm import decrypt_to_bytearray, encrypt_file
from wprotect.services.crypto.encrypt_cli_helpers import collect_input_files, resolve_cli_key
from wprotect.services.crypto.key_utils import wipe_buffer
from wprotect.services.crypto.wenc_format import inspect_encrypted_header


@click.group(name="encrypt-models")
def main() -> None:
    """Encrypt, verify, and test-decrypt AI model artifacts with AES-256-GCM."""


@main.command("encrypt")
@click.option("--input", "input_path", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--output", "output_path", type=click.Path(path_type=Path), required=True)
@click.option("--exclude", multiple=True, help="Glob pattern(s) to exclude.")
@click.option("--manifest-out", type=click.Path(path_type=Path), default=None)
@click.option("--key-file", type=click.Path(path_type=Path), default=None)
@click.option("--key-env", default="MODEL_ENCRYPTION_KEY", show_default=True)
def encrypt_cmd(
    *,
    input_path: Path,
    output_path: Path,
    exclude: tuple[str, ...],
    manifest_out: Path | None,
    key_file: Path | None,
    key_env: str,
) -> None:
    """Encrypt an individual model or directory tree into `.enc` files without touching originals.

    Args:
        input_path (Path): Source file or directory of plaintext models.
        output_path (Path): Destination file or directory for `.enc` outputs.
        exclude (tuple[str, ...]): Glob exclusion patterns.
        manifest_out (Path | None): Optional JSON manifest output path.
        key_file (Path | None): Optional key file path.
        key_env (str): Environment variable name for the AES-256 key.

    Raises:
        click.ClickException: If destination overlaps source or encryption fails.
    """
    if input_path.resolve() == output_path.resolve():
        raise click.ClickException("Output path must not match read-only input path.")

    key_buf = resolve_cli_key(key_file, key_env)
    entries: list[ModelManifestEntryDTO] = []
    try:
        for src_file, rel_posix in collect_input_files(input_path, exclude):
            dst_file = (
                output_path
                if input_path.is_file() and output_path.suffix == ".enc"
                else output_path / f"{rel_posix}.enc"
            )
            enc_rel = dst_file.name if input_path.is_file() else f"{rel_posix}.enc"
            entries.append(
                encrypt_file(
                    src_file,
                    dst_file,
                    key_buf,
                    model_id=rel_posix,
                    source_rel_path=rel_posix,
                    encrypted_rel_path=enc_rel,
                )
            )
    except WProtectError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        wipe_buffer(key_buf)

    if manifest_out is not None:
        manifest_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {"models": [item.model_dump() for item in entries]}
        manifest_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    click.echo(f"Encrypted {len(entries)} model artifact(s) successfully.")


@main.command("verify")
@click.option("--input", "input_path", type=click.Path(exists=True, path_type=Path), required=True)
@click.option(
    "--manifest",
    "manifest_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
)
def verify_cmd(input_path: Path, manifest_path: Path | None) -> None:
    """Verify `.enc` headers and optional SHA-256 manifest digests without writing plaintext.

    Args:
        input_path (Path): Encrypted `.enc` file or directory.
        manifest_path (Path | None): Optional manifest JSON path for SHA-256 comparison.

    Raises:
        click.ClickException: If any `.enc` header or SHA-256 hash mismatches.
    """
    enc_files = [input_path] if input_path.is_file() else sorted(input_path.rglob("*.enc"))
    if not enc_files:
        raise click.ClickException("No .enc files found to verify.")

    expected: dict[str, str] = {}
    if manifest_path is not None:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected = {
            str(row["encrypted_rel_path"]): str(row["encrypted_sha256"])
            for row in data.get("models", [])
        }

    try:
        for enc_file in enc_files:
            inspect_encrypted_header(enc_file)
            if expected:
                rel = (
                    enc_file.name
                    if input_path.is_file()
                    else enc_file.relative_to(input_path).as_posix()
                )
                actual_sha = hashlib.sha256(enc_file.read_bytes()).hexdigest()
                if expected.get(rel) != actual_sha:
                    raise click.ClickException(f"SHA-256 mismatch for artifact: {rel}")
    except WProtectError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Verified {len(enc_files)} encrypted model artifact(s).")


@main.command("test-decrypt")
@click.option("--input", "input_path", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--key-file", type=click.Path(path_type=Path), default=None)
@click.option("--key-env", default="MODEL_ENCRYPTION_KEY", show_default=True)
def test_decrypt_cmd(input_path: Path, key_file: Path | None, key_env: str) -> None:
    """Perform an authenticated trial decryption strictly in RAM and zero buffers immediately.

    Args:
        input_path (Path): Encrypted `.enc` file or directory.
        key_file (Path | None): Optional path to key file.
        key_env (str): Environment variable name for the AES-256 key.

    Raises:
        click.ClickException: If GCM authentication or SHA-256 verification fails.
    """
    enc_files = [input_path] if input_path.is_file() else sorted(input_path.rglob("*.enc"))
    key_buf = resolve_cli_key(key_file, key_env)
    try:
        for enc_file in enc_files:
            plain_buf = decrypt_to_bytearray(enc_file, key_buf)
            wipe_buffer(plain_buf)
    except WProtectError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        wipe_buffer(key_buf)
    click.echo(f"Trial RAM decryption succeeded for {len(enc_files)} artifact(s).")
