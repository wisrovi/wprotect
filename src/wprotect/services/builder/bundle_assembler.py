"""Phase 3 isolated `<service>_protected/` bundle assembler guarded by `TreeGuard`."""

import shutil
from dataclasses import dataclass
from pathlib import Path

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.dto.audit_report_dto import AuditReportDTO
from wprotect.dto.model_manifest_entry_dto import ModelManifestEntryDTO
from wprotect.dto.nuitka_capabilities_dto import NuitkaCapabilitiesDTO
from wprotect.dto.runtime_image_decision_dto import RuntimeImageDecisionDTO
from wprotect.services.builder.bundle_io_helpers import (
    build_bundle_text_map,
    prepare_protected_root,
    write_manifest_files,
    write_safe_text,
)
from wprotect.services.builder.dockerfile_service import evaluate_runtime_base_image
from wprotect.services.builder.nuitka_service import compile_module_to_so, probe_nuitka_capabilities
from wprotect.services.crypto.aes_gcm import encrypt_file
from wprotect.services.crypto.signing import generate_ed25519_keypair
from wprotect.utils.tree_guard import TreeGuard, assert_safe_destination


@dataclass(frozen=True)
class BundleAssemblyOutcome:
    """Result returned after generating a parallel `<service>_protected` directory.

    Attributes:
        protected_dir (Path): Canonical path of the generated protected directory.
        manifest_entries (list[ModelManifestEntryDTO]): Encrypted model manifest rows.
        nuitka_capabilities (NuitkaCapabilitiesDTO): Probed Nuitka capabilities.
        runtime_image (RuntimeImageDecisionDTO): Selected runtime base image decision.
        generated_files (list[str]): Relative POSIX paths written under `protected_dir`.
    """

    protected_dir: Path
    manifest_entries: list[ModelManifestEntryDTO]
    nuitka_capabilities: NuitkaCapabilitiesDTO
    runtime_image: RuntimeImageDecisionDTO
    generated_files: list[str]


def _encrypt_bundle_models(
    source_dir: Path,
    protected_dir: Path,
    model_files: list[str],
    encryption_key: bytes | bytearray | str | None,
) -> tuple[list[ModelManifestEntryDTO], list[str]]:
    """Encrypt discovered model files into `models/*.enc` inside `protected_dir`.

    Args:
        source_dir (Path): Read-only microservice root directory.
        protected_dir (Path): Target `<service>_protected` directory.
        model_files (list[str]): Relative model file paths.
        encryption_key (bytes | bytearray | str | None): Optional 256-bit key.

    Returns:
        tuple[list[ModelManifestEntryDTO], list[str]]: Manifest entries and relative paths.
    """
    if encryption_key is None:
        return [], []
    entries: list[ModelManifestEntryDTO] = []
    paths: list[str] = []
    for model_rel in model_files:
        enc_rel = f"models/{model_rel}.enc"
        dst_enc = assert_safe_destination(protected_dir / enc_rel, protected_dir, source_dir)
        entries.append(
            encrypt_file(
                source_dir / model_rel,
                dst_enc,
                encryption_key,
                model_id=model_rel,
                source_rel_path=model_rel,
                encrypted_rel_path=enc_rel,
            )
        )
        paths.append(enc_rel)
    return entries, paths


def _compile_staged_entrypoint(
    source_dir: Path,
    protected_dir: Path,
    entrypoint_file: str,
    answers: ProtectionAnswers,
    caps: NuitkaCapabilitiesDTO,
) -> list[str]:
    """Copy `entrypoint_file` to isolated staging, compile to `.so`, and clean staging.

    Args:
        source_dir (Path): Read-only original directory.
        protected_dir (Path): Target `<service>_protected` directory.
        entrypoint_file (str): Relative entrypoint path.
        answers (ProtectionAnswers): Nuitka license tier settings.
        caps (NuitkaCapabilitiesDTO): Probed Nuitka capabilities.

    Returns:
        list[str]: Relative POSIX paths of generated `.so` extensions.
    """
    entry_src = source_dir / entrypoint_file
    if not entry_src.is_file() or not caps.available:
        return []
    stage_dir = assert_safe_destination(protected_dir / ".stage_src", protected_dir, source_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)
    staged_mod = stage_dir / "application.py"
    shutil.copy2(entry_src, staged_mod)
    so_list = compile_module_to_so(
        staged_mod,
        protected_dir / "src" / "compiled",
        tier=answers.nuitka_tier,
        caps=caps,
    )
    shutil.rmtree(stage_dir, ignore_errors=True)
    return [so.relative_to(protected_dir).as_posix() for so in so_list]


def assemble_protected_bundle(
    answers: ProtectionAnswers,
    audit: AuditReportDTO,
    *,
    encryption_key: bytes | bytearray | str | None = None,
    execute_compile: bool = False,
) -> BundleAssemblyOutcome:
    """Generate the complete isolated `<service>_protected/` bundle under `TreeGuard`.

    Args:
        answers (ProtectionAnswers): Phase 1 configuration answers.
        audit (AuditReportDTO): Phase 2 audit report.
        encryption_key (bytes | bytearray | str | None): Optional 256-bit key for `.enc` models.
        execute_compile (bool): Compile proprietary entrypoint to `.so` when True.

    Returns:
        BundleAssemblyOutcome: Summary of generated files, manifests, and decisions.
    """
    source_dir = answers.source_dir.resolve()
    protected_dir = answers.resolved_protected_dir().resolve()
    guard = TreeGuard(source_dir)
    prepare_protected_root(protected_dir, source_dir, answers.allow_overwrite)

    caps = probe_nuitka_capabilities()
    img_decision = evaluate_runtime_base_image(audit, answers)
    priv_pem, pub_pem = generate_ed25519_keypair()
    entries, created = _encrypt_bundle_models(
        source_dir, protected_dir, audit.model_files, encryption_key
    )
    if execute_compile:
        created.extend(
            _compile_staged_entrypoint(
                source_dir, protected_dir, audit.entrypoint_file, answers, caps
            )
        )

    text_map = build_bundle_text_map(
        source_dir, answers, audit, img_decision, pub_pem.decode("utf-8")
    )
    for rel_path, (content, is_exec) in sorted(text_map.items()):
        created.append(
            write_safe_text(rel_path, content, protected_dir, source_dir, executable=is_exec)
        )

    created.extend(write_manifest_files(protected_dir, source_dir, created, priv_pem, answers))
    guard.verify_untouched()

    return BundleAssemblyOutcome(
        protected_dir=protected_dir,
        manifest_entries=entries,
        nuitka_capabilities=caps,
        runtime_image=img_decision,
        generated_files=sorted(created),
    )
