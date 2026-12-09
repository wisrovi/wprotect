"""Phase 2 read-only deep microservice audit orchestrator."""

from collections.abc import Sequence
from pathlib import Path

from wprotect.dto.asset_item_dto import AssetItemDTO
from wprotect.dto.audit_report_dto import AuditReportDTO
from wprotect.services.audit.asset_secret_scanner import (
    discover_model_files,
    scan_secrets_in_directory,
)
from wprotect.services.audit.ast_classifier import (
    PythonAuditSummary,
    inspect_python_sources,
    parse_runtime_requirements,
)
from wprotect.utils.tree_guard import TreeGuard


def _detect_shell_entrypoint(source_dir: Path) -> bool:
    """Check whether `start.sh` exists or `Dockerfile` invokes `sh`/`bash`.

    Args:
        source_dir (Path): Read-only microservice root directory.

    Returns:
        bool: True when a shell startup dependency is present.
    """
    if (source_dir / "start.sh").is_file() or (source_dir / "app" / "start.sh").is_file():
        return True
    dockerfile = source_dir / "Dockerfile"
    if dockerfile.is_file():
        text = dockerfile.read_text(encoding="utf-8", errors="ignore")
        return "bash" in text or "start.sh" in text
    return False


def _build_asset_inventory(
    py_summary: PythonAuditSummary,
    external_pkgs: list[str],
    models: list[str],
    secrets_count: int,
    has_shell: bool,
) -> list[AssetItemDTO]:
    """Assemble the unified Phase 2 asset inventory list.

    Args:
        py_summary (PythonAuditSummary): AST classification results.
        external_pkgs (list[str]): Runtime third-party dependency names.
        models (list[str]): Relative model file paths.
        secrets_count (int): Count of detected hardcoded credentials.
        has_shell (bool): Whether a shell startup script was found.

    Returns:
        list[AssetItemDTO]: Structured asset inventory items.
    """
    items: list[AssetItemDTO] = [
        AssetItemDTO(
            element=Path(rel).name,
            relative_path=rel,
            asset_type="Python",
            action="Compile",
            details="Proprietary module compiled to native .so via Nuitka.",
        )
        for rel in py_summary.proprietary_modules
    ]
    items.extend(
        AssetItemDTO(
            element=pkg,
            relative_path="requirements.txt",
            asset_type="Library",
            action="Keep",
            details="External runtime dependency kept outside compiled binary.",
        )
        for pkg in external_pkgs
    )
    items.extend(
        AssetItemDTO(
            element=Path(m_rel).name,
            relative_path=m_rel,
            asset_type="Weights",
            action="Encrypt",
            details="AI model encrypted at rest with AES-256-GCM (.enc).",
        )
        for m_rel in models
    )
    if has_shell:
        items.append(
            AssetItemDTO(
                element="start.sh",
                relative_path="start.sh",
                asset_type="Script",
                action="Adapt",
                details="Replace bash launcher with Distroless Python entrypoint.py.",
            )
        )
    if secrets_count > 0:
        items.append(
            AssetItemDTO(
                element="credentials",
                relative_path="env",
                asset_type="Secret",
                action="Externalize",
                details="Externalize secrets via Kubernetes External Secrets Operator.",
            )
        )
    return items


def audit_microservice(
    source_dir: Path,
    declared_models: Sequence[str] = (),
) -> AuditReportDTO:
    """Execute a complete read-only Phase 2 audit guarded by `TreeGuard`.

    Args:
        source_dir (Path): Original read-only microservice directory.
        declared_models (Sequence[str]): Optional user-declared model paths.

    Returns:
        AuditReportDTO: Inventory, classifications, risks, and source tree digest.
    """
    resolved = source_dir.resolve()
    guard = TreeGuard(resolved)
    py_summary = inspect_python_sources(resolved)
    req_pkgs = parse_runtime_requirements(resolved)
    merged_externals = sorted(set(req_pkgs) | set(py_summary.imported_externals))
    models = discover_model_files(resolved, declared_models)
    secrets = scan_secrets_in_directory(resolved)
    has_shell = _detect_shell_entrypoint(resolved)

    risks: list[str] = []
    limitations: list[str] = []
    if has_shell:
        risks.append("Shell startup script (start.sh/bash) is incompatible with Distroless.")
    if py_summary.has_string_uvicorn_target:
        risks.append("uvicorn.run('module:app') string target requires direct ASGI object binding.")
    if py_summary.has_dynamic_imports:
        risks.append("Dynamic imports detected; verify module inclusion in Nuitka build.")
    if secrets:
        risks.append(f"Detected {len(secrets)} hardcoded credential(s) requiring externalization.")
    if py_summary.uses_gpu:
        limitations.append(
            "GPU inference exposes decrypted weights in RAM/VRAM; "
            "evaluate NVIDIA Confidential Computing."
        )

    assets = _build_asset_inventory(py_summary, merged_externals, models, len(secrets), has_shell)
    guard.verify_untouched()

    return AuditReportDTO(
        source_dir=str(resolved),
        source_tree_sha256=guard.initial_digest,
        framework=py_summary.framework,
        entrypoint_file=py_summary.entrypoint_file,
        proprietary_modules=py_summary.proprietary_modules,
        external_packages=merged_externals,
        model_files=models,
        detected_secrets=secrets,
        assets=assets,
        uses_gpu=py_summary.uses_gpu,
        has_shell_entrypoint=has_shell,
        has_string_uvicorn_target=py_summary.has_string_uvicorn_target,
        risks=risks,
        limitations=limitations,
    )
