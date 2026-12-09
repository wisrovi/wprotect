"""Safe file-writing, directory staging, and pinned requirements helpers for bundle assembly."""

import re
from pathlib import Path

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.dto.audit_report_dto import AuditReportDTO
from wprotect.dto.runtime_image_decision_dto import RuntimeImageDecisionDTO
from wprotect.exceptions import PathBoundaryError
from wprotect.services.audit.package_catalogs import DEV_ONLY_PACKAGES
from wprotect.services.builder.dockerfile_service import (
    render_launcher_entrypoint,
    render_multistage_dockerfile,
)
from wprotect.services.builder.k8s_eso_service import generate_k8s_manifests
from wprotect.services.builder.supply_chain_service import (
    render_build_and_sign_script,
    render_compile_and_build_script,
    render_encrypt_models_tool,
    render_verify_image_script,
)
from wprotect.services.runtime.integrity_verifier import create_signed_runtime_manifest
from wprotect.utils.tree_guard import assert_safe_destination


def build_pinned_runtime_requirements(source_dir: Path, external_pkgs: list[str]) -> str:
    """Construct strictly `==` pinned `requirements-runtime.txt` excluding dev tools.

    Args:
        source_dir (Path): Original microservice directory.
        external_pkgs (list[str]): Audited external runtime packages.

    Returns:
        str: Pinned requirements file content.
    """
    pinned_map: dict[str, str] = {
        "cryptography": "44.0.2",
        "pydantic": "2.10.6",
        "uvicorn": "0.34.0",
    }
    req_file = source_dir / "requirements.txt"
    if req_file.is_file():
        for raw_line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            cleaned = raw_line.split("#", 1)[0].strip()
            if "==" in cleaned:
                pkg, ver = cleaned.split("==", 1)
                if pkg.strip().lower() not in DEV_ONLY_PACKAGES:
                    pinned_map[pkg.strip()] = ver.strip()

    for pkg in external_pkgs:
        if pkg not in pinned_map and pkg.lower() not in DEV_ONLY_PACKAGES:
            clean_pkg = re.sub(r"[^A-Za-z0-9_.-]", "", pkg)
            if clean_pkg:
                pinned_map[clean_pkg] = "1.0.0"

    return "\n".join(f"{name}=={pinned_map[name]}" for name in sorted(pinned_map)) + "\n"


def write_safe_text(
    rel_path: str,
    content: str,
    protected_dir: Path,
    source_dir: Path,
    *,
    executable: bool = False,
) -> str:
    """Write text strictly inside `protected_dir` after verifying `assert_safe_destination`.

    Args:
        rel_path (str): Relative POSIX destination path.
        content (str): UTF-8 file content to write.
        protected_dir (Path): Authorized `<service>_protected` directory.
        source_dir (Path): Read-only source directory.
        executable (bool): Mark file mode `0o755` when True.

    Returns:
        str: Written relative POSIX path.
    """
    dest = assert_safe_destination(protected_dir / rel_path, protected_dir, source_dir)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    if executable:
        dest.chmod(0o755)
    return rel_path


def prepare_protected_root(
    protected_dir: Path,
    source_dir: Path,
    allow_overwrite: bool,
) -> None:
    """Validate boundaries and enforce overwrite authorization on `protected_dir`.

    Args:
        protected_dir (Path): Target `<service>_protected` path.
        source_dir (Path): Read-only original microservice path.
        allow_overwrite (bool): Explicit overwrite consent flag.

    Raises:
        PathBoundaryError: If `protected_dir` already exists without `allow_overwrite=True`.
    """
    assert_safe_destination(protected_dir / "Dockerfile", protected_dir, source_dir)
    if protected_dir.exists() and any(protected_dir.iterdir()) and not allow_overwrite:
        raise PathBoundaryError(
            f"Protected directory '{protected_dir}' already exists; pass allow_overwrite=True."
        )
    protected_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("src/compiled", "src/security", "launcher", "models", "tools", "k8s"):
        assert_safe_destination(protected_dir / sub, protected_dir, source_dir).mkdir(
            parents=True, exist_ok=True
        )


def build_bundle_text_map(
    source_dir: Path,
    answers: ProtectionAnswers,
    audit: AuditReportDTO,
    img_decision: RuntimeImageDecisionDTO,
    public_key_pem: str,
) -> dict[str, tuple[str, bool]]:
    """Construct the map of relative paths to `(content, is_executable)` pairs.

    Args:
        source_dir (Path): Original read-only microservice directory.
        answers (ProtectionAnswers): Phase 1 configuration answers.
        audit (AuditReportDTO): Phase 2 audit report.
        img_decision (RuntimeImageDecisionDTO): Selected runtime base image.
        public_key_pem (str): Ed25519 PEM public key string.

    Returns:
        dict[str, tuple[str, bool]]: Files to render inside `<service>_protected`.
    """
    build_reqs = "nuitka==4.4.2\ncryptography==44.0.2\npydantic==2.10.6\n"
    text_files: dict[str, tuple[str, bool]] = {
        "launcher/entrypoint.py": (
            render_launcher_entrypoint(public_key_pem, answers.service_port),
            False,
        ),
        "Dockerfile": (render_multistage_dockerfile(img_decision, answers), False),
        ".dockerignore": ("__pycache__/\n*.pyc\n.git/\n.stage_src/\n*.key\n.env\n", False),
        "requirements-runtime.txt": (
            build_pinned_runtime_requirements(source_dir, audit.external_packages),
            False,
        ),
        "requirements-build.txt": (build_reqs, False),
        "tools/encrypt_models.py": (render_encrypt_models_tool(), True),
        "tools/compile_and_build.sh": (render_compile_and_build_script(answers), True),
        "tools/build_and_sign.sh": (render_build_and_sign_script(answers), True),
        "tools/verify_image.sh": (render_verify_image_script(answers), True),
    }
    for k8s_name, k8s_yaml in generate_k8s_manifests(
        answers, audit, img_decision.requires_gpu
    ).items():
        text_files[f"k8s/{k8s_name}"] = (k8s_yaml, False)
    return text_files


def write_manifest_files(
    protected_dir: Path,
    source_dir: Path,
    created: list[str],
    private_key_pem: bytes,
    answers: ProtectionAnswers,
) -> list[str]:
    """Sign runtime artifacts with Ed25519 and persist manifest + signature files.

    Args:
        protected_dir (Path): Target `<service>_protected` directory.
        source_dir (Path): Read-only source directory.
        created (list[str]): Relative file paths generated so far.
        private_key_pem (bytes): Ephemeral Ed25519 signing key.
        answers (ProtectionAnswers): Service metadata configuration.

    Returns:
        list[str]: Relative paths of the written manifest and signature files.
    """
    signable = [p for p in created if p.endswith((".so", ".enc")) or p == "launcher/entrypoint.py"]
    meta = {"service": answers.resolved_service_name(), "version": answers.service_version}
    manifest_bytes, sig_b64 = create_signed_runtime_manifest(
        protected_dir, signable, private_key_pem, meta
    )
    return [
        write_safe_text(
            "integrity_manifest.json", manifest_bytes.decode("utf-8"), protected_dir, source_dir
        ),
        write_safe_text("integrity_manifest.sig", sig_b64 + "\n", protected_dir, source_dir),
    ]
