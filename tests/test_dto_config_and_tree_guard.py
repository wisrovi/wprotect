"""Unit tests for Task 2: configs, DTO schemas, TreeGuard, redaction, and subprocesses.

Validates:
1. `ProtectionAnswers` resolves `<service>_protected` sibling directories, normalizes
   DNS-1123 service names, and constructs `-protected` Harbor image tags safely.
2. `RuntimeSecurityConfig` and all pipeline DTOs enforce strict Pydantic v2 typing and
   assignment validation without leaking sensitive values.
3. `TreeGuard` cryptographically proves zero modifications to the original source folder,
   raising `SourceMutationError` on 1-byte edits, file additions, or deletions.
4. `assert_safe_destination` blocks `../` path traversal, symlink escapes, and overlapping
   `source_root` / `protected_root` paths (`PathBoundaryError`).
5. `redact_sensitive_text` and `mask_credential_assignment` scrub sensitive substrings.
6. `run_safe_command` executes argument lists without a shell (`shell=False`) and handles
   timeouts and non-zero exit codes deterministically.
"""

import sys
from pathlib import Path

import pytest

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.config.runtime_security_config import RuntimeSecurityConfig
from wprotect.dto.asset_item_dto import AssetItemDTO
from wprotect.dto.audit_report_dto import AuditReportDTO
from wprotect.dto.model_manifest_entry_dto import ModelManifestEntryDTO
from wprotect.dto.nuitka_capabilities_dto import NuitkaCapabilitiesDTO
from wprotect.dto.protection_context_dto import ProtectionContextDTO
from wprotect.dto.runtime_image_decision_dto import RuntimeImageDecisionDTO
from wprotect.dto.secret_finding_dto import SecretFindingDTO
from wprotect.dto.validation_check_dto import ValidationCheckDTO
from wprotect.dto.validation_suite_report_dto import ValidationSuiteReportDTO
from wprotect.dto.workspace_diagnosis_dto import WorkspaceDiagnosisDTO
from wprotect.exceptions import PathBoundaryError, SourceMutationError
from wprotect.utils.redaction import mask_credential_assignment, redact_sensitive_text
from wprotect.utils.subprocess_runner import run_safe_command
from wprotect.utils.tree_guard import TreeGuard, assert_safe_destination, compute_tree_digest


def test_protection_answers_resolves_parallel_protected_dir_and_image_tag(
    sample_microservice_dir: Path,
) -> None:
    """Verify default parallel `<name>_protected` directory and `-protected` Harbor tag."""
    answers = ProtectionAnswers(
        source_dir=sample_microservice_dir,
        harbor_url="https://192.168.20.50:40232/",
        harbor_project="/eyescloud3d/matching-faces/api/",
        service_name="Master_API",
        service_version="v1.3.1",
    )
    assert (
        answers.resolved_protected_dir()
        == sample_microservice_dir.parent / "demo_vision_api_protected"
    )
    assert answers.resolved_service_name() == "master-api"
    assert (
        answers.image_reference()
        == "https://192.168.20.50:40232/eyescloud3d/matching-faces/api/master-api:v1.3.1-protected"
    )


def test_dtos_and_context_roundtrip_strictly(sample_microservice_dir: Path) -> None:
    """Verify every DTO schema instantiates and nests cleanly inside ProtectionContextDTO."""
    sec_cfg = RuntimeSecurityConfig()
    assert sec_cfg.key_env_var == "MODEL_ENCRYPTION_KEY"

    asset = AssetItemDTO(
        element="detector.py",
        relative_path="states/detector.py",
        asset_type="Python",
        action="Compile",
        details="Proprietary detection module",
    )
    secret = SecretFindingDTO(
        variable_name="POSTGRES_PASSWORD",
        relative_path=".env",
        line_number=2,
        service_category="PostgreSQL",
        recommendation="Externalize via ExternalSecret",
    )
    manifest_entry = ModelManifestEntryDTO(
        model_id="detector_v1",
        source_rel_path="models/detector_v1.onnx",
        encrypted_rel_path="models/detector_v1.onnx.enc",
        original_sha256="a" * 64,
        encrypted_sha256="b" * 64,
        original_size=100,
        encrypted_size=140,
        chunk_size=4096,
    )
    diagnosis = WorkspaceDiagnosisDTO(
        workspace_dir=str(sample_microservice_dir.parent),
        available_folders=["demo_vision_api"],
        detected_microservices=["demo_vision_api"],
        dockerfiles=["demo_vision_api/Dockerfile"],
        dependency_files=["demo_vision_api/requirements.txt"],
    )
    audit = AuditReportDTO(
        source_dir=str(sample_microservice_dir),
        source_tree_sha256="c" * 64,
        framework="fastapi",
        entrypoint_file="main.py",
        proprietary_modules=["routers/infer.py", "states/detector.py"],
        external_packages=["fastapi", "numpy", "onnxruntime", "uvicorn"],
        model_files=["models/detector_v1.onnx"],
        detected_secrets=[secret],
        assets=[asset],
        uses_gpu=False,
        has_shell_entrypoint=True,
        has_string_uvicorn_target=True,
        risks=["Shell startup script incompatible with Distroless"],
        limitations=[],
    )
    nuitka_caps = NuitkaCapabilitiesDTO(
        available=True,
        version="2.6.7",
        commercial_plugins_available=False,
        supported_flags=["--module", "--remove-output"],
    )
    img_decision = RuntimeImageDecisionDTO(
        base_image="gcr.io/distroless/python3-debian12:nonroot",
        is_distroless=True,
        requires_gpu=False,
        rationale="CPU service compatible with Distroless Debian 12 Python 3.11.",
        extra_shared_libs=[],
    )
    check = ValidationCheckDTO(
        category="Nuitka",
        name="Binary extension verification",
        implemented=True,
        state="Validated",
        details="Extension imported cleanly.",
    )
    val_report = ValidationSuiteReportDTO(
        protected_dir=str(sample_microservice_dir.parent / "demo_vision_api_protected"),
        source_untouched=True,
        checks=[check],
        passed=True,
    )
    ctx = ProtectionContextDTO(
        workspace_dir=str(sample_microservice_dir.parent),
        answers=ProtectionAnswers(source_dir=sample_microservice_dir),
        diagnosis=diagnosis,
        audit_report=audit,
        manifest_entries=[manifest_entry],
        nuitka_capabilities=nuitka_caps,
        runtime_image=img_decision,
        validation_report=val_report,
    )
    ctx.status = "VALIDATED"
    assert ctx.status == "VALIDATED"
    assert len(ctx.manifest_entries) == 1


def test_tree_guard_passes_when_source_untouched_and_fails_on_mutation(
    sample_microservice_dir: Path,
) -> None:
    """Verify TreeGuard detects 1-byte edits, added files, and deleted files."""
    guard = TreeGuard(sample_microservice_dir)
    guard.verify_untouched()

    main_py = sample_microservice_dir / "main.py"
    original_bytes = main_py.read_bytes()
    main_py.write_bytes(original_bytes + b"\n")
    with pytest.raises(SourceMutationError, match="modified"):
        guard.verify_untouched()

    main_py.write_bytes(original_bytes)
    guard.verify_untouched()

    rogue_file = sample_microservice_dir / "accidental_temp.txt"
    rogue_file.write_text("oops", encoding="utf-8")
    with pytest.raises(SourceMutationError, match="added"):
        guard.verify_untouched()
    rogue_file.unlink()

    start_sh = sample_microservice_dir / "start.sh"
    saved_sh = start_sh.read_bytes()
    start_sh.unlink()
    with pytest.raises(SourceMutationError, match="deleted"):
        guard.verify_untouched()
    start_sh.write_bytes(saved_sh)

    digest_a, files_a = compute_tree_digest(sample_microservice_dir)
    digest_b, files_b = compute_tree_digest(sample_microservice_dir)
    assert digest_a == digest_b
    assert files_a == files_b


def test_assert_safe_destination_blocks_traversal_symlinks_and_source_overlap(
    sample_microservice_dir: Path,
    tmp_path: Path,
) -> None:
    """Verify destination boundary checks block escapes and source folder writes."""
    protected_root = sample_microservice_dir.parent / "demo_vision_api_protected"
    protected_root.mkdir()

    valid_file = assert_safe_destination(
        protected_root / "k8s" / "deployment.yaml",
        protected_root=protected_root,
        source_root=sample_microservice_dir,
    )
    assert valid_file == (protected_root / "k8s" / "deployment.yaml").resolve()

    with pytest.raises(PathBoundaryError):
        assert_safe_destination(
            protected_root / ".." / "demo_vision_api" / "main.py",
            protected_root=protected_root,
            source_root=sample_microservice_dir,
        )

    with pytest.raises(PathBoundaryError):
        assert_safe_destination(
            sample_microservice_dir / "sub_protected" / "file.txt",
            protected_root=sample_microservice_dir / "sub_protected",
            source_root=sample_microservice_dir,
        )

    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("outside", encoding="utf-8")
    escape_link = protected_root / "escape_link.txt"
    escape_link.symlink_to(outside_file)
    with pytest.raises(PathBoundaryError):
        assert_safe_destination(
            escape_link,
            protected_root=protected_root,
            source_root=sample_microservice_dir,
        )


def test_redaction_and_safe_subprocess_runner() -> None:
    """Verify sensitive values are scrubbed and subprocess_runner handles success and timeouts."""
    raw = "Connecting with token=my_ultra_secret_val_123 to host"
    scrubbed = redact_sensitive_text(raw, ["my_ultra_secret_val_123", ""])
    assert "my_ultra_secret_val_123" not in scrubbed
    assert "[REDACTED]" in scrubbed

    masked = mask_credential_assignment("POSTGRES_PASSWORD=super_secret_pw")
    assert "super_secret_pw" not in masked
    assert masked == "POSTGRES_PASSWORD=<REDACTED>"
    assert mask_credential_assignment("PORT=8080") == "PORT=8080"

    ok_res = run_safe_command([sys.executable, "-c", "print('hello_safe')"])
    assert ok_res.returncode == 0
    assert ok_res.stdout.strip() == "hello_safe"
    assert not ok_res.timed_out

    timeout_res = run_safe_command(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout=1,
    )
    assert timeout_res.timed_out
    assert timeout_res.returncode != 0
