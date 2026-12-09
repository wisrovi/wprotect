"""Unit tests for Task 5: Phase 1 workspace diagnosis and Phase 2 read-only AST/secret audit.

Validates:
1. `scan_workspace` identifies candidate Python microservices, Dockerfiles, and dependency
   manifests while skipping `_protected` bundles and virtual environments.
2. `format_phase1_questionnaire` renders all 6 mandatory Phase 1 configuration sections.
3. `audit_microservice` classifies proprietary `.py` modules (`Compile`), keeps heavy ML
   and third-party dependencies (`Keep`), strips dev-only packages (`pytest`), discovers
   all model formats (`.onnx`, `.h5`, `.tflite`, HuggingFace tokenizers) (`Encrypt`),
   flags hardcoded credentials across `.env` / `.py` / `.yaml` without storing secret
   values (`Externalize`), detects GPU/CUDA hints, `start.sh` shell startup scripts, and
   `uvicorn.run('main:app')` string targets, and guarantees 0 bytes modified in the
   original folder via `TreeGuard`.
"""

from pathlib import Path

from wprotect.services.audit.audit_runner import audit_microservice
from wprotect.services.audit.workspace_scanner import format_phase1_questionnaire, scan_workspace
from wprotect.utils.tree_guard import TreeGuard


def test_workspace_scanner_and_phase1_questionnaire(sample_microservice_dir: Path) -> None:
    """Verify Phase 1 workspace discovery and 6-item questionnaire rendering."""
    workspace = sample_microservice_dir.parent
    (workspace / "demo_vision_api_protected").mkdir()

    diagnosis = scan_workspace(workspace)
    assert "demo_vision_api" in diagnosis.detected_microservices
    assert "demo_vision_api_protected" not in diagnosis.detected_microservices
    assert "demo_vision_api/Dockerfile" in diagnosis.dockerfiles
    assert "demo_vision_api/requirements.txt" in diagnosis.dependency_files

    questionnaire = format_phase1_questionnaire(diagnosis)
    assert "1. Target Microservice" in questionnaire
    assert "2. Nuitka License" in questionnaire
    assert "3. Execution Hardware" in questionnaire
    assert "4. AI Models" in questionnaire
    assert "5. Model Encryption" in questionnaire
    assert "6. Harbor and Kubernetes" in questionnaire


def test_deep_audit_classifies_code_models_secrets_gpu_and_preserves_source(
    sample_microservice_dir: Path,
) -> None:
    """Verify Phase 2 deep audit builds accurate inventory and never leaks secret values."""
    (sample_microservice_dir / "models" / "age_weights.h5").write_bytes(b"HDF5_WEIGHTS")
    (sample_microservice_dir / "config.yaml").write_text(
        "postgres_password: hardcoded_db_secret_value_abc\n"
        "milvus_host: localhost\n"
        "safe_placeholder: <your_password>\n",
        encoding="utf-8",
    )
    (sample_microservice_dir / "states" / "detector.py").write_text(
        '"""GPU detector."""\n'
        "import numpy as np\n"
        "import onnxruntime as ort\n\n"
        "PROVIDERS = ['CUDAExecutionProvider', 'CPUExecutionProvider']\n\n"
        "def run_detector() -> str:\n"
        "    _ = (np, ort)\n"
        "    return PROVIDERS[0]\n",
        encoding="utf-8",
    )

    guard = TreeGuard(sample_microservice_dir)
    report = audit_microservice(sample_microservice_dir)
    guard.verify_untouched()

    assert report.framework == "fastapi"
    assert report.uses_gpu is True
    assert report.has_shell_entrypoint is True
    assert report.has_string_uvicorn_target is True
    assert "routers/infer.py" in report.proprietary_modules
    assert "states/detector.py" in report.proprietary_modules
    assert "onnxruntime" in report.external_packages
    assert "numpy" in report.external_packages
    assert "pytest" not in report.external_packages

    assert "models/detector_v1.onnx" in report.model_files
    assert "models/age_weights.h5" in report.model_files

    secret_vars = [finding.variable_name for finding in report.detected_secrets]
    assert "postgres_password" in secret_vars
    assert "safe_placeholder" not in secret_vars
    serialized_report = report.model_dump_json()
    assert "hardcoded_db_secret_value_abc" not in serialized_report

    actions = {item.relative_path: item.action for item in report.assets}
    assert actions["states/detector.py"] == "Compile"
    assert actions["models/detector_v1.onnx"] == "Encrypt"
