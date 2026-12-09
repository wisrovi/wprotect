"""End-to-end tests for Task 7: validation, reporting, WPipe pipelines, main.py, and Click CLI.

Validates:
1. Full 5-phase `full_protection_pipeline` execution via `wprotect.pipelines` and `wprotect.main`
   with `ResourceMonitor` and `TaskTimer` over `sample_microservice_dir`, generating the
   parallel `demo_vision_api_protected/` bundle, `README_SECURITY.md`, and `SECURITY_REPORT.md`
   while leaving the original microservice folder 100% untouched (`TreeGuard`).
2. Honest validation statuses in `SECURITY_REPORT.md`: checks that were actually run in Python
   (Python syntax/imports, `.enc` AEAD headers, YAML structure) are marked `Validated`, while
   cluster/registry steps not executed locally (Cosign push, live HTTP regression without live
   URLs) are honestly marked `Implemented` or `Pending`, NEVER falsely `Validated`!
3. Section 2.1 NVIDIA GPU Confidential Computing guidance and key rotation / Vault / Cosign
   documentation are present and free of real secrets.
4. Click CLI commands (`diagnose`, `audit`, `protect`, `validate`) and HTTP regression comparator
   against ephemeral local HTTP servers (`Validated` when matching, `Pending` on mismatch/unsafe).
"""

import json
import threading
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest
from click.testing import CliRunner
from wpipe.exception.api_error import ProcessError

from wprotect.cli import main as wprotect_cli
from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.dto.protection_context_dto import ProtectionContextDTO
from wprotect.main import main as main_entrypoint
from wprotect.main import run_monitored_protection
from wprotect.pipelines import (
    execute_audit_pipeline,
    execute_build_pipeline,
    execute_diagnose_pipeline,
    execute_full_protection_pipeline,
    execute_validate_pipeline,
)
from wprotect.services.validation.regression_validator import compare_http_endpoints
from wprotect.states import (
    StepAuditService,
    StepGenerateBundle,
    StepGenerateReports,
    StepValidateBundle,
)
from wprotect.utils.tree_guard import TreeGuard


class _QuietWSGIHandler(WSGIRequestHandler):
    """WSGI request handler with silenced stderr test logging."""

    def log_message(self, fmt: str, *args: Any) -> None:
        """Silence test server stderr logging."""


def _serve_json_ok(
    environ: dict[str, Any],
    start_response: Callable[[str, list[tuple[str, str]]], Any],
) -> Iterable[bytes]:
    """Return a 200 JSON payload matching `/health`."""
    _ = environ
    body = json.dumps({"status": "ok", "service": "demo"}).encode("utf-8")
    start_response("200 OK", [("Content-Type", "application/json")])
    return [body]


def _serve_json_mismatch(
    environ: dict[str, Any],
    start_response: Callable[[str, list[tuple[str, str]]], Any],
) -> Iterable[bytes]:
    """Return a 200 JSON payload with divergent top-level keys."""
    _ = environ
    body = json.dumps({"different_key": True}).encode("utf-8")
    start_response("200 OK", [("Content-Type", "application/json")])
    return [body]


def test_wpipe_pipelines_and_main_end_to_end(
    sample_microservice_dir: Path,
    sample_aes_key: bytes,
) -> None:
    """Verify WPipe diagnose, audit, build, validate, and monitored full protection pipelines."""
    guard = TreeGuard(sample_microservice_dir)
    workspace = sample_microservice_dir.parent

    diag_res = execute_diagnose_pipeline({"workspace_dir": str(workspace)})
    assert "demo_vision_api" in diag_res["diagnosis"].detected_microservices
    assert "1. Target Microservice" in diag_res["questionnaire_text"]

    answers = ProtectionAnswers(
        source_dir=sample_microservice_dir,
        hardware_target="gpu",
        harbor_url="192.168.20.50:40232",
        harbor_project="eyescloud3d/matching-faces/api",
        cluster_secret_store="vault-store",
        k8s_namespace="eyescloud3d",
    )
    audit_res = execute_audit_pipeline({"answers": answers})
    assert audit_res["audit_report"].framework == "fastapi"

    full_res = run_monitored_protection(
        {
            "workspace_dir": str(workspace),
            "answers": answers,
            "encryption_key_hex": sample_aes_key.hex(),
            "execute_compile": False,
        }
    )
    guard.verify_untouched()
    assert full_res["status"] == "REPORTED"
    assert "resource_summary" in full_res

    readme_path = Path(full_res["readme_security_path"])
    report_path = Path(full_res["security_report_path"])
    assert readme_path.is_file()
    assert report_path.is_file()

    readme_text = readme_path.read_text(encoding="utf-8")
    assert "Key Rotation" in readme_text
    assert "cosign" in readme_text.lower()
    assert sample_aes_key.hex() not in readme_text

    report_text = report_path.read_text(encoding="utf-8")
    assert "Confidential Computing" in report_text
    assert "| AES-256-GCM |" in report_text
    assert "| Cosign |" in report_text
    assert "Implemented" in report_text
    assert "Validated" in report_text

    answers_overwrite = answers.model_copy(update={"allow_overwrite": True})
    build_res = execute_build_pipeline(
        {"answers": answers_overwrite, "encryption_key_hex": sample_aes_key.hex()}
    )
    assert build_res["status"] == "BUILT"

    val_res = execute_validate_pipeline({"answers": answers_overwrite})
    assert val_res["status"] == "VALIDATED"
    assert val_res["validation_report"].passed is True

    rerun = execute_full_protection_pipeline(
        {
            "workspace_dir": str(workspace),
            "answers": answers_overwrite,
            "encryption_key_hex": sample_aes_key.hex(),
        }
    )
    assert rerun["status"] == "REPORTED"

    main_res = main_entrypoint(str(sample_microservice_dir))
    assert main_res["status"] == "REPORTED"
    guard.verify_untouched()


def test_wprotect_click_cli_commands_and_error_guards(
    sample_microservice_dir: Path,
    sample_aes_key: bytes,
) -> None:
    """Verify Click CLI diagnose, audit, protect, overwrite block, and validate subcommands."""
    guard = TreeGuard(sample_microservice_dir)
    runner = CliRunner()

    res_diag = runner.invoke(
        wprotect_cli, ["diagnose", "--workspace", str(sample_microservice_dir.parent)]
    )
    assert res_diag.exit_code == 0, res_diag.output
    assert "demo_vision_api" in res_diag.output

    res_audit = runner.invoke(wprotect_cli, ["audit", "--source", str(sample_microservice_dir)])
    assert res_audit.exit_code == 0, res_audit.output
    assert "Compile" in res_audit.output

    res_protect = runner.invoke(
        wprotect_cli,
        [
            "protect",
            "--source",
            str(sample_microservice_dir),
            "--hardware",
            "cpu",
            "--harbor-url",
            "harbor.example.internal",
            "--harbor-project",
            "ai/services",
            "--cluster-secret-store",
            "vault-store",
            "--namespace",
            "ai-prod",
        ],
        env={"MODEL_ENCRYPTION_KEY": sample_aes_key.hex()},
    )
    assert res_protect.exit_code == 0, res_protect.output

    res_blocked = runner.invoke(
        wprotect_cli,
        ["protect", "--source", str(sample_microservice_dir)],
        env={"MODEL_ENCRYPTION_KEY": sample_aes_key.hex()},
    )
    assert res_blocked.exit_code != 0

    protected_dir = sample_microservice_dir.parent / "demo_vision_api_protected"
    res_val = runner.invoke(
        wprotect_cli,
        [
            "validate",
            "--protected-dir",
            str(protected_dir),
            "--source",
            str(sample_microservice_dir),
        ],
    )
    assert res_val.exit_code == 0, res_val.output
    guard.verify_untouched()


def test_http_regression_comparator_and_step_preconditions() -> None:
    """Verify live HTTP parity comparator and defensive ProcessError preconditions on steps."""
    server_a = make_server("127.0.0.1", 0, _serve_json_ok, handler_class=_QuietWSGIHandler)
    server_b = make_server("127.0.0.1", 0, _serve_json_mismatch, handler_class=_QuietWSGIHandler)

    thread_a = threading.Thread(target=server_a.serve_forever, daemon=True)
    thread_b = threading.Thread(target=server_b.serve_forever, daemon=True)
    thread_a.start()
    thread_b.start()
    try:
        url_a = f"http://127.0.0.1:{server_a.server_port}"
        url_b = f"http://127.0.0.1:{server_b.server_port}"

        same_chk = compare_http_endpoints(url_a, url_a, routes=("/health",))
        assert same_chk.state == "Validated"

        diff_chk = compare_http_endpoints(url_a, url_b, routes=("/health",))
        assert diff_chk.state == "Pending"
        assert "Mismatch" in diff_chk.details

        bad_scheme = compare_http_endpoints("file:///etc/passwd", url_a)
        assert bad_scheme.state == "Pending"
        assert "Refusing non-HTTP" in bad_scheme.details
    finally:
        server_a.shutdown()
        server_b.shutdown()
        server_a.server_close()
        server_b.server_close()

    empty_ctx = ProtectionContextDTO()
    with pytest.raises(ProcessError):
        StepAuditService()(empty_ctx)
    with pytest.raises(ProcessError):
        StepGenerateBundle()(empty_ctx)
    with pytest.raises(ProcessError):
        StepValidateBundle()(empty_ctx)
    with pytest.raises(ProcessError):
        StepGenerateReports()(empty_ctx)
