"""Master WPipe pipeline context DTO carrying typed state across all protection phases."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.dto.audit_report_dto import AuditReportDTO
from wprotect.dto.model_manifest_entry_dto import ModelManifestEntryDTO
from wprotect.dto.nuitka_capabilities_dto import NuitkaCapabilitiesDTO
from wprotect.dto.runtime_image_decision_dto import RuntimeImageDecisionDTO
from wprotect.dto.validation_suite_report_dto import ValidationSuiteReportDTO
from wprotect.dto.workspace_diagnosis_dto import WorkspaceDiagnosisDTO


class ProtectionContextDTO(BaseModel):
    """Shared typed WPipe pipeline context mutated sequentially by @step classes.

    Attributes:
        transaction_id (str): Correlation identifier for WPipe telemetry and audit trails.
        input_path (str): Optional seed workspace path compatible with WPipe conventions.
        data (dict[str, Any]): Optional auxiliary metadata bag for pipeline extensions.
        workspace_dir (str): Root workspace directory inspected during Phase 1.
        answers (ProtectionAnswers | None): Phase 1 user configuration answers.
        diagnosis (WorkspaceDiagnosisDTO | None): Phase 1 workspace discovery result.
        questionnaire_text (str): Rendered Phase 1 configuration questionnaire.
        audit_report (AuditReportDTO | None): Phase 2 deep read-only audit output.
        manifest_entries (list[ModelManifestEntryDTO]): Encrypted model manifest rows.
        nuitka_capabilities (NuitkaCapabilitiesDTO | None): Probed Nuitka capabilities.
        runtime_image (RuntimeImageDecisionDTO | None): Selected runtime container image.
        generated_files (list[str]): Relative paths created in `<name>_protected`.
        execute_compile (bool): Whether to invoke Nuitka compilation in Phase 3.
        encryption_key_hex (str | None): Optional hex-encoded 256-bit key for encryption.
        validation_report (ValidationSuiteReportDTO | None): Phase 4 validation report.
        readme_security_path (str | None): Generated `README_SECURITY.md` path.
        security_report_path (str | None): Generated `SECURITY_REPORT.md` path.
        status (str): Current lifecycle status marker for pipeline tracking.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True, validate_assignment=True)

    transaction_id: str = "wprotect-run"
    input_path: str = "."
    data: dict[str, Any] = Field(default_factory=dict)
    workspace_dir: str = "."
    answers: ProtectionAnswers | None = None
    diagnosis: WorkspaceDiagnosisDTO | None = None
    questionnaire_text: str = ""
    audit_report: AuditReportDTO | None = None
    manifest_entries: list[ModelManifestEntryDTO] = Field(default_factory=list)
    nuitka_capabilities: NuitkaCapabilitiesDTO | None = None
    runtime_image: RuntimeImageDecisionDTO | None = None
    generated_files: list[str] = Field(default_factory=list)
    execute_compile: bool = False
    encryption_key_hex: str | None = None
    validation_report: ValidationSuiteReportDTO | None = None
    readme_security_path: str | None = None
    security_report_path: str | None = None
    status: str = "INITIALIZED"
