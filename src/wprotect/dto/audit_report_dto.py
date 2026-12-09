"""Comprehensive read-only audit report DTO for Phase 2 analysis."""

from pydantic import BaseModel, ConfigDict, Field

from wprotect.dto.asset_item_dto import AssetItemDTO
from wprotect.dto.secret_finding_dto import SecretFindingDTO


class AuditReportDTO(BaseModel):
    """Structured inventory and risk report produced during Phase 2 deep audit.

    Attributes:
        source_dir (str): Absolute path of the audited read-only microservice.
        source_tree_sha256 (str): Cryptographic tree digest of the untouched source.
        framework (str): Detected Python web framework (fastapi, flask, generic).
        entrypoint_file (str): Relative path of the detected main entrypoint module.
        proprietary_modules (list[str]): Relative paths of proprietary Python modules.
        external_packages (list[str]): Third-party runtime package names to keep external.
        model_files (list[str]): Relative paths of discovered AI model artifacts.
        detected_secrets (list[SecretFindingDTO]): Sanitized credential findings.
        assets (list[AssetItemDTO]): Complete itemized inventory table rows.
        uses_gpu (bool): Whether GPU/CUDA dependencies or providers were detected.
        has_shell_entrypoint (bool): Whether shell scripts are used to start the app.
        has_string_uvicorn_target (bool): Whether uvicorn uses string module import syntax.
        risks (list[str]): Architectural or security risks flagged during analysis.
        limitations (list[str]): Technical constraints requiring special handling.
    """

    model_config = ConfigDict(validate_assignment=True)

    source_dir: str
    source_tree_sha256: str
    framework: str = "generic"
    entrypoint_file: str = "main.py"
    proprietary_modules: list[str] = Field(default_factory=list)
    external_packages: list[str] = Field(default_factory=list)
    model_files: list[str] = Field(default_factory=list)
    detected_secrets: list[SecretFindingDTO] = Field(default_factory=list)
    assets: list[AssetItemDTO] = Field(default_factory=list)
    uses_gpu: bool = False
    has_shell_entrypoint: bool = False
    has_string_uvicorn_target: bool = False
    risks: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
