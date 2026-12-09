"""Aggregated validation suite report DTO for Phase 4 and Phase 5."""

from pydantic import BaseModel, ConfigDict, Field

from wprotect.dto.validation_check_dto import ValidationCheckDTO


class ValidationSuiteReportDTO(BaseModel):
    """Consolidated report across Python, Nuitka, Model, Docker, K8s, and Regression checks.

    Attributes:
        protected_dir (str): Absolute path of the validated `<name>_protected` bundle.
        source_untouched (bool): True when TreeGuard confirmed zero source mutations.
        checks (list[ValidationCheckDTO]): Individual verification check results.
        passed (bool): True when no executed check failed or violated security policies.
    """

    model_config = ConfigDict(validate_assignment=True)

    protected_dir: str
    source_untouched: bool
    checks: list[ValidationCheckDTO] = Field(default_factory=list)
    passed: bool = True
