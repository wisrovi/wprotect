"""WPipe step: Phase 4 honest artifact, manifest, and functional parity validation."""

from loguru import logger
from wpipe.decorators.step import step
from wpipe.exception.api_error import ProcessError
from wpipe.timeout.timeout import timeout_sync
from wpipe.util.transform import to_obj

from wprotect.dto.protection_context_dto import ProtectionContextDTO
from wprotect.services.validation.regression_validator import run_validation_suite
from wprotect.utils.context_coercion import coerce_protection_context


@step(
    name="StepValidateBundle",
    version="1.0.0",
    timeout=120,
    description="Execute Phase 4 Python, Nuitka, AES-GCM, Docker, K8s, and parity validations",
    tags=["wprotect", "phase4", "validate"],
    retry_count=2,
    retry_delay=0.1,
)
class StepValidateBundle:
    """Phase 4 WPipe step validating generated `<service>_protected` artifacts.

    Attributes:
        step_name (str): Identifier for this execution step.
    """

    def __init__(self, step_name: str = "StepValidateBundle") -> None:
        """Initialize StepValidateBundle.

        Args:
            step_name (str): Step instance identifier.
        """
        self.step_name: str = step_name

    @timeout_sync(seconds=90)
    @to_obj(ProtectionContextDTO)
    def __call__(self, context: ProtectionContextDTO) -> ProtectionContextDTO:
        """Run Phase 4 validation checks and record honest statuses in `context`.

        Args:
            context (ProtectionContextDTO): Pipeline context with answers and optional audit.

        Returns:
            ProtectionContextDTO: Updated context with `ValidationSuiteReportDTO`.

        Raises:
            ProcessError: If `context.answers` is missing.
        """
        context = coerce_protection_context(context)
        if context.answers is None:
            raise ProcessError("ProtectionAnswers required before StepValidateBundle.", 400)
        protected_dir = context.answers.resolved_protected_dir()
        baseline_sha = context.audit_report.source_tree_sha256 if context.audit_report else None
        expected_models = len(context.audit_report.model_files) if context.audit_report else 0
        logger.info("Validating protected bundle at {}", protected_dir)
        context.validation_report = run_validation_suite(
            protected_dir,
            context.answers.source_dir,
            baseline_source_sha256=baseline_sha,
            expected_models=expected_models,
        )
        context.status = "VALIDATED"
        return context
