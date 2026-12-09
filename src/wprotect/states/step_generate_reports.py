"""WPipe step: Phase 5 `README_SECURITY.md` and `SECURITY_REPORT.md` generation."""

from loguru import logger
from wpipe.decorators.step import step
from wpipe.exception.api_error import ProcessError
from wpipe.timeout.timeout import timeout_sync
from wpipe.util.transform import to_obj

from wprotect.dto.protection_context_dto import ProtectionContextDTO
from wprotect.services.builder.dockerfile_service import evaluate_runtime_base_image
from wprotect.services.reporting.readme_security_writer import write_readme_security
from wprotect.services.reporting.security_report_writer import write_security_report
from wprotect.utils.context_coercion import coerce_protection_context


@step(
    name="StepGenerateReports",
    version="1.0.0",
    timeout=60,
    description="Write secret-free README_SECURITY.md and honest SECURITY_REPORT.md matrix",
    tags=["wprotect", "phase5", "report"],
    retry_count=2,
    retry_delay=0.1,
)
class StepGenerateReports:
    """Phase 5 WPipe step writing operational and technical security reports.

    Attributes:
        step_name (str): Identifier for this execution step.
    """

    def __init__(self, step_name: str = "StepGenerateReports") -> None:
        """Initialize StepGenerateReports.

        Args:
            step_name (str): Step instance identifier.
        """
        self.step_name: str = step_name

    @timeout_sync(seconds=30)
    @to_obj(ProtectionContextDTO)
    def __call__(self, context: ProtectionContextDTO) -> ProtectionContextDTO:
        """Generate `README_SECURITY.md` and `SECURITY_REPORT.md` inside `protected_dir`.

        Args:
            context (ProtectionContextDTO): Context carrying audit and validation results.

        Returns:
            ProtectionContextDTO: Updated context with report file paths.

        Raises:
            ProcessError: If required audit or validation reports are missing.
        """
        context = coerce_protection_context(context)
        if (
            context.answers is None
            or context.audit_report is None
            or context.validation_report is None
        ):
            raise ProcessError(
                "answers, audit_report, and validation_report required for reporting.", 400
            )
        protected_dir = context.answers.resolved_protected_dir()
        source_dir = context.answers.source_dir.resolve()
        runtime_img = context.runtime_image or evaluate_runtime_base_image(
            context.audit_report, context.answers
        )
        logger.info("Generating Phase 5 security documentation in {}", protected_dir)
        readme_path = write_readme_security(protected_dir, source_dir, context.answers, runtime_img)
        report_path = write_security_report(
            protected_dir,
            source_dir,
            answers=context.answers,
            audit=context.audit_report,
            manifest_entries=context.manifest_entries,
            runtime_image=runtime_img,
            validation=context.validation_report,
        )
        context.readme_security_path = str(readme_path)
        context.security_report_path = str(report_path)
        context.status = "REPORTED"
        return context
