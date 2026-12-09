"""WPipe step: Phase 2 deep read-only AST, model, and secret microservice audit."""

from loguru import logger
from wpipe.decorators.step import step
from wpipe.exception.api_error import ProcessError
from wpipe.timeout.timeout import timeout_sync
from wpipe.util.transform import to_obj

from wprotect.dto.protection_context_dto import ProtectionContextDTO
from wprotect.services.audit.audit_runner import audit_microservice
from wprotect.utils.context_coercion import coerce_protection_context


@step(
    name="StepAuditService",
    version="1.0.0",
    timeout=120,
    description="Execute read-only Phase 2 AST, AI model, and credential audit under TreeGuard",
    tags=["wprotect", "phase2", "audit"],
    retry_count=2,
    retry_delay=0.1,
)
class StepAuditService:
    """Phase 2 WPipe step generating a full asset and risk inventory read-only.

    Attributes:
        step_name (str): Identifier for this execution step.
    """

    def __init__(self, step_name: str = "StepAuditService") -> None:
        """Initialize StepAuditService.

        Args:
            step_name (str): Step instance identifier.
        """
        self.step_name: str = step_name

    @timeout_sync(seconds=90)
    @to_obj(ProtectionContextDTO)
    def __call__(self, context: ProtectionContextDTO) -> ProtectionContextDTO:
        """Audit `context.answers.source_dir` and populate `context.audit_report`.

        Args:
            context (ProtectionContextDTO): Shared pipeline context containing answers.

        Returns:
            ProtectionContextDTO: Updated context with Phase 2 `AuditReportDTO`.

        Raises:
            ProcessError: If `context.answers` was not supplied.
        """
        context = coerce_protection_context(context)
        if context.answers is None:
            raise ProcessError("ProtectionAnswers required before StepAuditService.", 400)
        logger.info("Auditing microservice read-only at {}", context.answers.source_dir)
        context.audit_report = audit_microservice(
            context.answers.source_dir,
            context.answers.declared_model_paths,
        )
        context.status = "AUDITED"
        return context
