"""WPipe step: Phase 3 isolated `<service>_protected/` bundle assembly."""

from loguru import logger
from wpipe.decorators.step import step
from wpipe.exception.api_error import ProcessError
from wpipe.timeout.timeout import timeout_sync
from wpipe.util.transform import to_obj

from wprotect.dto.protection_context_dto import ProtectionContextDTO
from wprotect.services.builder.bundle_assembler import assemble_protected_bundle
from wprotect.utils.context_coercion import coerce_protection_context


@step(
    name="StepGenerateBundle",
    version="1.0.0",
    timeout=600,
    description="Assemble isolated <service>_protected bundle, encrypt models, and sign manifest",
    tags=["wprotect", "phase3", "build"],
    retry_count=1,
    retry_delay=0.2,
)
class StepGenerateBundle:
    """Phase 3 WPipe step building the parallel `<service>_protected` bundle.

    Attributes:
        step_name (str): Identifier for this execution step.
    """

    def __init__(self, step_name: str = "StepGenerateBundle") -> None:
        """Initialize StepGenerateBundle.

        Args:
            step_name (str): Step instance identifier.
        """
        self.step_name: str = step_name

    @timeout_sync(seconds=540)
    @to_obj(ProtectionContextDTO)
    def __call__(self, context: ProtectionContextDTO) -> ProtectionContextDTO:
        """Assemble `<service>_protected/` while keeping the source folder untouched.

        Args:
            context (ProtectionContextDTO): Pipeline context with answers and audit report.

        Returns:
            ProtectionContextDTO: Updated context with generated artifacts and manifests.

        Raises:
            ProcessError: If `answers` or `audit_report` is missing from context.
        """
        context = coerce_protection_context(context)
        if context.answers is None or context.audit_report is None:
            raise ProcessError("answers and audit_report required before StepGenerateBundle.", 400)
        logger.info("Assembling protected bundle for {}", context.answers.resolved_service_name())
        outcome = assemble_protected_bundle(
            context.answers,
            context.audit_report,
            encryption_key=context.encryption_key_hex,
            execute_compile=context.execute_compile,
        )
        context.manifest_entries = outcome.manifest_entries
        context.nuitka_capabilities = outcome.nuitka_capabilities
        context.runtime_image = outcome.runtime_image
        context.generated_files = outcome.generated_files
        context.status = "BUILT"
        return context
