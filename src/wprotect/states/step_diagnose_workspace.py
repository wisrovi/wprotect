"""WPipe step: Phase 1 read-only workspace discovery and questionnaire generation."""

from pathlib import Path

from loguru import logger
from wpipe.decorators.step import step
from wpipe.timeout.timeout import timeout_sync
from wpipe.util.transform import to_obj

from wprotect.dto.protection_context_dto import ProtectionContextDTO
from wprotect.services.audit.workspace_scanner import format_phase1_questionnaire, scan_workspace
from wprotect.utils.context_coercion import coerce_protection_context


@step(
    name="StepDiagnoseWorkspace",
    version="1.0.0",
    timeout=60,
    description="Scan workspace read-only for Python microservices and render Phase 1 prompt",
    tags=["wprotect", "phase1", "diagnose"],
    retry_count=2,
    retry_delay=0.1,
)
class StepDiagnoseWorkspace:
    """Phase 1 WPipe step performing read-only workspace discovery.

    Attributes:
        step_name (str): Identifier for this execution step.
    """

    def __init__(self, step_name: str = "StepDiagnoseWorkspace") -> None:
        """Initialize StepDiagnoseWorkspace.

        Args:
            step_name (str): Step instance identifier.
        """
        self.step_name: str = step_name

    @timeout_sync(seconds=30)
    @to_obj(ProtectionContextDTO)
    def __call__(self, context: ProtectionContextDTO) -> ProtectionContextDTO:
        """Scan `context.workspace_dir` and populate diagnosis and questionnaire fields.

        Args:
            context (ProtectionContextDTO): Shared pipeline context.

        Returns:
            ProtectionContextDTO: Updated context with Phase 1 diagnosis.
        """
        state = coerce_protection_context(context)
        context = state
        seed_path = context.input_path
        target_workspace = state.workspace_dir if state.workspace_dir != "." else seed_path
        logger.info("Executing {} on workspace {}", self.step_name, target_workspace)
        diagnosis = scan_workspace(Path(target_workspace))
        context.workspace_dir = target_workspace
        context.answers = state.answers
        context.execute_compile = state.execute_compile
        context.encryption_key_hex = state.encryption_key_hex
        context.diagnosis = diagnosis
        context.questionnaire_text = format_phase1_questionnaire(diagnosis)
        context.status = "DIAGNOSED"
        return context
