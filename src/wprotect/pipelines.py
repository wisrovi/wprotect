"""Declarative WPipe pipeline definitions for the 5-phase wprotect platform."""

import os
import tempfile
from pathlib import Path
from typing import Any

from loguru import logger
from wpipe.pipe.pipe import Pipeline

from wprotect.states import (
    StepAuditService,
    StepDiagnoseWorkspace,
    StepGenerateBundle,
    StepGenerateReports,
    StepValidateBundle,
)
from wprotect.utils.context_coercion import coerce_protection_context

TRACKING_DB_PATH: str = os.environ.get(
    "WPIPE_TRACKING_DB",
    str(Path(tempfile.gettempdir()) / "wprotect_tracking.db"),
)

full_protection_pipeline: Pipeline = Pipeline(
    pipeline_name="full_protection_pipeline",
    pipeline_version="1.0.0",
    tracking_db=TRACKING_DB_PATH,
    collect_system_metrics=False,
    show_progress=False,
    max_retries=2,
    retry_delay=0.1,
)
full_protection_pipeline.set_steps(
    [
        StepDiagnoseWorkspace(),
        StepAuditService(),
        StepGenerateBundle(),
        StepValidateBundle(),
        StepGenerateReports(),
    ]
)

diagnose_pipeline: Pipeline = Pipeline(
    pipeline_name="diagnose_pipeline",
    pipeline_version="1.0.0",
    tracking_db=TRACKING_DB_PATH,
    collect_system_metrics=False,
    show_progress=False,
    max_retries=2,
    retry_delay=0.1,
)
diagnose_pipeline.set_steps(
    [
        StepDiagnoseWorkspace(),
    ]
)

audit_pipeline: Pipeline = Pipeline(
    pipeline_name="audit_pipeline",
    pipeline_version="1.0.0",
    tracking_db=TRACKING_DB_PATH,
    collect_system_metrics=False,
    show_progress=False,
    max_retries=2,
    retry_delay=0.1,
)
audit_pipeline.set_steps(
    [
        StepAuditService(),
    ]
)

build_pipeline: Pipeline = Pipeline(
    pipeline_name="build_pipeline",
    pipeline_version="1.0.0",
    tracking_db=TRACKING_DB_PATH,
    collect_system_metrics=False,
    show_progress=False,
    max_retries=1,
    retry_delay=0.2,
)
build_pipeline.set_steps(
    [
        StepAuditService(),
        StepGenerateBundle(),
    ]
)

validate_pipeline: Pipeline = Pipeline(
    pipeline_name="validate_pipeline",
    pipeline_version="1.0.0",
    tracking_db=TRACKING_DB_PATH,
    collect_system_metrics=False,
    show_progress=False,
    max_retries=2,
    retry_delay=0.1,
)
validate_pipeline.set_steps(
    [
        StepValidateBundle(),
    ]
)


def _hydrate_context_dict(raw_output: dict[str, Any]) -> dict[str, Any]:
    """Re-hydrate serialized WPipe output dictionaries into typed DTO fields.

    Args:
        raw_output (dict[str, Any]): Raw dictionary returned by `Pipeline.run`.

    Returns:
        dict[str, Any]: Dictionary mapping context field names to typed DTO objects.
    """
    validated = coerce_protection_context(raw_output)
    return dict(vars(validated))


def execute_diagnose_pipeline(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute the Phase 1 workspace diagnosis WPipe pipeline.

    Args:
        payload (dict[str, Any]): Initial context dictionary containing `workspace_dir`.

    Returns:
        dict[str, Any]: Hydrated pipeline result dictionary.
    """
    logger.info("Executing diagnose_pipeline.")
    return _hydrate_context_dict(diagnose_pipeline.run(payload))


def execute_audit_pipeline(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute the Phase 2 read-only microservice audit WPipe pipeline.

    Args:
        payload (dict[str, Any]): Initial context dictionary containing `answers`.

    Returns:
        dict[str, Any]: Hydrated pipeline result dictionary.
    """
    logger.info("Executing audit_pipeline.")
    return _hydrate_context_dict(audit_pipeline.run(payload))


def execute_build_pipeline(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute the Phase 2 + Phase 3 audit and bundle generation WPipe pipeline.

    Args:
        payload (dict[str, Any]): Initial context dictionary containing `answers`.

    Returns:
        dict[str, Any]: Hydrated pipeline result dictionary.
    """
    logger.info("Executing build_pipeline.")
    return _hydrate_context_dict(build_pipeline.run(payload))


def execute_validate_pipeline(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute the Phase 4 artifact validation WPipe pipeline.

    Args:
        payload (dict[str, Any]): Initial context dictionary containing `answers`.

    Returns:
        dict[str, Any]: Hydrated pipeline result dictionary.
    """
    logger.info("Executing validate_pipeline.")
    return _hydrate_context_dict(validate_pipeline.run(payload))


def execute_full_protection_pipeline(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute all 5 protection phases sequentially via `full_protection_pipeline`.

    Args:
        payload (dict[str, Any]): Initial context dictionary for end-to-end execution.

    Returns:
        dict[str, Any]: Hydrated pipeline result dictionary.
    """
    logger.info("Executing full_protection_pipeline.")
    return _hydrate_context_dict(full_protection_pipeline.run(payload))
