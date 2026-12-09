"""Monitored WPipe execution entrypoint for the wprotect platform."""

from pathlib import Path
from typing import Any

from loguru import logger
from wdecorators import time_execution
from wpipe.resource_monitor.monitor import ResourceMonitor
from wpipe.timeout.timeout import TaskTimer

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.pipelines import execute_full_protection_pipeline


@time_execution
def run_monitored_protection(
    payload: dict[str, Any],
    timeout_seconds: int = 900,
) -> dict[str, Any]:
    """Run `full_protection_pipeline` wrapped in `ResourceMonitor` and `TaskTimer`.

    Args:
        payload (dict[str, Any]): Initial context dictionary matching `ProtectionContextDTO`.
        timeout_seconds (int): Safety upper bound in seconds for pipeline completion.

    Returns:
        dict[str, Any]: Hydrated result dictionary augmented with peak RAM telemetry.
    """
    with (
        ResourceMonitor("wprotect_monitor") as monitor,
        TaskTimer("wprotect_timer", timeout_seconds=timeout_seconds),
    ):
        result = execute_full_protection_pipeline(payload)

    summary = monitor.get_summary()
    logger.info("wprotect completed; peak RAM={} MB", summary.get("peak_ram_mb", 0))
    result["resource_summary"] = summary
    return result


def main(source_dir: str | None = None) -> dict[str, Any]:
    """Execute a default monitored protection run when invoked as a script.

    Args:
        source_dir (str | None): Optional target microservice directory path.

    Returns:
        dict[str, Any]: Pipeline execution result dictionary.
    """
    resolved = Path(source_dir or "examples/sample_fastapi_service").resolve()
    answers = ProtectionAnswers(source_dir=resolved, allow_overwrite=True)
    return dict(
        run_monitored_protection({"workspace_dir": str(resolved.parent), "answers": answers})
    )


if __name__ == "__main__":
    main()
