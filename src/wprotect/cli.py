"""Click CLI interface for the 5-phase wprotect microservice hardening platform."""

import os
from pathlib import Path
from typing import Any, cast

import click

from wprotect.config.protection_answers import HardwareTarget, NuitkaTier, ProtectionAnswers
from wprotect.exceptions import WProtectError
from wprotect.main import run_monitored_protection
from wprotect.pipelines import execute_audit_pipeline, execute_diagnose_pipeline
from wprotect.services.crypto.encrypt_cli import main as encrypt_models_group
from wprotect.services.validation.regression_validator import run_validation_suite


@click.group(name="wprotect")
def main() -> None:
    """Autonomous IP protection, model encryption, and K8s hardening platform."""


main.add_command(encrypt_models_group, name="encrypt-models")


@main.command("diagnose")
@click.option(
    "--workspace",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=Path("."),
    show_default=True,
)
def diagnose_cmd(workspace: Path) -> None:
    """Execute Phase 1 read-only workspace discovery and print the questionnaire.

    Args:
        workspace (Path): Workspace directory to scan read-only.
    """
    res = execute_diagnose_pipeline({"workspace_dir": str(workspace.resolve())})
    click.echo(res["questionnaire_text"])


@main.command("audit")
@click.option(
    "--source",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    required=True,
)
def audit_cmd(source: Path) -> None:
    """Execute Phase 2 read-only AST, model, and credential inventory audit.

    Args:
        source (Path): Original microservice directory to inspect read-only.
    """
    answers = ProtectionAnswers(source_dir=source.resolve())
    res = execute_audit_pipeline({"answers": answers})
    report = res["audit_report"]
    click.echo(f"Audited: {report.source_dir} (SHA-256: {report.source_tree_sha256[:16]}...)")
    click.echo("| Element | Relative Path | Type | Action |")
    click.echo("| :--- | :--- | :--- | :--- |")
    for item in report.assets:
        click.echo(f"| {item.element} | {item.relative_path} | {item.asset_type} | {item.action} |")


@main.command("protect")
@click.option(
    "--source",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    required=True,
)
@click.option("--nuitka-tier", type=click.Choice(["standard", "commercial"]), default="standard")
@click.option(
    "--hardware",
    type=click.Choice(["cpu", "gpu", "cpu_gpu", "undefined"]),
    default="cpu",
)
@click.option("--harbor-url", default="<harbor-host>", show_default=True)
@click.option("--harbor-project", default="<harbor-project>", show_default=True)
@click.option("--cluster-secret-store", default="<cluster-secret-store>", show_default=True)
@click.option("--namespace", default="ai-protected", show_default=True)
@click.option("--version", "service_version", default="v1.0.0", show_default=True)
@click.option("--port", "service_port", type=int, default=8000, show_default=True)
@click.option("--compile-now", is_flag=True, default=False)
@click.option("--allow-overwrite", is_flag=True, default=False)
def protect_cmd(**options: Any) -> None:
    """Execute the full 5-phase protection workflow generating `<source>_protected/`.

    Args:
        **options (Any): Validated Click CLI options matching `ProtectionAnswers`.

    Raises:
        click.ClickException: On boundary, encryption, or compilation failures.
    """
    source = cast(Path, options["source"]).resolve()
    answers = ProtectionAnswers(
        source_dir=source,
        nuitka_tier=cast(NuitkaTier, options["nuitka_tier"]),
        hardware_target=cast(HardwareTarget, options["hardware"]),
        harbor_url=str(options["harbor_url"]),
        harbor_project=str(options["harbor_project"]),
        cluster_secret_store=str(options["cluster_secret_store"]),
        k8s_namespace=str(options["namespace"]),
        service_version=str(options["service_version"]),
        service_port=int(options["service_port"]),
        allow_overwrite=bool(options["allow_overwrite"]),
    )
    key_env = os.environ.get("MODEL_ENCRYPTION_KEY", "").strip() or None
    try:
        res = run_monitored_protection(
            {
                "workspace_dir": str(source.parent),
                "answers": answers,
                "encryption_key_hex": key_env,
                "execute_compile": bool(options["compile_now"]),
            }
        )
    except WProtectError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Protected bundle generated at: {answers.resolved_protected_dir()}")
    click.echo(f"Security report: {res['security_report_path']}")


@main.command("validate")
@click.option(
    "--protected-dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    required=True,
)
@click.option(
    "--source",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    required=True,
)
@click.option("--original-url", default=None)
@click.option("--protected-url", default=None)
def validate_cmd(
    *,
    protected_dir: Path,
    source: Path,
    original_url: str | None,
    protected_url: str | None,
) -> None:
    """Execute Phase 4 artifact, K8s, and optional live HTTP parity validations.

    Args:
        protected_dir (Path): Generated `<service>_protected` directory.
        source (Path): Original read-only microservice directory.
        original_url (str | None): Optional live base URL of original service.
        protected_url (str | None): Optional live base URL of protected service.

    Raises:
        click.ClickException: If validation reports source mutation or unimplemented checks.
    """
    suite = run_validation_suite(
        protected_dir,
        source,
        original_url=original_url,
        protected_url=protected_url,
    )
    for chk in suite.checks:
        click.echo(f"[{chk.state}] {chk.category}: {chk.details}")
    if not suite.passed:
        raise click.ClickException("Validation suite reported incomplete or failed checks.")
