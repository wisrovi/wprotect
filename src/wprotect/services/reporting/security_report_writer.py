"""Phase 5 `SECURITY_REPORT.md` technical evidence and honest compliance matrix writer."""

from pathlib import Path

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.dto.audit_report_dto import AuditReportDTO
from wprotect.dto.model_manifest_entry_dto import ModelManifestEntryDTO
from wprotect.dto.runtime_image_decision_dto import RuntimeImageDecisionDTO
from wprotect.dto.validation_suite_report_dto import ValidationSuiteReportDTO
from wprotect.utils.tree_guard import assert_safe_destination


def _render_matrix_rows(validation: ValidationSuiteReportDTO) -> list[str]:
    """Format the mandatory Section 13 compliance matrix with honest validation states.

    Args:
        validation (ValidationSuiteReportDTO): Executed Phase 4 validation suite report.

    Returns:
        list[str]: Markdown table rows.
    """
    rows = [
        "| Protection | Implemented | Validated | Observations |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for chk in validation.checks:
        impl_label = (
            "Yes" if chk.implemented else ("N/A" if chk.state == "Not Applicable" else "No")
        )
        val_label = "Yes (Validated)" if chk.state == "Validated" else chk.state
        rows.append(f"| {chk.category} | {impl_label} | {val_label} | {chk.details} |")
    return rows


def write_security_report(
    protected_dir: Path,
    source_dir: Path,
    *,
    answers: ProtectionAnswers,
    audit: AuditReportDTO,
    manifest_entries: list[ModelManifestEntryDTO],
    runtime_image: RuntimeImageDecisionDTO,
    validation: ValidationSuiteReportDTO,
) -> Path:
    """Generate `SECURITY_REPORT.md` documenting assets, proofs, residual risks, and matrix.

    Args:
        protected_dir (Path): Target `<service>_protected` directory.
        source_dir (Path): Original read-only microservice folder.
        answers (ProtectionAnswers): Phase 1 answers.
        audit (AuditReportDTO): Phase 2 audit inventory and risks.
        manifest_entries (list[ModelManifestEntryDTO]): Encrypted model digests.
        runtime_image (RuntimeImageDecisionDTO): Container base image rationale.
        validation (ValidationSuiteReportDTO): Honest Phase 4 validation outcomes.

    Returns:
        Path: Path to the generated `SECURITY_REPORT.md` file.
    """
    svc = answers.resolved_service_name()
    compiled_list = ", ".join(f"`{m}`" for m in audit.proprietary_modules) or "None"
    enc_list = (
        ", ".join(
            f"`{e.encrypted_rel_path}` (`{e.encrypted_sha256[:16]}...`)" for e in manifest_entries
        )
        or "None encrypted in this run"
    )
    ext_secrets = (
        ", ".join(sorted({f"`{s.variable_name}`" for s in audit.detected_secrets}))
        or "`MODEL_ENCRYPTION_KEY` / `API_SECRET_KEY`"
    )

    lines = [
        f"# Technical Security & Evidence Report — `{svc}`",
        "",
        "## 1. Source Immutability & Asset Summary",
        f"- **Original Source Tree SHA-256:** `{audit.source_tree_sha256}`",
        f"- **Original Folder Untouched Verified:** `{validation.source_untouched}`",
        f"- **Proprietary Modules Scoped for Compilation:** {compiled_list}",
        f"- **Encrypted Model Artifacts (`.enc`):** {enc_list}",
        f"- **Externalized Secret Identifiers:** {ext_secrets}",
        "",
        "## 2. Container & Kubernetes Hardening Summary",
        f"- **Runtime Base Image:** `{runtime_image.base_image}`",
        f"- **Image Selection Rationale:** {runtime_image.rationale}",
        "- **Container Security:** `USER 65532:65532`, `readOnlyRootFilesystem: true`,",
        "  `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, "
        "`seccompProfile: RuntimeDefault`.",
        f"- **ESO Store:** `ClusterSecretStore/{answers.cluster_secret_store}` "
        f"in `{answers.k8s_namespace}`.",
        "",
        "## 3. Protection & Validation Matrix",
        "> Status legend: `Validated` (executed and verified), `Implemented` (generated, pending",
        "> cluster/registry execution), `Pending` (requires external input), `Not Applicable`.",
        "",
        *_render_matrix_rows(validation),
        "",
        "## 4. Residual Risks, GPU Memory Considerations & Recommendations",
        "- **NVIDIA GPU & Host Memory Inspection (Section 2.1):** Encrypted `.enc` files",
        "  protect weights at rest, and `SecureModelLoader` zeroes intermediate Python buffers",
        "  after session creation alongside `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`. However,",
        "  active inference weights must reside in process RAM or NVIDIA GPU VRAM, which does",
        "  not prevent inspection by a privileged host attacker. **Recommendation:** Evaluate",
        "  **NVIDIA Confidential Computing** (Hopper H100+ TEE GPUs and CC-enabled drivers)",
        "  when supported by cluster hardware to protect weights in use.",
        "- **Admission Control:** Enforce `Cosign` `@sha256` signature verification prior to",
        "  pod scheduling via **Kyverno** or **Sigstore Policy Controller**.",
        "- **Native Compilation Limits:** Compiled `.so` binaries raise reverse-engineering",
        "  cost substantially, though no native binary is mathematically impossible to analyze.",
        "",
    ]
    dest = assert_safe_destination(protected_dir / "SECURITY_REPORT.md", protected_dir, source_dir)
    dest.write_text("\n".join(lines), encoding="utf-8")
    return dest
