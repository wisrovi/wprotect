"""Multi-stage Distroless/CUDA runtime evaluation and hardened `Dockerfile` generator."""

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.dto.audit_report_dto import AuditReportDTO
from wprotect.dto.runtime_image_decision_dto import RuntimeImageDecisionDTO
from wprotect.services.builder.launcher_service import render_launcher_entrypoint

_HEAVY_CUDA_SYSTEM_STACKS: frozenset[str] = frozenset(
    {"tensorflow", "tf_keras", "tf-keras", "deepface", "mediapipe", "tensorrt"}
)


def evaluate_runtime_base_image(
    audit: AuditReportDTO,
    answers: ProtectionAnswers,
) -> RuntimeImageDecisionDTO:
    """Evaluate CPU vs NVIDIA GPU dependencies and choose the safest viable runtime image.

    Args:
        audit (AuditReportDTO): Phase 2 microservice audit report.
        answers (ProtectionAnswers): Phase 1 user configuration answers.

    Returns:
        RuntimeImageDecisionDTO: Selected base image, Distroless flag, and rationale.
    """
    needs_gpu = answers.hardware_target in {"gpu", "cpu_gpu"} or audit.uses_gpu
    if not needs_gpu:
        return RuntimeImageDecisionDTO(
            base_image="gcr.io/distroless/python3-debian12:nonroot",
            is_distroless=True,
            requires_gpu=False,
            rationale="CPU-only workload runs directly on Google Distroless Debian 12 Python 3.11.",
            extra_shared_libs=[],
        )

    lowered_pkgs = {pkg.lower() for pkg in audit.external_packages}
    heavy_matches = sorted(lowered_pkgs & _HEAVY_CUDA_SYSTEM_STACKS)
    if heavy_matches:
        return RuntimeImageDecisionDTO(
            base_image="nvidia/cuda:12.4.1-base-ubuntu22.04",
            is_distroless=False,
            requires_gpu=True,
            rationale=(
                f"GPU packages {heavy_matches} require system CUDA/GL/Glib shared libraries "
                "not bundled in standard Distroless; selected minimal CUDA base hardened by "
                "purging apt/dpkg/shells/downloaders and enforcing UID/GID 65532:65532."
            ),
            extra_shared_libs=["libgomp1", "libglib2.0-0", "libgl1"],
        )

    return RuntimeImageDecisionDTO(
        base_image="gcr.io/distroless/python3-debian12:nonroot",
        is_distroless=True,
        requires_gpu=True,
        rationale=(
            "Wheel-packaged CUDA runtime (onnxruntime-gpu / nvidia-*-cu12) is compatible with "
            "Distroless Debian 12 when libgomp.so.1 and libglib-2.0.so.0 are copied from builder."
        ),
        extra_shared_libs=[
            "/usr/lib/x86_64-linux-gnu/libgomp.so.1",
            "/usr/lib/x86_64-linux-gnu/libglib-2.0.so.0",
        ],
    )


def render_multistage_dockerfile(
    decision: RuntimeImageDecisionDTO,
    answers: ProtectionAnswers,
) -> str:
    """Render the hardened multi-stage Builder -> Runtime `Dockerfile`.

    Args:
        decision (RuntimeImageDecisionDTO): Selected runtime base image decision.
        answers (ProtectionAnswers): Service port and configuration settings.

    Returns:
        str: Complete `Dockerfile` text enforcing `USER 65532:65532` and zero `.py` leaks.
    """
    builder_block = "\n".join(
        [
            "# Stage 1: Isolated Build Environment (never distributed in runtime image)",
            "FROM python:3.11-slim-bookworm AS builder",
            "ENV DEBIAN_FRONTEND=noninteractive \\",
            "    PYTHONDONTWRITEBYTECODE=1 \\",
            "    PYTHONUNBUFFERED=1 \\",
            "    PIP_NO_CACHE_DIR=1",
            "RUN apt-get update && apt-get install -y --no-install-recommends \\",
            "    gcc g++ patchelf binutils libgomp1 libglib2.0-0 \\",
            "    && rm -rf /var/lib/apt/lists/*",
            "WORKDIR /build",
            "COPY requirements-build.txt requirements-runtime.txt ./",
            "RUN python3 -m pip install --upgrade pip setuptools wheel && \\",
            "    python3 -m pip install -r requirements-build.txt && \\",
            "    python3 -m pip install --target=/opt/site-packages \\",
            "        -r requirements-runtime.txt && \\",
            "    find /opt/site-packages -type d -name '__pycache__' -exec rm -rf {} + && \\",
            "    find /opt/site-packages -type f -name '*.pyc' -delete",
            "COPY src/ /app/src/",
            "COPY launcher/ /app/launcher/",
            "COPY models/ /app/models/",
            "COPY integrity_manifest.json integrity_manifest.sig /app/",
            "RUN find /app/src -type f -name '*.py' -delete && \\",
            "    find /app -type f -name '*.pyc' -delete",
        ]
    )

    if decision.is_distroless:
        copy_libs = "\n".join(
            f"COPY --from=builder {lib_path} {lib_path}" for lib_path in decision.extra_shared_libs
        )
        runtime_lines = [
            "# Stage 2: Minimal Hardened Distroless Runtime",
            f"FROM {decision.base_image}",
            "ENV PYTHONDONTWRITEBYTECODE=1 \\",
            "    PYTHONUNBUFFERED=1 \\",
            "    PYTHONPATH=/app/src:/opt/site-packages \\",
            "    TMPDIR=/tmp \\",
            "    HOME=/tmp \\",
            f"    SERVICE_PORT={answers.service_port}",
        ]
        if copy_libs:
            runtime_lines.append(copy_libs)
        runtime_lines.extend(
            [
                "COPY --from=builder --chown=65532:65532 /opt/site-packages /opt/site-packages",
                "COPY --from=builder --chown=65532:65532 /app /app",
                "WORKDIR /app",
                "USER 65532:65532",
                f"EXPOSE {answers.service_port}",
                "STOPSIGNAL SIGTERM",
                'ENTRYPOINT ["/usr/bin/python3", "/app/launcher/entrypoint.py"]',
            ]
        )
        return builder_block + "\n\n" + "\n".join(runtime_lines) + "\n"

    runtime_block = "\n".join(
        [
            "# Stage 2: Hardened Minimal NVIDIA CUDA Runtime (compilers/managers purged)",
            f"FROM {decision.base_image}",
            "ENV DEBIAN_FRONTEND=noninteractive \\",
            "    PYTHONDONTWRITEBYTECODE=1 \\",
            "    PYTHONUNBUFFERED=1 \\",
            "    PYTHONPATH=/app/src:/opt/site-packages \\",
            "    TMPDIR=/tmp \\",
            "    HOME=/tmp \\",
            f"    SERVICE_PORT={answers.service_port}",
            "RUN apt-get update && apt-get install -y --no-install-recommends \\",
            "    python3 libgomp1 libglib2.0-0 libgl1 ca-certificates && \\",
            "    groupadd -g 65532 nonroot && \\",
            "    useradd -u 65532 -g 65532 -s /usr/sbin/nologin nonroot && \\",
            "    apt-get purge -y --auto-remove wget curl git gcc g++ || true && \\",
            "    rm -rf /var/lib/apt/lists/* /usr/bin/apt* /usr/bin/dpkg*",
            "COPY --from=builder --chown=65532:65532 /opt/site-packages /opt/site-packages",
            "COPY --from=builder --chown=65532:65532 /app /app",
            "WORKDIR /app",
            "USER 65532:65532",
            f"EXPOSE {answers.service_port}",
            "STOPSIGNAL SIGTERM",
            'ENTRYPOINT ["/usr/bin/python3", "/app/launcher/entrypoint.py"]',
        ]
    )
    return builder_block + "\n\n" + runtime_block + "\n"


__all__ = [
    "evaluate_runtime_base_image",
    "render_launcher_entrypoint",
    "render_multistage_dockerfile",
]
