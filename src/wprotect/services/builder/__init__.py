"""Isolated `<service>_protected/` Nuitka, Docker, Supply-Chain, and K8s builder services."""

from wprotect.services.builder.bundle_assembler import (
    BundleAssemblyOutcome,
    assemble_protected_bundle,
)
from wprotect.services.builder.dockerfile_service import (
    evaluate_runtime_base_image,
    render_launcher_entrypoint,
    render_multistage_dockerfile,
)
from wprotect.services.builder.k8s_eso_service import generate_k8s_manifests
from wprotect.services.builder.nuitka_service import (
    build_nuitka_module_cmd,
    compile_module_to_so,
    probe_nuitka_capabilities,
)

__all__ = [
    "BundleAssemblyOutcome",
    "assemble_protected_bundle",
    "build_nuitka_module_cmd",
    "compile_module_to_so",
    "evaluate_runtime_base_image",
    "generate_k8s_manifests",
    "probe_nuitka_capabilities",
    "render_launcher_entrypoint",
    "render_multistage_dockerfile",
]
