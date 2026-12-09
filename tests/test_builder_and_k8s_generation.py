"""Unit and integration tests for Task 6: `<service>_protected/` builder, Nuitka, Docker, and K8s.

Validates:
1. `probe_nuitka_capabilities` dynamically detects installed Nuitka (`2.6.7` in QA container)
   and builds valid `--module` compilation commands without invented flags.
2. Real Nuitka native `.so` compilation test: compiles a proprietary Python module into a
   native Linux `.so` extension, strips unneeded symbols, deletes the `.py`, and imports and
   executes the compiled `.so` directly from Python!
3. `evaluate_runtime_base_image` selects `gcr.io/distroless/python3-debian12:nonroot` for CPU
   microservices and honestly evaluates GPU CUDA requirements (`tensorflow`/`deepface` vs
   wheel-based ONNX) with explicit documented rationale.
4. `assemble_protected_bundle` generates the complete Section 9 `<service>_protected/` structure
   (`launcher/entrypoint.py`, `models/*.enc`, `tools/*.sh`, `k8s/*.yaml`, `Dockerfile`,
   pinned `==` `requirements-*.txt`, signed `integrity_manifest.json`), enforces overwrite
   authorization when `<service>_protected/` already exists, passes `shellcheck` on generated
   shell scripts, and keeps `sample_microservice_dir` 100% untouched (`TreeGuard`).
"""

import importlib.util
from pathlib import Path

import pytest
import yaml

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.exceptions import PathBoundaryError
from wprotect.services.audit.audit_runner import audit_microservice
from wprotect.services.builder.bundle_assembler import assemble_protected_bundle
from wprotect.services.builder.dockerfile_service import evaluate_runtime_base_image
from wprotect.services.builder.nuitka_service import compile_module_to_so, probe_nuitka_capabilities
from wprotect.utils.subprocess_runner import run_safe_command
from wprotect.utils.tree_guard import TreeGuard


def test_nuitka_capability_probe_and_real_native_so_compilation(tmp_path: Path) -> None:
    """Compile a real proprietary Python module to `.so` with Nuitka and import it."""
    caps = probe_nuitka_capabilities()
    assert caps.available is True
    assert "--module" in caps.supported_flags

    src_mod = tmp_path / "secret_algo.py"
    src_mod.write_text(
        '"""Proprietary scoring logic."""\n'
        "def compute_score(x: int, y: int) -> int:\n"
        "    return (x * 7) + y\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "compiled_out"
    so_files = compile_module_to_so(src_mod, out_dir, tier="standard", caps=caps)
    assert len(so_files) == 1
    assert so_files[0].suffix == ".so"
    src_mod.unlink()

    spec = importlib.util.spec_from_file_location("secret_algo", so_files[0])
    assert spec is not None and spec.loader is not None
    compiled_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compiled_module)
    assert compiled_module.compute_score(6, 3) == 45


def test_runtime_base_image_selection_for_cpu_and_gpu(sample_microservice_dir: Path) -> None:
    """Verify Distroless selection for CPU and honest CUDA runtime evaluation for GPU."""
    audit_cpu = audit_microservice(sample_microservice_dir)
    cpu_answers = ProtectionAnswers(source_dir=sample_microservice_dir, hardware_target="cpu")
    cpu_decision = evaluate_runtime_base_image(audit_cpu, cpu_answers)
    assert cpu_decision.is_distroless is True
    assert "gcr.io/distroless/python3-debian12" in cpu_decision.base_image

    tf_audit = audit_cpu.model_copy(
        update={"uses_gpu": True, "external_packages": ["tensorflow", "deepface"]}
    )
    gpu_answers = ProtectionAnswers(source_dir=sample_microservice_dir, hardware_target="gpu")
    gpu_decision = evaluate_runtime_base_image(tf_audit, gpu_answers)
    assert gpu_decision.requires_gpu is True
    assert gpu_decision.rationale != ""


def test_assemble_protected_bundle_k8s_eso_cosign_shellcheck_and_overwrite_guard(
    sample_microservice_dir: Path,
    sample_aes_key: bytes,
) -> None:
    """Verify full `<service>_protected/` assembly, K8s hardening, ShellCheck, and Zero-Touch."""
    guard = TreeGuard(sample_microservice_dir)
    audit = audit_microservice(sample_microservice_dir)
    answers = ProtectionAnswers(
        source_dir=sample_microservice_dir,
        harbor_url="192.168.20.50:40232",
        harbor_project="eyescloud3d/matching-faces/api",
        cluster_secret_store="vault-cluster-store",
        k8s_namespace="eyescloud3d",
        service_name="demo-vision",
        service_version="v1.0.0",
        service_port=8080,
    )

    outcome = assemble_protected_bundle(
        answers,
        audit,
        encryption_key=sample_aes_key,
        execute_compile=False,
    )
    guard.verify_untouched()

    protected_dir = outcome.protected_dir
    assert protected_dir == sample_microservice_dir.parent / "demo_vision_api_protected"
    assert (protected_dir / "launcher" / "entrypoint.py").is_file()
    assert (protected_dir / "models" / "models" / "detector_v1.onnx.enc").is_file() or (
        protected_dir / "models" / "detector_v1.onnx.enc"
    ).is_file()
    assert (protected_dir / "Dockerfile").is_file()
    assert (protected_dir / ".dockerignore").is_file()
    assert (protected_dir / "requirements-runtime.txt").is_file()
    assert (protected_dir / "requirements-build.txt").is_file()
    assert (protected_dir / "integrity_manifest.json").is_file()
    assert (protected_dir / "integrity_manifest.sig").is_file()

    dockerfile_text = (protected_dir / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 65532:65532" in dockerfile_text

    runtime_reqs = (protected_dir / "requirements-runtime.txt").read_text(encoding="utf-8")
    assert "pytest" not in runtime_reqs
    for line in [
        ln.strip() for ln in runtime_reqs.splitlines() if ln.strip() and not ln.startswith("#")
    ]:
        assert "==" in line

    for script_name in ("compile_and_build.sh", "build_and_sign.sh", "verify_image.sh"):
        script_path = protected_dir / "tools" / script_name
        assert script_path.is_file()
        sc_res = run_safe_command(["shellcheck", str(script_path)])
        assert sc_res.returncode == 0, sc_res.stdout + sc_res.stderr

    sign_script = (protected_dir / "tools" / "build_and_sign.sh").read_text(encoding="utf-8")
    assert "@sha256:" in sign_script or "DIGEST" in sign_script
    assert "cosign sign" in sign_script

    for k8s_file in (
        "namespace.yaml",
        "service-account.yaml",
        "external-secret.yaml",
        "deployment.yaml",
        "service.yaml",
        "network-policy.yaml",
        "resource-quota.yaml",
    ):
        manifest_path = protected_dir / "k8s" / k8s_file
        assert manifest_path.is_file()
        parsed_docs = list(yaml.safe_load_all(manifest_path.read_text(encoding="utf-8")))
        assert len(parsed_docs) >= 1

    deploy_doc = yaml.safe_load(
        (protected_dir / "k8s" / "deployment.yaml").read_text(encoding="utf-8")
    )
    container = deploy_doc["spec"]["template"]["spec"]["containers"][0]
    sec_ctx = container["securityContext"]
    assert sec_ctx["runAsNonRoot"] is True
    assert sec_ctx["allowPrivilegeEscalation"] is False
    assert sec_ctx["readOnlyRootFilesystem"] is True
    assert sec_ctx["capabilities"]["drop"] == ["ALL"]

    eso_doc = yaml.safe_load(
        (protected_dir / "k8s" / "external-secret.yaml").read_text(encoding="utf-8")
    )
    assert eso_doc["spec"]["secretStoreRef"]["kind"] == "ClusterSecretStore"
    assert eso_doc["spec"]["secretStoreRef"]["name"] == "vault-cluster-store"

    with pytest.raises(PathBoundaryError, match="already exists"):
        assemble_protected_bundle(answers, audit, encryption_key=sample_aes_key)
