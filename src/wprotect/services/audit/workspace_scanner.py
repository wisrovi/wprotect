"""Phase 1 read-only workspace microservice discovery and questionnaire formatter."""

import os
from pathlib import Path

from wprotect.dto.workspace_diagnosis_dto import WorkspaceDiagnosisDTO

_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "old",
    }
)
_DEP_FILENAMES: frozenset[str] = frozenset(
    {"requirements.txt", "requirements-runtime.txt", "pyproject.toml"}
)


def _is_candidate_microservice(dir_path: Path) -> bool:
    """Return True when `dir_path` looks like an original Python microservice root.

    Args:
        dir_path (Path): Directory path to inspect read-only.

    Returns:
        bool: True when Python entrypoints and packaging/Docker artifacts exist.
    """
    if dir_path.name.endswith("_protected"):
        return False
    has_entry = any(
        (dir_path / rel).is_file() for rel in ("main.py", "app.py", "app/main.py", "app/app.py")
    )
    has_meta = any(
        (dir_path / rel).is_file() for rel in ("Dockerfile", "requirements.txt", "pyproject.toml")
    )
    return has_entry and has_meta


def scan_workspace(workspace_dir: Path, max_depth: int = 4) -> WorkspaceDiagnosisDTO:
    """Perform a read-only scan of `workspace_dir` for Python microservices.

    Args:
        workspace_dir (Path): Root workspace directory to inspect.
        max_depth (int): Maximum directory recursion depth.

    Returns:
        WorkspaceDiagnosisDTO: Discovered folders, microservices, Dockerfiles, and deps.
    """
    resolved = workspace_dir.resolve()
    top_folders = sorted(
        entry.name
        for entry in resolved.iterdir()
        if entry.is_dir() and entry.name not in _IGNORED_DIRS and not entry.name.startswith(".")
    )

    services: list[str] = []
    dockerfiles: list[str] = []
    dep_files: list[str] = []

    for root_str, dirs, files in os.walk(resolved):
        current = Path(root_str)
        rel_parts = current.relative_to(resolved).parts
        if len(rel_parts) > max_depth:
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in _IGNORED_DIRS and not d.endswith("_protected"))

        if current != resolved and _is_candidate_microservice(current):
            services.append(current.relative_to(resolved).as_posix())

        for fname in sorted(files):
            rel_file = (current / fname).relative_to(resolved).as_posix()
            if fname == "Dockerfile" or fname.startswith("Dockerfile."):
                dockerfiles.append(rel_file)
            elif fname in _DEP_FILENAMES:
                dep_files.append(rel_file)

    return WorkspaceDiagnosisDTO(
        workspace_dir=str(resolved),
        available_folders=top_folders,
        detected_microservices=sorted(services),
        dockerfiles=sorted(dockerfiles),
        dependency_files=sorted(dep_files),
    )


def format_phase1_questionnaire(diagnosis: WorkspaceDiagnosisDTO) -> str:
    """Render the mandatory 6-question Phase 1 interactive configuration prompt.

    Args:
        diagnosis (WorkspaceDiagnosisDTO): Read-only workspace discovery summary.

    Returns:
        str: Formatted Markdown questionnaire ready to present to the operator.
    """
    candidates = ", ".join(diagnosis.detected_microservices) or "none auto-detected"
    lines = [
        "### PROTECTION CONFIGURATION (PHASE 1)",
        f"- **Workspace:** `{diagnosis.workspace_dir}`",
        f"- **Detected Python Microservices:** `{candidates}`",
        "",
        "**1. Target Microservice**",
        "Which folder do you want to protect?",
        "",
        "**2. Nuitka License**",
        "Do you have Nuitka Commercial configured? (`standard` | `commercial`)",
        "",
        "**3. Execution Hardware**",
        "Where will the protected container run? (`cpu` | `gpu` | `cpu_gpu` | `undefined`)",
        "",
        "**4. AI Models**",
        "Which AI model paths does the service use? (Leave empty for automatic detection)",
        "",
        "**5. Model Encryption**",
        "How should the AES-256 key be managed? (`generate` | `existing` | `vault_eso`)",
        "",
        "**6. Harbor and Kubernetes**",
        "Provide Harbor URL, Harbor project, existing `ClusterSecretStore` name, and K8s namespace",
        "(placeholders will be used for any value not yet defined; never paste raw credentials).",
    ]
    return "\n".join(lines)
