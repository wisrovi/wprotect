"""Read-only Python AST classifier separating proprietary modules from external packages."""

import ast
import os
import re
from dataclasses import dataclass
from pathlib import Path

from wprotect.services.audit.package_catalogs import DEV_ONLY_PACKAGES, EXTERNAL_NEVER_COMPILE

_GPU_TOKENS: tuple[str, ...] = (
    "CUDAExecutionProvider",
    "torch.cuda",
    "nvidia",
    "cudnn",
    "cuda_malloc_async",
)


@dataclass(frozen=True)
class PythonAuditSummary:
    """Aggregated AST findings across all Python files in a microservice.

    Attributes:
        framework (str): Detected web framework (`fastapi`, `flask`, `generic`).
        entrypoint_file (str): Detected primary entrypoint relative path.
        proprietary_modules (list[str]): Relative paths of proprietary `.py` files.
        imported_externals (list[str]): Imported third-party top-level package names.
        uses_gpu (bool): True when GPU execution providers or CUDA calls appear.
        has_string_uvicorn_target (bool): True when `uvicorn.run('mod:app')` is used.
        has_dynamic_imports (bool): True when `importlib.import_module` or `__import__` appears.
    """

    framework: str
    entrypoint_file: str
    proprietary_modules: list[str]
    imported_externals: list[str]
    uses_gpu: bool
    has_string_uvicorn_target: bool
    has_dynamic_imports: bool


def _collect_top_imports(tree: ast.AST) -> set[str]:
    """Extract top-level imported module names from a parsed Python AST.

    Args:
        tree (ast.AST): Parsed Python syntax tree.

    Returns:
        set[str]: Top-level package names imported in the module.
    """
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


def _has_uvicorn_string_app(tree: ast.AST) -> bool:
    """Detect `uvicorn.run('main:app', ...)` string import calls in an AST.

    Args:
        tree (ast.AST): Parsed Python syntax tree.

    Returns:
        bool: True when first argument to `uvicorn.run` is a string constant.
    """
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr != "run" or not node.args:
            continue
        first_arg = node.args[0]
        if (
            isinstance(first_arg, ast.Constant)
            and isinstance(first_arg.value, str)
            and ":" in first_arg.value
        ):
            return True
    return False


def parse_runtime_requirements(source_dir: Path) -> list[str]:
    """Read `requirements.txt` and return runtime package names excluding dev tools.

    Args:
        source_dir (Path): Microservice source directory.

    Returns:
        list[str]: Filtered list of external runtime package names.
    """
    req_file = source_dir / "requirements.txt"
    if not req_file.is_file():
        return []

    packages: set[str] = set()
    for raw_line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        cleaned = raw_line.split("#", 1)[0].strip()
        if not cleaned or cleaned.startswith(("-", "git+")):
            continue
        pkg_name = re.split(r"[=<>!~\[\s]", cleaned, maxsplit=1)[0].strip()
        if pkg_name and pkg_name.lower() not in DEV_ONLY_PACKAGES:
            packages.add(pkg_name)
    return sorted(packages)


def inspect_python_sources(source_dir: Path) -> PythonAuditSummary:
    """Inspect all non-test Python files in `source_dir` via static AST parsing.

    Args:
        source_dir (Path): Read-only microservice directory.

    Returns:
        PythonAuditSummary: Classified proprietary modules, framework, and flags.
    """
    proprietary: list[str] = []
    local_roots: set[str] = set()
    all_imports: set[str] = set()
    flags = [False, False, False]

    for root_str, dirs, files in os.walk(source_dir):
        dirs[:] = sorted(
            d for d in dirs if d not in {"tests", "test", "__pycache__", ".venv", "venv"}
        )
        for fname in sorted(files):
            if not fname.endswith(".py"):
                continue
            full = Path(root_str) / fname
            rel = full.relative_to(source_dir).as_posix()
            local_roots.add(rel.split("/")[0].removesuffix(".py"))
            if fname != "gui.py":
                proprietary.append(rel)

            text = full.read_text(encoding="utf-8", errors="ignore")
            flags[0] = flags[0] or any(tok in text for tok in _GPU_TOKENS)
            flags[2] = flags[2] or ("import_module(" in text or "__import__(" in text)
            try:
                tree = ast.parse(text, filename=rel)
            except SyntaxError:
                continue
            all_imports.update(_collect_top_imports(tree))
            flags[1] = flags[1] or _has_uvicorn_string_app(tree)

    framework = (
        "fastapi"
        if "fastapi" in all_imports
        else ("flask" if "flask" in all_imports else "generic")
    )
    entry = "app/main.py" if (source_dir / "app" / "main.py").is_file() else "main.py"
    externals = sorted(
        pkg
        for pkg in all_imports
        if pkg not in local_roots and pkg.lower() not in DEV_ONLY_PACKAGES
    )
    return PythonAuditSummary(
        framework=framework,
        entrypoint_file=entry,
        proprietary_modules=sorted(proprietary),
        imported_externals=externals,
        uses_gpu=flags[0],
        has_string_uvicorn_target=flags[1],
        has_dynamic_imports=flags[2],
    )


__all__ = [
    "DEV_ONLY_PACKAGES",
    "EXTERNAL_NEVER_COMPILE",
    "PythonAuditSummary",
    "inspect_python_sources",
    "parse_runtime_requirements",
]
