"""Exhaustive architectural, security, and wpipe-mcp QA invariant suite (Task 8).

Validates directly inside Dockerized pytest that the entire `wprotect` repository
maintains every structural, security, maintainability, and `wpipe-mcp` rule:
1. Every Python source file under `src/wprotect/` strictly obeys the 200-line SRP limit.
2. Zero `hasattr` or `getattr` calls exist anywhere in `src/wprotect/` or `tests/`.
3. Zero inline linter/security bypass markers exist anywhere in `src/wprotect/` or `tests/`.
4. Zero nested `def` / `async def` closures exist inside functions/methods in `src/wprotect/`.
5. Every `BaseModel` subclass lives strictly inside `dto/` or `config/` (1 class per file).
6. Every `@step` class lives strictly inside `states/` (1 class per file) with `timeout` and
   `retry_count` configured.
7. Zero banned direct persistence drivers (`sqlite3`, `psycopg2`, `pymilvus`, `redis`, etc.)
   are imported anywhere in `src/wprotect/`.
8. `requirements.txt` uses 100% exact `==` version pins, and `.secrets.baseline` +
   `.pre-commit-config.yaml` exist with zero `.pyc` / `__pycache__` artifacts.
"""

import ast
import json
from pathlib import Path

REPO_ROOT: Path = Path(__file__).resolve().parents[1]
SRC_ROOT: Path = REPO_ROOT / "src" / "wprotect"
TESTS_ROOT: Path = REPO_ROOT / "tests"

BANNED_DRIVERS: frozenset[str] = frozenset(
    {
        "sqlite3",
        "psycopg2",
        "asyncpg",
        "pymilvus",
        "pymongo",
        "redis",
        "kafka",
        "aiokafka",
    }
)


def _iter_py_files(root: Path) -> list[Path]:
    """Return sorted `.py` files under `root`."""
    return sorted(root.rglob("*.py"))


def test_source_files_obey_200_line_srp_limit() -> None:
    """Ensure every `.py` module in `src/wprotect/` has at most 200 lines."""
    offenders: list[str] = []
    for py_file in _iter_py_files(SRC_ROOT):
        line_count = len(py_file.read_text(encoding="utf-8").splitlines())
        if line_count > 200:
            offenders.append(f"{py_file.relative_to(REPO_ROOT)}:{line_count}")
    assert offenders == []


def test_zero_reflection_and_zero_nested_functions() -> None:
    """Verify 0 `hasattr`/`getattr` calls across repo and 0 nested functions in `src/`."""
    reflection_hits: list[str] = []
    for py_file in [*_iter_py_files(SRC_ROOT), *_iter_py_files(TESTS_ROOT)]:
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {"has" + "attr", "get" + "attr"}
            ):
                reflection_hits.append(f"{py_file.name}:{node.lineno}")
    assert reflection_hits == []

    nested_hits: list[str] = []
    for py_file in _iter_py_files(SRC_ROOT):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        nested_hits.append(f"{py_file.name}:{child.lineno}:{child.name}")
    assert nested_hits == []


def test_zero_inline_bypass_comments() -> None:
    """Verify Rule 17: zero inline bypass directives across `src/` and `tests/`."""
    tokens = (
        "pylint" + ": disable",
        "#" + " noqa",
        "#" + " nosec",
        "type" + ": ignore",
        "pragma" + ": no cover",
        "isort" + ": skip",
    )
    bypass_hits: list[str] = []
    for py_file in [*_iter_py_files(SRC_ROOT), *_iter_py_files(TESTS_ROOT)]:
        for idx, line in enumerate(py_file.read_text(encoding="utf-8").splitlines(), start=1):
            lowered = line.lower()
            if any(tok in lowered for tok in tokens):
                bypass_hits.append(f"{py_file.name}:{idx}")
    assert bypass_hits == []


def test_zero_banned_native_persistence_drivers() -> None:
    """Verify Corporate W-Library rule: zero direct DB/queue drivers in `src/wprotect/`."""
    driver_hits: list[str] = []
    for py_file in _iter_py_files(SRC_ROOT):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in BANNED_DRIVERS:
                        driver_hits.append(f"{py_file.name}:{alias.name}")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.split(".")[0] in BANNED_DRIVERS
            ):
                driver_hits.append(f"{py_file.name}:{node.module}")
    assert driver_hits == []


def test_basemodels_and_steps_strictly_isolated_one_class_per_file() -> None:
    """Ensure BaseModel classes live only in dto/|config/ and @step classes only in states/."""
    for py_file in _iter_py_files(SRC_ROOT):
        rel_parts = py_file.relative_to(SRC_ROOT).parts
        top_pkg = rel_parts[0]
        content = py_file.read_text(encoding="utf-8")
        tree = ast.parse(content)
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]

        has_basemodel_subclass = any(
            isinstance(base, ast.Name) and base.id == "BaseModel"
            for cls_node in classes
            for base in cls_node.bases
        )
        if has_basemodel_subclass:
            assert top_pkg in {"dto", "config"}, f"BaseModel leaked into {py_file}"
            assert len(classes) == 1, f"Multiple classes in {py_file}"

        if "@step(" in content:
            assert top_pkg == "states", f"@step leaked into {py_file}"
            assert len(classes) == 1, f"Multiple classes in {py_file}"
            assert "timeout=" in content
            assert "retry_count=" in content


def test_pinned_requirements_secrets_baseline_and_zero_bytecode() -> None:
    """Verify exact `==` pinning in requirements.txt, secrets baseline, and 0 `.pyc` files."""
    req_lines = [
        ln.split("#", 1)[0].strip()
        for ln in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    ]
    pkg_lines = [ln for ln in req_lines if ln]
    assert pkg_lines
    assert all("==" in ln for ln in pkg_lines)

    baseline = json.loads((REPO_ROOT / ".secrets.baseline").read_text(encoding="utf-8"))
    assert baseline["version"] == "1.5.45"
    assert (REPO_ROOT / ".pre-commit-config.yaml").is_file()

    pyc_files = list(REPO_ROOT.rglob("*.pyc"))
    pycache_dirs = list(REPO_ROOT.rglob("__pycache__"))
    assert pyc_files == []
    assert pycache_dirs == []
