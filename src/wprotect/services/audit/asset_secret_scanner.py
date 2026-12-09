"""Read-only AI model discovery and sanitized credential scanner."""

import os
import re
from collections.abc import Sequence
from pathlib import Path

from wprotect.dto.secret_finding_dto import SecretFindingDTO

MODEL_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pt",
        ".pth",
        ".onnx",
        ".safetensors",
        ".bin",
        ".engine",
        ".tflite",
        ".pb",
        ".h5",
        ".keras",
        ".pkl",
        ".joblib",
    }
)
_HF_ARTIFACT_FILES: frozenset[str] = frozenset(
    {"tokenizer.json", "tokenizer.model", "vocab.txt", "model.safetensors.index.json"}
)
_SECRET_ASSIGN_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|"
    r"PRIVATE_KEY|ENCRYPTION_KEY))\s*[:=]\s*['\"]?([^'\"#\s]+)['\"]?",
    re.IGNORECASE,
)
_SAFE_VALUE_PREFIXES: tuple[str, ...] = ("<", "${", "$", "os.getenv", "os.environ", "None", "null")
_SCANNED_CONFIG_EXTS: frozenset[str] = frozenset(
    {".py", ".env", ".yaml", ".yml", ".json", ".sh", ".toml"}
)


def _infer_service_category(var_name: str) -> str:
    """Classify a detected credential variable name by backing service domain.

    Args:
        var_name (str): Credential variable identifier.

    Returns:
        str: Service domain label (`PostgreSQL`, `Milvus`, `Redis`, `Kafka`, `MinIO`, `API`).
    """
    upper = var_name.upper()
    for token, label in (
        ("POSTGRES", "PostgreSQL"),
        ("PG_", "PostgreSQL"),
        ("MILVUS", "Milvus"),
        ("REDIS", "Redis"),
        ("KAFKA", "Kafka"),
        ("MINIO", "MinIO"),
        ("MODEL_ENCRYPTION", "ModelEncryption"),
    ):
        if token in upper:
            return label
    return "ExternalAPI"


def discover_model_files(
    source_dir: Path,
    declared_paths: Sequence[str] = (),
) -> list[str]:
    """Discover AI model weights and tokenizer resources recursively in `source_dir`.

    Args:
        source_dir (Path): Read-only microservice root folder.
        declared_paths (Sequence[str]): Optional user-declared relative model paths.

    Returns:
        list[str]: Sorted unique relative POSIX paths of model files to encrypt.
    """
    found: set[str] = set()
    for rel in declared_paths:
        candidate = source_dir / rel
        if candidate.is_file():
            found.add(candidate.relative_to(source_dir).as_posix())

    for root_str, dirs, files in os.walk(source_dir):
        dirs[:] = sorted(d for d in dirs if d not in {".git", ".venv", "venv", "__pycache__"})
        for fname in sorted(files):
            full = Path(root_str) / fname
            if full.suffix.lower() in MODEL_EXTENSIONS or fname in _HF_ARTIFACT_FILES:
                found.add(full.relative_to(source_dir).as_posix())
    return sorted(found)


def _is_hardcoded_secret_value(raw_val: str) -> bool:
    """Determine whether a captured assignment value represents a literal credential.

    Args:
        raw_val (str): Right-hand assignment token stripped of quotes.

    Returns:
        bool: True when value is non-trivial and not a placeholder or env lookup.
    """
    cleaned = raw_val.strip()
    if len(cleaned) < 4:
        return False
    if cleaned.startswith(_SAFE_VALUE_PREFIXES) or cleaned.endswith(">"):
        return False
    return cleaned.lower() not in {"true", "false", "changeme", "placeholder"}


def scan_secrets_in_directory(source_dir: Path) -> list[SecretFindingDTO]:
    """Scan configuration, Docker, shell, and source files for hardcoded credentials.

    Args:
        source_dir (Path): Read-only microservice directory.

    Returns:
        list[SecretFindingDTO]: Sanitized findings containing variable names only.
    """
    findings: list[SecretFindingDTO] = []
    for root_str, dirs, files in os.walk(source_dir):
        dirs[:] = sorted(
            d for d in dirs if d not in {".git", ".venv", "venv", "__pycache__", "tests", "test"}
        )
        for fname in sorted(files):
            full = Path(root_str) / fname
            if full.suffix.lower() not in _SCANNED_CONFIG_EXTS and fname != "Dockerfile":
                continue
            rel_posix = full.relative_to(source_dir).as_posix()
            lines = full.read_text(encoding="utf-8", errors="ignore").splitlines()
            for idx, line in enumerate(lines, start=1):
                match = _SECRET_ASSIGN_RE.match(line)
                if match and _is_hardcoded_secret_value(match.group(2)):
                    var_name = match.group(1)
                    findings.append(
                        SecretFindingDTO(
                            variable_name=var_name,
                            relative_path=rel_posix,
                            line_number=idx,
                            service_category=_infer_service_category(var_name),
                            recommendation=f"Externalize {var_name.upper()} via ExternalSecret.",
                        )
                    )
    return findings
