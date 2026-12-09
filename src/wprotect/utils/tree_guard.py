"""Cryptographic source-tree immutability guard and output path boundary checks."""

import hashlib
import os
from pathlib import Path

from wprotect.exceptions import PathBoundaryError, SourceMutationError


def _hash_single_file(file_path: Path) -> str:
    """Compute a streaming SHA-256 hex digest for a single file or symlink.

    Args:
        file_path (Path): Path to the file or symbolic link to hash.

    Returns:
        str: Hexadecimal SHA-256 digest representing content and link target.
    """
    hasher = hashlib.sha256()
    if file_path.is_symlink():
        hasher.update(b"SYMLINK:")
        hasher.update(os.readlink(file_path).encode("utf-8", errors="surrogateescape"))
        return hasher.hexdigest()

    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_tree_digest(root: Path) -> tuple[str, dict[str, str]]:
    """Compute a deterministic SHA-256 snapshot of all files under a directory.

    Args:
        root (Path): Root directory to snapshot read-only.

    Returns:
        tuple[str, dict[str, str]]: Overall tree SHA-256 hex digest and per-file map.

    Raises:
        SourceMutationError: If the root directory does not exist or is not a folder.
    """
    resolved_root = root.resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        raise SourceMutationError(f"Source directory does not exist: {resolved_root}")

    file_hashes: dict[str, str] = {}
    for current_root, dirs, files in os.walk(resolved_root, followlinks=False):
        dirs.sort()
        for filename in sorted(files):
            full_path = Path(current_root) / filename
            rel_posix = full_path.relative_to(resolved_root).as_posix()
            file_hashes[rel_posix] = _hash_single_file(full_path)

    tree_hasher = hashlib.sha256()
    for rel_posix in sorted(file_hashes):
        tree_hasher.update(f"{rel_posix}:{file_hashes[rel_posix]}\n".encode())
    return tree_hasher.hexdigest(), file_hashes


def assert_safe_destination(
    target_path: Path,
    protected_root: Path,
    source_root: Path,
) -> Path:
    """Verify a write destination stays strictly inside `protected_root` and outside `source_root`.

    Args:
        target_path (Path): Candidate destination path before writing or deleting.
        protected_root (Path): Authorized `<service>_protected` root directory.
        source_root (Path): Read-only original microservice root directory.

    Returns:
        Path: Canonical resolved path inside `protected_root`.

    Raises:
        PathBoundaryError: If `protected_root` overlaps `source_root`, or `target_path`
            escapes `protected_root` via `..` traversal or symbolic links.
    """
    resolved_source = source_root.resolve()
    resolved_protected = protected_root.resolve()

    if (
        resolved_protected == resolved_source
        or resolved_source in resolved_protected.parents
        or resolved_protected in resolved_source.parents
    ):
        raise PathBoundaryError(
            f"Protected directory '{resolved_protected}' overlaps source '{resolved_source}'."
        )

    if target_path.is_symlink():
        resolved_target = target_path.resolve()
    else:
        resolved_parent = target_path.parent.resolve()
        resolved_target = (resolved_parent / target_path.name).resolve()

    if resolved_target != resolved_protected and resolved_protected not in resolved_target.parents:
        raise PathBoundaryError(
            f"Target path '{target_path}' escapes protected root '{resolved_protected}'."
        )
    if resolved_target == resolved_source or resolved_source in resolved_target.parents:
        raise PathBoundaryError(
            f"Target path '{target_path}' points inside read-only source '{resolved_source}'."
        )
    return resolved_target


class TreeGuard:
    """Cryptographic guard proving an original microservice directory stays untouched.

    Attributes:
        source_root (Path): Canonical read-only source directory path.
        initial_digest (str): Baseline SHA-256 tree digest captured at initialization.
        initial_files (dict[str, str]): Baseline per-file SHA-256 digest mapping.
    """

    def __init__(self, source_root: Path) -> None:
        """Capture baseline cryptographic snapshot of `source_root`.

        Args:
            source_root (Path): Original microservice folder to protect read-only.
        """
        self.source_root: Path = source_root.resolve()
        digest, files = compute_tree_digest(self.source_root)
        self.initial_digest: str = digest
        self.initial_files: dict[str, str] = files

    def verify_untouched(self) -> None:
        """Re-hash `source_root` and fail immediately if any file changed.

        Raises:
            SourceMutationError: If files were added, deleted, or modified in `source_root`.
        """
        current_digest, current_files = compute_tree_digest(self.source_root)
        if current_digest == self.initial_digest:
            return

        initial_keys = set(self.initial_files)
        current_keys = set(current_files)
        added = sorted(current_keys - initial_keys)
        deleted = sorted(initial_keys - current_keys)
        modified = sorted(
            key
            for key in (initial_keys & current_keys)
            if self.initial_files[key] != current_files[key]
        )

        reasons: list[str] = []
        if added:
            reasons.append(f"added={added}")
        if deleted:
            reasons.append(f"deleted={deleted}")
        if modified:
            reasons.append(f"modified={modified}")
        detail = ", ".join(reasons) or "digest mismatch"
        raise SourceMutationError(
            f"Read-only source directory '{self.source_root}' was mutated ({detail})."
        )
