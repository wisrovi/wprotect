"""Dynamic Nuitka Standard/Commercial capability probing and `.so` compilation service."""

import shutil
import sys
from pathlib import Path

from wprotect.config.protection_answers import NuitkaTier
from wprotect.dto.nuitka_capabilities_dto import NuitkaCapabilitiesDTO
from wprotect.exceptions import WProtectError
from wprotect.utils.subprocess_runner import run_safe_command

_CANDIDATE_FLAGS: tuple[str, ...] = (
    "--module",
    "--remove-output",
    "--no-pyi-file",
    "--enable-plugin=commercial-file",
    "--python-flag=no_docstrings",
    "--python-flag=no_asserts",
)


def probe_nuitka_capabilities(python_exe: str = sys.executable) -> NuitkaCapabilitiesDTO:
    """Inspect the installed Nuitka compiler dynamically without assuming flags.

    Args:
        python_exe (str): Python interpreter executable to run `-m nuitka`.

    Returns:
        NuitkaCapabilitiesDTO: Installed status, version, commercial support, and flags.
    """
    ver_res = run_safe_command([python_exe, "-m", "nuitka", "--version"], timeout=30)
    if ver_res.returncode != 0:
        return NuitkaCapabilitiesDTO(available=False, version="unavailable")

    first_line = ver_res.stdout.strip().splitlines()[0] if ver_res.stdout.strip() else "unknown"
    help_res = run_safe_command([python_exe, "-m", "nuitka", "--help"], timeout=30)
    help_text = help_res.stdout + "\n" + help_res.stderr

    supported: list[str] = []
    for flag in _CANDIDATE_FLAGS:
        base_token = flag.split("=", 1)[0]
        if base_token in help_text:
            supported.append(flag)

    is_commercial = "commercial" in ver_res.stdout.lower() or "commercial-file" in help_text
    return NuitkaCapabilitiesDTO(
        available=True,
        version=first_line.strip(),
        commercial_plugins_available=is_commercial,
        supported_flags=supported,
    )


def build_nuitka_module_cmd(
    target_path: Path,
    output_dir: Path,
    *,
    tier: NuitkaTier,
    caps: NuitkaCapabilitiesDTO,
    python_exe: str = sys.executable,
) -> list[str]:
    """Construct a verified Nuitka `--module` command vector using only supported flags.

    Args:
        target_path (Path): Python module file or package directory to compile.
        output_dir (Path): Output directory for generated `.so` extensions.
        tier (NuitkaTier): Requested Nuitka tier (`standard` or `commercial`).
        caps (NuitkaCapabilitiesDTO): Dynamically probed compiler capabilities.
        python_exe (str): Python interpreter running Nuitka.

    Returns:
        list[str]: Safe argument list ready for `run_safe_command`.
    """
    cmd = [python_exe, "-m", "nuitka", "--module"]
    if "--remove-output" in caps.supported_flags:
        cmd.append("--remove-output")
    if "--no-pyi-file" in caps.supported_flags:
        cmd.append("--no-pyi-file")
    if target_path.is_dir():
        cmd.append(f"--include-package={target_path.name}")
    if tier == "commercial" and caps.commercial_plugins_available:
        for comm_flag in ("--python-flag=no_docstrings", "--python-flag=no_asserts"):
            if comm_flag in caps.supported_flags:
                cmd.append(comm_flag)
    cmd.extend([f"--output-dir={output_dir}", str(target_path)])
    return cmd


def _strip_shared_objects(so_paths: list[Path]) -> None:
    """Apply `strip --strip-unneeded` to compiled `.so` binaries when `strip` is available.

    Args:
        so_paths (list[Path]): Compiled `.so` file paths to strip.
    """
    strip_bin = shutil.which("strip")
    if strip_bin is None:
        return
    for so_file in so_paths:
        run_safe_command([strip_bin, "--strip-unneeded", str(so_file)], timeout=30)


def compile_module_to_so(
    target_path: Path,
    output_dir: Path,
    *,
    tier: NuitkaTier,
    caps: NuitkaCapabilitiesDTO,
    python_exe: str = sys.executable,
    apply_strip: bool = True,
) -> list[Path]:
    """Compile a proprietary Python module or package into native Linux `.so` extension(s).

    Args:
        target_path (Path): Source module or staged package path.
        output_dir (Path): Destination directory for `.so` artifacts.
        tier (NuitkaTier): Nuitka license tier (`standard` or `commercial`).
        caps (NuitkaCapabilitiesDTO): Probed Nuitka capabilities.
        python_exe (str): Python interpreter executable.
        apply_strip (bool): Strip unneeded debug symbols when `strip` exists.

    Returns:
        list[Path]: Generated `.so` shared library paths.

    Raises:
        WProtectError: If Nuitka is unavailable or compilation exits non-zero.
    """
    if not caps.available:
        raise WProtectError("Nuitka compiler is not installed in the current build environment.")

    output_dir.mkdir(parents=True, exist_ok=True)
    cmd = build_nuitka_module_cmd(
        target_path, output_dir, tier=tier, caps=caps, python_exe=python_exe
    )
    res = run_safe_command(cmd, cwd=target_path.parent, timeout=600)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout)[-800:]
        raise WProtectError(f"Nuitka compilation failed for '{target_path.name}': {detail}")

    for pyi_file in output_dir.glob("*.pyi"):
        pyi_file.unlink()

    so_files = sorted(output_dir.glob("*.so"))
    if not so_files:
        raise WProtectError(f"Nuitka completed without emitting a .so file in {output_dir}")

    if apply_strip:
        _strip_shared_objects(so_files)
    return so_files
