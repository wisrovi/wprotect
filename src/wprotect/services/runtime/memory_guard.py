"""Memory zeroing, Linux process anti-dump hardening, and RAM-only `memfd` descriptors."""

import ctypes
import os
import resource
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from wprotect.exceptions import UnsupportedPersistenceError
from wprotect.services.crypto.key_utils import wipe_buffer

_PR_SET_DUMPABLE: int = 4


def zero_buffer(buf: bytearray) -> None:
    """Overwrite a mutable bytearray with zeros in-place via `ctypes.memset`.

    Args:
        buf (bytearray): Mutable buffer containing sensitive plaintext or key bytes.
    """
    wipe_buffer(buf)


def _detect_nvidia_confidential_computing() -> bool:
    """Check runtime environment and driver parameters for NVIDIA Confidential Computing.

    Returns:
        bool: True when NVIDIA Confidential Computing mode is explicitly signaled.
    """
    if os.environ.get("NVIDIA_CONFIDENTIAL_COMPUTING", "").lower() in {"1", "true", "on"}:
        return True
    params_path = Path("/proc/driver/nvidia/params")
    if params_path.is_file():
        try:
            text = params_path.read_text(encoding="utf-8", errors="ignore")
            return "ConfidentialCompute" in text and "1" in text
        except OSError:
            return False
    return False


def apply_process_hardening() -> dict[str, bool]:
    """Disable core dumps and mark the Linux process non-dumpable against `ptrace`.

    Returns:
        dict[str, bool]: Telemetry dictionary reporting applied OS hardening controls.
    """
    core_disabled = False
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        core_disabled = True
    except (OSError, ValueError):
        core_disabled = False

    dumpable_disabled = False
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None)
            rc = int(libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0))
            dumpable_disabled = rc == 0
        except OSError:
            dumpable_disabled = False

    return {
        "core_dumps_disabled": core_disabled,
        "dumpable_disabled": dumpable_disabled,
        "nvidia_cc_detected": _detect_nvidia_confidential_computing(),
    }


@contextmanager
def memfd_buffer(data: bytes | bytearray, name: str = "wprotect_mem") -> Iterator[str]:
    """Create a Linux RAM-backed anonymous descriptor (`/proc/self/fd/<fd>`) without `/tmp`.

    Args:
        data (bytes | bytearray): Decrypted model payload held solely in kernel RAM.
        name (str): Diagnostic descriptor label visible only inside `/proc/self/fd`.

    Yields:
        str: Ephemeral `/proc/self/fd/<fd>` path readable by C/C++ model runtimes.

    Raises:
        UnsupportedPersistenceError: If the host OS does not support `os.memfd_create`.
    """
    os_symbols = vars(os)
    memfd_fn: Callable[[str, int], int] | None = os_symbols.get("memfd_create")
    cloexec_flag = int(os_symbols.get("MFD_CLOEXEC", 1))
    if memfd_fn is None:
        raise UnsupportedPersistenceError(
            "os.memfd_create is unavailable; writing decrypted models to /tmp is forbidden."
        )

    fd = memfd_fn(name, cloexec_flag)
    payload_len = len(data)
    try:
        os.write(fd, data)
        os.lseek(fd, 0, os.SEEK_SET)
        yield f"/proc/self/fd/{fd}"
    finally:
        try:
            if payload_len > 0:
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, b"\x00" * min(payload_len, 65536))
            os.ftruncate(fd, 0)
        except OSError:
            pass
        finally:
            os.close(fd)
