"""Zero-disk PyTorch (`BytesIO`) and Ultralytics YOLO (`memfd_create`) adapters."""

import importlib
import io
from collections.abc import Mapping
from typing import Any

from wprotect.exceptions import ModelEncryptionError
from wprotect.services.runtime.memory_guard import memfd_buffer


def load_pytorch_from_buffer(buf: bytearray, options: Mapping[str, Any]) -> Any:
    """Load a PyTorch checkpoint from an in-memory `io.BytesIO` stream.

    Args:
        buf (bytearray): Decrypted `.pt` / `.pth` checkpoint bytes in RAM.
        options (Mapping[str, Any]): `map_location` and `weights_only` options.

    Returns:
        Any: Deserialized PyTorch state dictionary or module.

    Raises:
        ModelEncryptionError: If `torch` is unavailable in the runtime environment.
    """
    try:
        torch_mod = importlib.import_module("torch")
    except ImportError as exc:
        raise ModelEncryptionError("torch is required for the 'pytorch' adapter.") from exc

    load_fn = vars(torch_mod).get("load")
    if load_fn is None:
        raise ModelEncryptionError("torch.load symbol not found.")

    map_location = options.get("map_location", "cpu")
    weights_only = bool(options.get("weights_only", True))
    return load_fn(io.BytesIO(buf), map_location=map_location, weights_only=weights_only)


def load_ultralytics_from_buffer(buf: bytearray, options: Mapping[str, Any]) -> Any:
    """Load an Ultralytics YOLO model via a kernel RAM `memfd` descriptor without `/tmp`.

    Args:
        buf (bytearray): Decrypted `.pt` / `.onnx` YOLO model bytes in RAM.
        options (Mapping[str, Any]): Optional Ultralytics `task` specification.

    Returns:
        Any: Instantiated `ultralytics.YOLO` model instance.

    Raises:
        ModelEncryptionError: If `ultralytics` is unavailable in the runtime environment.
    """
    try:
        ultra_mod = importlib.import_module("ultralytics")
    except ImportError as exc:
        raise ModelEncryptionError(
            "ultralytics is required for the 'ultralytics' adapter."
        ) from exc

    yolo_cls = vars(ultra_mod).get("YOLO")
    if yolo_cls is None:
        raise ModelEncryptionError("ultralytics.YOLO class not found.")

    task = options.get("task")
    with memfd_buffer(buf, name="yolo_weights") as ram_fd_path:
        if task is not None:
            return yolo_cls(ram_fd_path, task=task)
        return yolo_cls(ram_fd_path)
