"""Zero-disk ONNX Runtime session loader reading model bytes directly from C++ RAM."""

import importlib
from collections.abc import Mapping
from typing import Any

from wprotect.exceptions import ModelEncryptionError


def load_onnx_from_buffer(buf: bytearray, options: Mapping[str, Any]) -> Any:
    """Instantiate an `onnxruntime.InferenceSession` directly from an in-memory buffer.

    Args:
        buf (bytearray): Decrypted ONNX protobuf bytes in RAM.
        options (Mapping[str, Any]): Provider list and optional session kwargs.

    Returns:
        Any: Initialized `onnxruntime.InferenceSession` instance.

    Raises:
        ModelEncryptionError: If `onnxruntime` is not installed in the runtime image.
    """
    try:
        ort_mod = importlib.import_module("onnxruntime")
    except ImportError as exc:
        raise ModelEncryptionError("onnxruntime is required for the 'onnx' adapter.") from exc

    session_cls = vars(ort_mod).get("InferenceSession")
    if session_cls is None:
        raise ModelEncryptionError("onnxruntime.InferenceSession symbol not found.")

    providers = list(options.get("providers") or ["CPUExecutionProvider"])
    extra_kwargs = dict(options.get("session_kwargs") or {})
    return session_cls(bytes(buf), providers=providers, **extra_kwargs)
