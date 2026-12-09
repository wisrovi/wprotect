"""Scalable Open/Closed thread-safe registry mapping AI frameworks to RAM adapters."""

import threading
from collections.abc import Callable, Mapping
from typing import Any

from wprotect.exceptions import ModelEncryptionError
from wprotect.services.runtime.adapters.hf_keras_adapter import (
    load_keras_h5_from_buffer,
    load_safetensors_from_buffer,
)
from wprotect.services.runtime.adapters.onnx_adapter import load_onnx_from_buffer
from wprotect.services.runtime.adapters.torch_yolo_adapter import (
    load_pytorch_from_buffer,
    load_ultralytics_from_buffer,
)

AdapterCallable = Callable[[bytearray, Mapping[str, Any]], Any]


class ModelAdapterRegistry:
    """Thread-safe Open/Closed registry for zero-disk AI model framework loaders.

    Attributes:
        _lock (threading.RLock): Re-entrant lock protecting concurrent registrations.
        _adapters (dict[str, AdapterCallable]): Registered framework loader functions.
    """

    def __init__(self, register_defaults: bool = True) -> None:
        """Initialize the registry and optionally populate built-in AI adapters.

        Args:
            register_defaults (bool): Register ONNX, PyTorch, YOLO, Safetensors, Keras.
        """
        self._lock: threading.RLock = threading.RLock()
        self._adapters: dict[str, AdapterCallable] = {}
        if register_defaults:
            self.register("onnx", load_onnx_from_buffer)
            self.register("pytorch", load_pytorch_from_buffer)
            self.register("ultralytics", load_ultralytics_from_buffer)
            self.register("safetensors", load_safetensors_from_buffer)
            self.register("keras_h5", load_keras_h5_from_buffer)

    def register(self, framework: str, adapter_fn: AdapterCallable) -> None:
        """Register or replace an in-memory adapter function for `framework`.

        Args:
            framework (str): Case-insensitive framework identifier.
            adapter_fn (AdapterCallable): Callable `(buf, options) -> model`.

        Raises:
            ModelEncryptionError: If `framework` is empty.
        """
        normalized = framework.strip().lower()
        if not normalized:
            raise ModelEncryptionError("Framework adapter identifier must not be empty.")
        with self._lock:
            self._adapters[normalized] = adapter_fn

    def get(self, framework: str) -> AdapterCallable:
        """Retrieve the registered adapter callable for `framework`.

        Args:
            framework (str): Case-insensitive framework identifier.

        Returns:
            AdapterCallable: Registered adapter function.

        Raises:
            ModelEncryptionError: If no adapter is registered for `framework`.
        """
        normalized = framework.strip().lower()
        with self._lock:
            adapter = self._adapters.get(normalized)
        if adapter is None:
            raise ModelEncryptionError(f"Unsupported or unregistered AI framework: '{framework}'.")
        return adapter

    def list_frameworks(self) -> list[str]:
        """Return a sorted list of currently registered framework names.

        Returns:
            list[str]: Sorted framework identifiers.
        """
        with self._lock:
            return sorted(self._adapters)
