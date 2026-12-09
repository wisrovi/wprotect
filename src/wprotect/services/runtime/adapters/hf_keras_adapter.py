"""Zero-disk HuggingFace Safetensors and Keras/DeepFace `.h5` in-memory adapters."""

import importlib
import io
from collections.abc import Mapping
from typing import Any, Protocol

from wprotect.exceptions import ModelEncryptionError


class _KerasWeightTarget(Protocol):
    """Structural protocol for Keras models exposing `load_weights`."""

    def load_weights(self, filepath: Any) -> Any:
        """Load HDF5 weight tensors from a file-like HDF5 object.

        Args:
            filepath (Any): Open HDF5 file object or path descriptor.

        Returns:
            Any: Result returned by the underlying Keras model.
        """


def load_safetensors_from_buffer(buf: bytearray, options: Mapping[str, Any]) -> Any:
    """Deserialize HuggingFace `.safetensors` weights directly from RAM bytes.

    Args:
        buf (bytearray): Decrypted `.safetensors` byte buffer in RAM.
        options (Mapping[str, Any]): Optional `backend` selector (`torch` or `numpy`).

    Returns:
        Any: Dictionary of tensors loaded directly from memory.

    Raises:
        ModelEncryptionError: If `safetensors` is unavailable in the runtime environment.
    """
    backend = str(options.get("backend", "torch"))
    module_name = f"safetensors.{backend}"
    try:
        st_mod = importlib.import_module(module_name)
    except ImportError as exc:
        raise ModelEncryptionError(f"{module_name} is required for 'safetensors' adapter.") from exc

    load_fn = vars(st_mod).get("load")
    if load_fn is None:
        raise ModelEncryptionError(f"{module_name}.load symbol not found.")
    return load_fn(bytes(buf))


def load_keras_h5_from_buffer(buf: bytearray, options: Mapping[str, Any]) -> Any:
    """Populate a Keras/DeepFace model from an in-memory `h5py.File(io.BytesIO)` stream.

    Args:
        buf (bytearray): Decrypted HDF5 `.h5` weight bytes in RAM.
        options (Mapping[str, Any]): Must include `keras_model` implementing `load_weights`.

    Returns:
        Any: The `keras_model` instance populated with decrypted weights.

    Raises:
        ModelEncryptionError: If `h5py` or `keras_model` is missing.
    """
    keras_model: _KerasWeightTarget | None = options.get("keras_model")
    if keras_model is None:
        raise ModelEncryptionError("Option 'keras_model' is required for 'keras_h5' adapter.")

    try:
        h5py_mod = importlib.import_module("h5py")
    except ImportError as exc:
        raise ModelEncryptionError("h5py is required for the 'keras_h5' adapter.") from exc

    file_cls = vars(h5py_mod).get("File")
    if file_cls is None:
        raise ModelEncryptionError("h5py.File symbol not found.")

    stream = io.BytesIO(buf)
    h5_handle = file_cls(stream, mode="r")
    keras_model.load_weights(h5_handle)
    return keras_model
