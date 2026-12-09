"""Typed framework shortcut mixin for `SecureModelLoader`."""

from collections.abc import Mapping, Sequence
from typing import Any

from wprotect.services.runtime.adapters.insightface_adapter import load_insightface_session_map


class FrameworkLoaderMixin:
    """Mixin providing strongly typed framework helper methods on `SecureModelLoader`."""

    def load_with_adapter(
        self,
        framework: str,
        model_rel_path: str,
        *,
        expected_model_id: str | None = None,
        options: Mapping[str, Any] | None = None,
    ) -> Any:
        """Dispatch decryption to a registered adapter (implemented by subclass).

        Args:
            framework (str): Registered adapter identifier.
            model_rel_path (str): Relative `.enc` path.
            expected_model_id (str | None): Optional AAD `model_id` check.
            options (Mapping[str, Any] | None): Adapter options.

        Returns:
            Any: Loaded framework object.

        Raises:
            NotImplementedError: When not overridden by `SecureModelLoader`.
        """
        raise NotImplementedError

    def load_onnx_session(
        self,
        model_rel_path: str,
        providers: Sequence[str] | None = None,
        expected_model_id: str | None = None,
    ) -> Any:
        """Load an encrypted ONNX model into an `onnxruntime.InferenceSession`.

        Args:
            model_rel_path (str): Relative `.enc` path.
            providers (Sequence[str] | None): Execution providers list.
            expected_model_id (str | None): Optional AAD `model_id` check.

        Returns:
            Any: Initialized ONNX `InferenceSession`.
        """
        opts = {"providers": list(providers or ["CPUExecutionProvider"])}
        return self.load_with_adapter(
            "onnx", model_rel_path, expected_model_id=expected_model_id, options=opts
        )

    def load_insightface_sessions(
        self,
        model_rel_paths: Sequence[str],
        providers: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Load multiple encrypted InsightFace `.onnx.enc` models into RAM sessions.

        Args:
            model_rel_paths (Sequence[str]): Relative `.enc` paths.
            providers (Sequence[str] | None): Execution providers list.

        Returns:
            dict[str, Any]: Mapping of `.enc` path to ONNX session.
        """
        return load_insightface_session_map(self, model_rel_paths, providers)

    def load_pytorch_checkpoint(
        self,
        model_rel_path: str,
        map_location: str = "cpu",
        weights_only: bool = True,
    ) -> Any:
        """Load an encrypted PyTorch checkpoint from an in-memory `BytesIO` buffer.

        Args:
            model_rel_path (str): Relative `.enc` path.
            map_location (str): Target device (`cpu`, `cuda:0`).
            weights_only (bool): Safe tensor-only deserialization flag.

        Returns:
            Any: Loaded PyTorch state dict or checkpoint.
        """
        opts = {"map_location": map_location, "weights_only": weights_only}
        return self.load_with_adapter("pytorch", model_rel_path, options=opts)

    def load_ultralytics_yolo(self, model_rel_path: str, task: str | None = None) -> Any:
        """Load an encrypted Ultralytics YOLO model via kernel RAM `memfd_create`.

        Args:
            model_rel_path (str): Relative `.enc` path.
            task (str | None): Optional YOLO task (`detect`, `segment`, `pose`).

        Returns:
            Any: Instantiated `YOLO` model.
        """
        return self.load_with_adapter("ultralytics", model_rel_path, options={"task": task})

    def load_safetensors(self, model_rel_path: str, backend: str = "torch") -> Any:
        """Load encrypted HuggingFace `.safetensors` weights directly from RAM.

        Args:
            model_rel_path (str): Relative `.enc` path.
            backend (str): Safetensors tensor backend (`torch` or `numpy`).

        Returns:
            Any: Loaded tensor dictionary.
        """
        return self.load_with_adapter("safetensors", model_rel_path, options={"backend": backend})

    def load_keras_weights(self, model_rel_path: str, keras_model: Any) -> Any:
        """Load encrypted `.h5` weights into `keras_model` from an in-memory HDF5 stream.

        Args:
            model_rel_path (str): Relative `.enc` path.
            keras_model (Any): Target Keras/DeepFace model exposing `load_weights`.

        Returns:
            Any: Populated `keras_model` instance.
        """
        return self.load_with_adapter(
            "keras_h5", model_rel_path, options={"keras_model": keras_model}
        )
