"""Zero-disk InsightFace multi-model ONNX session loader in RAM."""

from collections.abc import Sequence
from typing import Any


def load_insightface_session_map(
    loader: Any,
    model_rel_paths: Sequence[str],
    providers: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Load a suite of encrypted InsightFace `.onnx.enc` models into RAM ONNX sessions.

    Args:
        loader (Any): Active `SecureModelLoader` instance.
        model_rel_paths (Sequence[str]): Relative paths of encrypted InsightFace models.
        providers (Sequence[str] | None): Execution providers (`CUDAExecutionProvider`, etc.).

    Returns:
        dict[str, Any]: Mapping from relative `.enc` path to live ONNX `InferenceSession`.
    """
    provider_list = list(providers or ["CUDAExecutionProvider", "CPUExecutionProvider"])
    sessions: dict[str, Any] = {}
    for rel_path in model_rel_paths:
        sessions[rel_path] = loader.load_onnx_session(rel_path, providers=provider_list)
    return sessions
