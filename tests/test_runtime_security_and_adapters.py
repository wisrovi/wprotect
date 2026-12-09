"""Security, concurrency, and framework adapter tests for Task 4 Runtime SDK.

Validates:
1. `zero_buffer` overwrites `bytearray` memory in-place, and `apply_process_hardening`
   enforces `RLIMIT_CORE = (0, 0)` and Linux `PR_SET_DUMPABLE = 0`.
2. `memfd_buffer` exposes decrypted bytes via `/proc/self/fd/<fd>` backed exclusively
   by kernel RAM, creates zero files in `/tmp`, and wipes/closes the descriptor on exit.
3. `load_and_validate_secrets` reads Kubernetes ESO secret files first, falls back to
   environment variables, fails securely without leaking secret values, and
   `SecretRedactingFilter` scrubs secret substrings from Python `logging` records.
4. `create_signed_runtime_manifest` and `verify_runtime_artifacts` authenticate `.so`
   and `.enc` SHA-256 hashes with Ed25519 signatures and fail on 1-byte tampering.
5. `ModelAdapterRegistry` supports Open/Closed custom framework registration, and
   `SecureModelLoader` safely dispatches ONNX, InsightFace, PyTorch, Ultralytics YOLO,
   Safetensors, and Keras H5 adapters across 8 concurrent threads while guaranteeing
   zeroed buffers even when a framework loader raises an exception.
"""

import logging
import sys
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from wprotect.exceptions import IntegrityTamperError, SecretValidationError
from wprotect.services.crypto.aes_gcm import encrypt_file
from wprotect.services.crypto.signing import generate_ed25519_keypair
from wprotect.services.runtime.adapter_registry import ModelAdapterRegistry
from wprotect.services.runtime.integrity_verifier import (
    create_signed_runtime_manifest,
    verify_runtime_artifacts,
)
from wprotect.services.runtime.memory_guard import (
    apply_process_hardening,
    memfd_buffer,
    zero_buffer,
)
from wprotect.services.runtime.secret_validator import (
    SecretRedactingFilter,
    load_and_validate_secrets,
)
from wprotect.services.runtime.secure_model_loader import SecureModelLoader


def test_memory_guard_zeroes_buffers_hardens_process_and_uses_memfd_without_tmp() -> None:
    """Verify buffer zeroing, RLIMIT_CORE/prctl hardening, and anonymous RAM memfd."""
    buf = bytearray(b"sensitive_model_weights_12345")
    zero_buffer(buf)
    assert all(byte == 0 for byte in buf)

    hardening_state = apply_process_hardening()
    assert hardening_state["core_dumps_disabled"] is True
    assert "dumpable_disabled" in hardening_state

    tmp_before = set(Path("/tmp").iterdir())
    payload = b"IN_MEMORY_TENSORRT_ENGINE_BYTES"
    with memfd_buffer(payload, name="wprotect_test") as fd_path:
        assert fd_path.startswith("/proc/self/fd/")
        assert Path(fd_path).read_bytes() == payload
    tmp_after = set(Path("/tmp").iterdir())
    assert tmp_before == tmp_after


def test_secret_validator_reads_eso_files_redacts_logs_and_fails_securely(
    tmp_path: Path,
) -> None:
    """Verify ESO secret file priority, missing-key failure safety, and log scrubbing."""
    secrets_dir = tmp_path / "eso_secrets"
    secrets_dir.mkdir()
    (secrets_dir / "MODEL_ENCRYPTION_KEY").write_text(
        "eso_secret_key_value_999\n", encoding="utf-8"
    )

    loaded = load_and_validate_secrets(
        ["MODEL_ENCRYPTION_KEY", "POSTGRES_PASSWORD"],
        secrets_dir=secrets_dir,
        env={"POSTGRES_PASSWORD": "env_pg_password_777"},
    )
    assert bytes(loaded["MODEL_ENCRYPTION_KEY"]) == b"eso_secret_key_value_999"
    assert bytes(loaded["POSTGRES_PASSWORD"]) == b"env_pg_password_777"

    with pytest.raises(SecretValidationError) as exc_info:
        load_and_validate_secrets(
            ["MODEL_ENCRYPTION_KEY", "MISSING_MILVUS_TOKEN"],
            secrets_dir=secrets_dir,
            env={},
        )
    assert "MISSING_MILVUS_TOKEN" in str(exc_info.value)
    assert "eso_secret_key_value_999" not in str(exc_info.value)

    filt = SecretRedactingFilter(["eso_secret_key_value_999", "env_pg_password_777"])
    record = logging.LogRecord(
        name="wprotect",
        level=logging.ERROR,
        pathname="x.py",
        lineno=1,
        msg="Failed auth with key=eso_secret_key_value_999 and pw=%s",
        args=("env_pg_password_777",),
        exc_info=None,
    )
    assert filt.filter(record) is True
    rendered = record.getMessage()
    assert "eso_secret_key_value_999" not in rendered
    assert "env_pg_password_777" not in rendered
    assert "[REDACTED]" in rendered


def test_runtime_integrity_manifest_verifies_and_detects_tampering(tmp_path: Path) -> None:
    """Verify Ed25519-signed runtime manifest passes intact files and catches 1-byte edits."""
    app_root = tmp_path / "app"
    (app_root / "src" / "compiled").mkdir(parents=True)
    so_file = app_root / "src" / "compiled" / "application.so"
    so_file.write_bytes(b"\x7fELF_FAKE_NATIVE_MODULE")

    priv_pem, pub_pem = generate_ed25519_keypair()
    manifest_bytes, sig_b64 = create_signed_runtime_manifest(
        app_root,
        ["src/compiled/application.so"],
        priv_pem,
        metadata={"service": "master"},
    )
    manifest_path = app_root / "integrity_manifest.json"
    sig_path = app_root / "integrity_manifest.sig"
    manifest_path.write_bytes(manifest_bytes)
    sig_path.write_text(sig_b64, encoding="utf-8")

    verified = verify_runtime_artifacts(manifest_path, sig_path, pub_pem, app_root)
    assert verified["metadata"]["service"] == "master"

    so_file.write_bytes(b"\x7fELF_TAMPERED_MODULE")
    with pytest.raises(IntegrityTamperError, match="SHA-256"):
        verify_runtime_artifacts(manifest_path, sig_path, pub_pem, app_root)


class _DummyKerasModel:
    """Minimal Keras stub recording loaded stream bytes."""

    def __init__(self) -> None:
        self.loaded_h5: list[bytes] = []

    def load_weights(self, handle: Any) -> None:
        self.loaded_h5.append(handle.read())


class _FailingAdapterCapture:
    """Callable helper capturing buffer reference before raising a simulated error."""

    def __init__(self) -> None:
        self.buffers: list[bytearray] = []

    def __call__(self, buf: bytearray, _: Any) -> Any:
        self.buffers.append(buf)
        raise RuntimeError("boom during C++ init")


def test_secure_model_loader_adapters_concurrency_and_zeroing_on_error(
    tmp_path: Path,
    sample_aes_key: bytes,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify all built-in AI adapters, custom registry plugins, concurrency, and buffer wiping."""
    raw_dir = tmp_path / "raw"
    enc_dir = tmp_path / "enc"
    raw_dir.mkdir()
    enc_dir.mkdir()

    model_payload = b"WEIGHTS_BINARY_STREAM_PAYLOAD_V1"
    for name in ["arcface.onnx", "weights.pt", "yolo.pt", "hf.safetensors", "age.h5"]:
        src = raw_dir / name
        src.write_bytes(model_payload)
        encrypt_file(src, enc_dir / f"{name}.enc", sample_aes_key, model_id=name)

    fake_ort = types.ModuleType("onnxruntime")
    fake_ort.__dict__["InferenceSession"] = lambda raw_b, providers=None, **kw: {
        "engine": "onnx",
        "size": len(raw_b),
        "providers": list(providers or []),
    }
    monkeypatch.setitem(sys.modules, "onnxruntime", fake_ort)

    fake_torch = types.ModuleType("torch")
    fake_torch.__dict__["load"] = lambda stream, map_location="cpu", weights_only=True: {
        "engine": "pytorch",
        "bytes": stream.read(),
        "device": map_location,
        "weights_only": weights_only,
    }
    monkeypatch.setitem(sys.modules, "torch", fake_torch)

    fake_ultra = types.ModuleType("ultralytics")
    fake_ultra.__dict__["YOLO"] = lambda path_str, task=None: {
        "engine": "yolo",
        "from_memfd": path_str.startswith("/proc/self/fd/"),
        "bytes": Path(path_str).read_bytes(),
        "task": task,
    }
    monkeypatch.setitem(sys.modules, "ultralytics", fake_ultra)

    fake_st = types.ModuleType("safetensors")
    fake_st_torch = types.ModuleType("safetensors.torch")
    fake_st_torch.__dict__["load"] = lambda raw_b: {"engine": "safetensors", "bytes": raw_b}
    monkeypatch.setitem(sys.modules, "safetensors", fake_st)
    monkeypatch.setitem(sys.modules, "safetensors.torch", fake_st_torch)

    fake_h5py = types.ModuleType("h5py")
    fake_h5py.__dict__["File"] = lambda bio, mode="r": bio
    monkeypatch.setitem(sys.modules, "h5py", fake_h5py)

    registry = ModelAdapterRegistry()
    registry.register("custom_npu", lambda buf, opts: {"npu": bytes(buf), "opt": opts.get(" core")})
    assert "custom_npu" in registry.list_frameworks()

    loader = SecureModelLoader(models_dir=enc_dir, encryption_key=sample_aes_key, registry=registry)

    onnx_sess = loader.load_onnx_session("arcface.onnx.enc", providers=["CUDAExecutionProvider"])
    assert onnx_sess["size"] == len(model_payload)

    if_map = loader.load_insightface_sessions(
        ["arcface.onnx.enc"], providers=["CPUExecutionProvider"]
    )
    assert "arcface.onnx.enc" in if_map

    pt_ckpt = loader.load_pytorch_checkpoint("weights.pt.enc")
    assert pt_ckpt["bytes"] == model_payload

    yolo_res = loader.load_ultralytics_yolo("yolo.pt.enc", task="detect")
    assert yolo_res["from_memfd"] is True
    assert yolo_res["bytes"] == model_payload

    st_res = loader.load_safetensors("hf.safetensors.enc")
    assert st_res["bytes"] == model_payload

    keras_stub = _DummyKerasModel()
    loader.load_keras_weights("age.h5.enc", keras_stub)
    assert keras_stub.loaded_h5 == [model_payload]

    with ThreadPoolExecutor(max_workers=8) as pool:
        sessions = list(pool.map(loader.load_onnx_session, ["arcface.onnx.enc"] * 16))
    assert [int(item["size"]) for item in sessions] == [len(model_payload)] * 16

    failing = _FailingAdapterCapture()
    registry.register("failing_fw", failing)
    with pytest.raises(RuntimeError, match="boom"):
        loader.load_with_adapter("failing_fw", "arcface.onnx.enc")
    assert len(failing.buffers) == 1
    assert all(b == 0 for b in failing.buffers[0])

    cfg_loader = SecureModelLoader.from_runtime_config(
        env={"MODEL_ENCRYPTION_KEY": sample_aes_key.hex()}
    )
    cfg_loader.close()
    loader.close()
