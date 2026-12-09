"""Thread-safe zero-disk encrypted AI model loader compiled into `secure_model_loader.so`."""

import os
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from wprotect.config.runtime_security_config import RuntimeSecurityConfig
from wprotect.services.crypto.aes_gcm import decrypt_to_bytearray, parse_aes_key
from wprotect.services.runtime.adapter_registry import ModelAdapterRegistry
from wprotect.services.runtime.loader_shortcuts import FrameworkLoaderMixin
from wprotect.services.runtime.memory_guard import zero_buffer
from wprotect.services.runtime.secret_validator import load_and_validate_secrets


class SecureModelLoader(FrameworkLoaderMixin):
    """Decrypts `.enc` models exclusively in RAM, loads frameworks, and zeroes buffers.

    Attributes:
        models_dir (Path): Root directory containing encrypted `.enc` model files.
        registry (ModelAdapterRegistry): Pluggable framework adapter registry.
    """

    def __init__(
        self,
        models_dir: Path,
        encryption_key: bytes | bytearray | str,
        registry: ModelAdapterRegistry | None = None,
    ) -> None:
        """Initialize loader with a mutable 256-bit key buffer and adapter registry.

        Args:
            models_dir (Path): Base folder holding `.enc` artifacts.
            encryption_key (bytes | bytearray | str): 256-bit AES key material.
            registry (ModelAdapterRegistry | None): Optional custom adapter registry.
        """
        self.models_dir: Path = models_dir.resolve()
        self.registry: ModelAdapterRegistry = registry or ModelAdapterRegistry()
        self._lock: threading.RLock = threading.RLock()
        self._key_buf: bytearray = parse_aes_key(encryption_key)

    @classmethod
    def from_runtime_config(
        cls,
        config: RuntimeSecurityConfig | None = None,
        env: Mapping[str, str] | None = None,
    ) -> "SecureModelLoader":
        """Construct a `SecureModelLoader` reading `MODEL_ENCRYPTION_KEY` from ESO or env.

        Args:
            config (RuntimeSecurityConfig | None): Optional runtime configuration.
            env (Mapping[str, str] | None): Optional environment mapping override.

        Returns:
            SecureModelLoader: Ready-to-use loader instance.
        """
        cfg = config or RuntimeSecurityConfig()
        secrets_map = load_and_validate_secrets(
            [cfg.key_env_var],
            secrets_dir=cfg.secrets_dir,
            env=os.environ if env is None else env,
        )
        raw_secret = secrets_map[cfg.key_env_var]
        try:
            return cls(models_dir=cfg.models_dir, encryption_key=raw_secret.decode("utf-8"))
        finally:
            zero_buffer(raw_secret)

    def close(self) -> None:
        """Zero out the retained in-memory AES-256 master key buffer."""
        with self._lock:
            zero_buffer(self._key_buf)

    @contextmanager
    def decrypted_buffer(
        self,
        model_rel_path: str,
        expected_model_id: str | None = None,
    ) -> Iterator[bytearray]:
        """Decrypt `.enc` into a temporary RAM `bytearray` and wipe it on context exit.

        Args:
            model_rel_path (str): Relative path to `.enc` file under `models_dir`.
            expected_model_id (str | None): Optional AAD `model_id` verification string.

        Yields:
            bytearray: Authenticated decrypted model bytes in RAM.
        """
        enc_path = (self.models_dir / model_rel_path).resolve()
        with self._lock:
            key_copy = bytearray(self._key_buf)
        plain_buf = bytearray()
        try:
            plain_buf = decrypt_to_bytearray(enc_path, key_copy, expected_model_id)
            yield plain_buf
        finally:
            zero_buffer(key_copy)
            zero_buffer(plain_buf)

    def load_with_adapter(
        self,
        framework: str,
        model_rel_path: str,
        *,
        expected_model_id: str | None = None,
        options: Mapping[str, Any] | None = None,
    ) -> Any:
        """Decrypt a model in RAM, invoke a registered adapter, and wipe RAM immediately.

        Args:
            framework (str): Registered adapter key (`onnx`, `pytorch`, `ultralytics`, etc.).
            model_rel_path (str): Relative `.enc` file path.
            expected_model_id (str | None): Optional AAD `model_id` check.
            options (Mapping[str, Any] | None): Framework-specific loader options.

        Returns:
            Any: Instantiated framework model or session object.
        """
        adapter_fn = self.registry.get(framework)
        with self.decrypted_buffer(model_rel_path, expected_model_id) as plain_buf:
            return adapter_fn(plain_buf, options or {})
