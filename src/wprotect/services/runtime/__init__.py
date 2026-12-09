"""Runtime security SDK compiled into `secure_model_loader.so` inside protected images."""

from wprotect.services.runtime.adapter_registry import AdapterCallable, ModelAdapterRegistry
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

__all__ = [
    "AdapterCallable",
    "ModelAdapterRegistry",
    "SecretRedactingFilter",
    "SecureModelLoader",
    "apply_process_hardening",
    "create_signed_runtime_manifest",
    "load_and_validate_secrets",
    "memfd_buffer",
    "verify_runtime_artifacts",
    "zero_buffer",
]
