"""Runtime security configuration model for protected container execution."""

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class RuntimeSecurityConfig(BaseModel):
    """Runtime settings governing boot integrity checks, secrets, and hardening.

    Attributes:
        models_dir (Path): Root directory containing encrypted `.enc` model files.
        secrets_dir (Path): Directory where Kubernetes/ESO mounts secret files.
        manifest_path (Path): Path to the JSON artifact integrity manifest.
        signature_path (Path): Path to the Ed25519 manifest signature file.
        key_env_var (str): Environment variable or secret file name for the AES-256 key.
        enforce_hardening (bool): Flag to enforce OS core-dump and dumpable restrictions.
        required_secrets (list[str]): Mandatory secret identifiers validated at startup.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True, validate_assignment=True)

    models_dir: Path = Path("/app/models")
    secrets_dir: Path = Path("/run/secrets")
    manifest_path: Path = Path("/app/integrity_manifest.json")
    signature_path: Path = Path("/app/integrity_manifest.sig")
    key_env_var: str = "MODEL_ENCRYPTION_KEY"
    enforce_hardening: bool = True
    required_secrets: list[str] = Field(default_factory=lambda: ["MODEL_ENCRYPTION_KEY"])
