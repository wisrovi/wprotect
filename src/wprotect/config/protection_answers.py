"""Phase 1 protection questionnaire configuration model."""

import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

NuitkaTier = Literal["standard", "commercial"]
HardwareTarget = Literal["cpu", "gpu", "cpu_gpu", "undefined"]
KeyStrategy = Literal["generate", "existing", "vault_eso"]


class ProtectionAnswers(BaseModel):
    """User-confirmed answers for the Phase 1 protection configuration protocol.

    Attributes:
        source_dir (Path): Read-only path of the original Python microservice.
        protected_dir (Path | None): Optional explicit output directory path.
        nuitka_tier (NuitkaTier): Selected Nuitka compiler tier.
        hardware_target (HardwareTarget): Execution hardware target profile.
        declared_model_paths (list[str]): Explicit model relative paths if provided.
        key_strategy (KeyStrategy): AES-256 key lifecycle management strategy.
        harbor_url (str): Harbor container registry host URL or placeholder.
        harbor_project (str): Harbor project namespace or placeholder.
        cluster_secret_store (str): Existing Kubernetes ClusterSecretStore name.
        k8s_namespace (str): Target Kubernetes namespace name.
        service_name (str | None): Optional override for Kubernetes/Harbor service name.
        service_version (str): Immutable semantic version tag for container builds.
        service_port (int): Internal TCP port exposed by the microservice.
        allow_overwrite (bool): Explicit authorization to overwrite an existing bundle.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True, validate_assignment=True)

    source_dir: Path
    protected_dir: Path | None = None
    nuitka_tier: NuitkaTier = "standard"
    hardware_target: HardwareTarget = "cpu"
    declared_model_paths: list[str] = Field(default_factory=list)
    key_strategy: KeyStrategy = "vault_eso"
    harbor_url: str = "<harbor-host>"
    harbor_project: str = "<harbor-project>"
    cluster_secret_store: str = "<cluster-secret-store>"
    k8s_namespace: str = "ai-protected"
    service_name: str | None = None
    service_version: str = "v1.0.0"
    service_port: int = 8000
    allow_overwrite: bool = False

    def resolved_protected_dir(self) -> Path:
        """Resolve the parallel `<name>_protected` output directory path.

        Returns:
            Path: Resolved path for the protected microservice bundle.
        """
        if self.protected_dir is not None:
            return self.protected_dir
        clean_source = self.source_dir.resolve()
        return clean_source.parent / f"{clean_source.name}_protected"

    def resolved_service_name(self) -> str:
        """Normalize the service name into a DNS-1123 compatible lowercase slug.

        Returns:
            str: Lowercase hyphenated service identifier.
        """
        raw_name = self.service_name or self.source_dir.resolve().name
        normalized = re.sub(r"[^a-zA-Z0-9-]+", "-", raw_name.strip().lower()).strip("-")
        return normalized or "protected-service"

    def image_reference(self) -> str:
        """Construct the Harbor container image tag with the `-protected` suffix.

        Returns:
            str: Full Harbor image tag reference before digest resolution.
        """
        registry = self.harbor_url.rstrip("/")
        project = self.harbor_project.strip("/")
        svc = self.resolved_service_name()
        return f"{registry}/{project}/{svc}:{self.service_version}-protected"
