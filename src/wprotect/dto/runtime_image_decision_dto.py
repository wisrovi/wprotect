"""Container runtime base image selection DTO."""

from pydantic import BaseModel, ConfigDict, Field


class RuntimeImageDecisionDTO(BaseModel):
    """Selected container runtime base image and documented technical rationale.

    Attributes:
        base_image (str): Selected container image reference for the runtime stage.
        is_distroless (bool): True when using a Google Distroless runtime image.
        requires_gpu (bool): True when the target microservice requires NVIDIA CUDA.
        rationale (str): Technical justification for the chosen runtime image.
        extra_shared_libs (list[str]): Native system shared libraries copied from builder.
    """

    model_config = ConfigDict(validate_assignment=True)

    base_image: str
    is_distroless: bool
    requires_gpu: bool
    rationale: str
    extra_shared_libs: list[str] = Field(default_factory=list)
