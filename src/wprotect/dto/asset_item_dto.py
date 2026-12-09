"""Asset classification item DTO for Phase 2 deep microservice audits."""

from typing import Literal

from pydantic import BaseModel, ConfigDict

AssetAction = Literal["Compile", "Keep", "Encrypt", "Externalize", "Adapt"]


class AssetItemDTO(BaseModel):
    """Single inventoried asset discovered inside a target microservice.

    Attributes:
        element (str): Short name of the file, package, or credential variable.
        relative_path (str): Path relative to the source microservice directory.
        asset_type (str): Semantic category (Python, Library, Weights, Secret, YAML).
        action (AssetAction): Planned protection action for the asset.
        details (str): Concise rationale explaining the assigned action.
    """

    model_config = ConfigDict(validate_assignment=True)

    element: str
    relative_path: str
    asset_type: str
    action: AssetAction
    details: str = ""
