"""Workspace diagnosis DTO for Phase 1 initial read-only discovery."""

from pydantic import BaseModel, ConfigDict, Field


class WorkspaceDiagnosisDTO(BaseModel):
    """Summary of available directories and Python microservices in a workspace.

    Attributes:
        workspace_dir (str): Absolute path of the inspected workspace root.
        available_folders (list[str]): Relative directory paths found at workspace level.
        detected_microservices (list[str]): Candidate Python microservice relative paths.
        dockerfiles (list[str]): Relative paths of discovered Dockerfiles.
        dependency_files (list[str]): Relative paths of discovered dependency manifests.
    """

    model_config = ConfigDict(validate_assignment=True)

    workspace_dir: str
    available_folders: list[str] = Field(default_factory=list)
    detected_microservices: list[str] = Field(default_factory=list)
    dockerfiles: list[str] = Field(default_factory=list)
    dependency_files: list[str] = Field(default_factory=list)
