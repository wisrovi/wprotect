"""Installed Nuitka compiler capability probe DTO."""

from pydantic import BaseModel, ConfigDict, Field


class NuitkaCapabilitiesDTO(BaseModel):
    """Capabilities dynamically probed from the installed Nuitka compiler binary.

    Attributes:
        available (bool): Whether Nuitka is installed and callable in the build environment.
        version (str): Reported Nuitka semantic version string.
        commercial_plugins_available (bool): Whether Nuitka Commercial plugins are present.
        supported_flags (list[str]): Verified CLI flags supported by the installed version.
    """

    model_config = ConfigDict(validate_assignment=True)

    available: bool = False
    version: str = "unavailable"
    commercial_plugins_available: bool = False
    supported_flags: list[str] = Field(default_factory=list)
