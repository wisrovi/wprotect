"""Single validation check outcome DTO for Phase 4 verification."""

from typing import Literal

from pydantic import BaseModel, ConfigDict

ValidationState = Literal["Implemented", "Validated", "Pending", "Not Applicable"]


class ValidationCheckDTO(BaseModel):
    """Honest execution status for a single security or regression verification check.

    Attributes:
        category (str): Protection layer or validation domain name.
        name (str): Specific verification check description.
        implemented (bool): Whether the control or artifact was generated.
        state (ValidationState): Honest verification status (never Validated unless run).
        details (str): Evidence output, observations, or pending requirements.
    """

    model_config = ConfigDict(validate_assignment=True)

    category: str
    name: str
    implemented: bool
    state: ValidationState
    details: str
