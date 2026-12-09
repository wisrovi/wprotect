"""Redacted credential finding DTO for Phase 2 secret audits."""

from pydantic import BaseModel, ConfigDict


class SecretFindingDTO(BaseModel):
    """Sanitized record of a detected credential or sensitive variable without raw values.

    Attributes:
        variable_name (str): Detected environment variable or configuration key name.
        relative_path (str): File path relative to the audited microservice root.
        line_number (int): One-based line number where the credential pattern appeared.
        service_category (str): Target infrastructure category (PostgreSQL, Milvus, API).
        recommendation (str): Remediation guidance for externalizing the secret.
    """

    model_config = ConfigDict(validate_assignment=True)

    variable_name: str
    relative_path: str
    line_number: int
    service_category: str
    recommendation: str
