"""Recursive SimpleNamespace-to-DTO coercion helper for WPipe @to_obj steps."""

from types import SimpleNamespace
from typing import Any

from pydantic import BaseModel

from wprotect.dto.protection_context_dto import ProtectionContextDTO


def normalize_namespace_value(value: Any) -> Any:
    """Recursively convert SimpleNamespace containers into plain Python structures.

    Unlike WPipe's `object_to_dict`, this helper strictly preserves `None` as `None`
    so optional `Path | None` or `str | None` fields on nested Pydantic models remain
    valid across multi-step pipeline transitions.

    Args:
        value (Any): Arbitrary value, SimpleNamespace, list, dict, or BaseModel.

    Returns:
        Any: Plain structure suitable for Pydantic `model_validate`.
    """
    if value is None:
        return None
    if isinstance(value, BaseModel):
        return value.model_dump()
    if isinstance(value, SimpleNamespace):
        return {key: normalize_namespace_value(val) for key, val in vars(value).items()}
    if isinstance(value, dict):
        return {key: normalize_namespace_value(val) for key, val in value.items()}
    if isinstance(value, list):
        return [normalize_namespace_value(item) for item in value]
    return value


def coerce_protection_context(raw_context: Any) -> ProtectionContextDTO:
    """Coerce a WPipe `@to_obj` SimpleNamespace, dict, or DTO into `ProtectionContextDTO`.

    Args:
        raw_context (Any): Incoming step argument supplied by WPipe or unit tests.

    Returns:
        ProtectionContextDTO: Validated typed pipeline context instance.
    """
    if isinstance(raw_context, ProtectionContextDTO):
        return raw_context
    normalized = normalize_namespace_value(raw_context)
    if isinstance(normalized, dict):
        return ProtectionContextDTO.model_validate(normalized)
    return ProtectionContextDTO()
