"""Utility guards, redaction helpers, and safe subprocess execution."""

from wprotect.utils.context_coercion import coerce_protection_context, normalize_namespace_value
from wprotect.utils.redaction import mask_credential_assignment, redact_sensitive_text
from wprotect.utils.subprocess_runner import CommandResult, run_safe_command
from wprotect.utils.tree_guard import TreeGuard, assert_safe_destination, compute_tree_digest

__all__ = [
    "CommandResult",
    "TreeGuard",
    "assert_safe_destination",
    "coerce_protection_context",
    "compute_tree_digest",
    "mask_credential_assignment",
    "normalize_namespace_value",
    "redact_sensitive_text",
    "run_safe_command",
]
