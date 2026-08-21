"""Signed updates with rollback protection."""

from .manifest import (
    MANIFEST_SCHEMA,
    UpdateDecision,
    apply_update,
    build_update_manifest,
    verify_update,
)

__all__ = [
    "MANIFEST_SCHEMA", "UpdateDecision", "apply_update", "build_update_manifest",
    "verify_update",
]
