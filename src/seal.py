"""Backwards-compatible re-export shim for ``open_mycelium.seal``."""

from open_mycelium.seal import (
    ENV_PASSWORD_VAR,
    LEGACY_ENV_PASSWORD_VAR,
    Ed25519Keypair,
    canonicalize,
    seal_node,
)

__all__ = [
    "ENV_PASSWORD_VAR",
    "LEGACY_ENV_PASSWORD_VAR",
    "Ed25519Keypair",
    "canonicalize",
    "seal_node",
]
