"""OpenMycelium - Logic Skeleton Immune System.

A Python library for cryptographic sealing and verification of reasoning chains
in stigmergic (file-based) and multi-agent coordination systems.
"""

from .seal import (
    ENV_PASSWORD_VAR,
    LEGACY_ENV_PASSWORD_VAR,
    Ed25519Keypair,
    canonicalize,
    seal_node,
)
from .verify import (
    Ed25519PublicKey,
    parse_timestamp,
    verify_chain,
    verify_chain_complete,
    verify_node_signature,
    verify_timestamp,
)

__version__ = "1.1.0"
__all__ = [
    "ENV_PASSWORD_VAR",
    "LEGACY_ENV_PASSWORD_VAR",
    "Ed25519Keypair",
    "Ed25519PublicKey",
    "canonicalize",
    "parse_timestamp",
    "seal_node",
    "verify_chain",
    "verify_chain_complete",
    "verify_node_signature",
    "verify_timestamp",
]
