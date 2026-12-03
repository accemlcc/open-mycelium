"""Logic Sealer - Creates cryptographically sealed reasoning nodes.

This module provides functionality to seal reasoning nodes with:
- Deterministic canonical JSON serialization (strict JSON, NaN/Inf rejected)
- SHA-256 content hashing
- Ed25519 digital signatures (single-agent or multi-agent via `signer_id`)
- Parent hash linking for tamper-evident chain integrity
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Union

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

ENV_PASSWORD_VAR = "OPENMYCELIUM_KEY_PASSWORD"
# Kept as a fallback for callers using the v1.0.0 spelling.
LEGACY_ENV_PASSWORD_VAR = "OPENMYELIUM_KEY_PASSWORD"


def canonicalize(data: Dict[str, Any]) -> bytes:
    """Serialize a mapping to deterministic UTF-8 JSON bytes.

    Keys are sorted lexicographically, whitespace is stripped, non-ASCII
    characters are preserved as UTF-8, and non-standard JSON floats
    (``NaN``, ``Infinity``, ``-Infinity``) are rejected.

    Note:
        This uses Python's ``json.dumps(..., sort_keys=True, allow_nan=False)``.
        If strict cross-language RFC 8785 (JCS) number formatting and UTF-16
        code-unit key sorting are required for exotic floats or surrogate pairs,
        replace this encoder with an RFC 8785 library.
    """
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _resolve_password(password: Optional[str]) -> Optional[str]:
    if password is not None:
        return password
    env_pw = os.environ.get(ENV_PASSWORD_VAR)
    if env_pw is not None:
        return env_pw
    return os.environ.get(LEGACY_ENV_PASSWORD_VAR)


class Ed25519Keypair:
    """Ed25519 cryptographic keypair management.

    Supports generated and PEM-loaded keypairs with optional password
    encryption and restrictive file permissions (``0o600`` on POSIX).
    """

    def __init__(
        self,
        private_key: ed25519.Ed25519PrivateKey,
        public_key: ed25519.Ed25519PublicKey,
    ):
        self.private_key = private_key
        self.public_key = public_key

    @property
    def fingerprint(self) -> str:
        """SHA-256 hex digest of the raw 32-byte Ed25519 public key."""
        raw = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return hashlib.sha256(raw).hexdigest()

    @classmethod
    def generate(cls) -> "Ed25519Keypair":
        """Generate a new Ed25519 keypair."""
        private_key = ed25519.Ed25519PrivateKey.generate()
        return cls(private_key, private_key.public_key())

    @classmethod
    def load_private(
        cls,
        private_key_path: Union[str, os.PathLike],
        password: Optional[str] = None,
    ) -> "Ed25519Keypair":
        """Load a PEM-encoded Ed25519 private key from disk.

        Args:
            private_key_path: Path to PEM-encoded private key file.
            password: Optional password for encrypted key files. When ``None``,
                checks ``OPENMYCELIUM_KEY_PASSWORD`` (with fallback to
                ``OPENMYELIUM_KEY_PASSWORD``).
        """
        path = Path(private_key_path)
        key_data = path.read_bytes()
        resolved_password = _resolve_password(password)

        private_key = serialization.load_pem_private_key(
            key_data,
            password=resolved_password.encode("utf-8") if resolved_password else None,
            backend=default_backend(),
        )
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise TypeError("Loaded key is not an Ed25519 private key")

        return cls(private_key, private_key.public_key())

    def save_private(
        self,
        private_key_path: Union[str, os.PathLike],
        password: Optional[str] = None,
    ) -> None:
        """Save private key to disk with ``0o600`` owner-only permissions."""
        path = Path(private_key_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        encryption = (
            serialization.BestAvailableEncryption(password.encode("utf-8"))
            if password
            else serialization.NoEncryption()
        )
        private_bytes = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )

        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(str(path), flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(private_bytes)
        finally:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def save_public(self, public_key_path: Union[str, os.PathLike]) -> None:
        """Save PEM-encoded public key to disk."""
        path = Path(public_key_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        public_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        path.write_bytes(public_bytes)


def seal_node(
    content: Dict[str, Any],
    parent_hash: str,
    private_key_path: Optional[Union[str, os.PathLike]] = None,
    private_key_password: Optional[str] = None,
    *,
    keypair: Optional[Ed25519Keypair] = None,
    signer_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a cryptographically sealed reasoning node.

    Pass either an already-loaded ``keypair`` (preferred for signing multiple
    nodes without re-reading/decrypting disk keys) or ``private_key_path``.

    Args:
        content: Dictionary containing the reasoning step data.
        parent_hash: SHA-256 hash of previous node, or ``'genesis'`` for first node.
        private_key_path: Path to Ed25519 private key file (optional if ``keypair`` is given).
        private_key_password: Optional password for encrypted key file.
        keypair: Pre-loaded ``Ed25519Keypair`` instance.
        signer_id: Optional agent/key identifier included in the hashed & signed
            payload for multi-agent chains.

    Returns:
        Dictionary containing the sealed node with ``hash`` and ``signature``.
    """
    if keypair is None:
        if private_key_path is None:
            raise ValueError("Either keypair or private_key_path must be provided")
        keypair = Ed25519Keypair.load_private(private_key_path, private_key_password)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    node: Dict[str, Any] = {
        "content": content,
        "parent_hash": parent_hash,
        "timestamp": timestamp,
    }
    if signer_id is not None:
        node["signer_id"] = signer_id

    canonical_node = canonicalize(node)
    node_hash = hashlib.sha256(canonical_node).hexdigest()

    signature = keypair.private_key.sign(canonicalize({"hash": node_hash})).hex()

    node["hash"] = node_hash
    node["signature"] = signature
    return node
