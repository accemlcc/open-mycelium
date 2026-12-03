"""Chain Verifier - Validates integrity of single- and multi-agent chains.

This module verifies:
- Individual node structure, SHA-256 hashes, and Ed25519 signatures
- Full chain integrity (genesis anchor and parent_hash continuity)
- Multi-agent chains via a ``signer_id -> public_key`` mapping
- Configurable timestamp freshness, clock-skew tolerance, and monotonicity
"""

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .seal import canonicalize

_REQUIRED_NODE_FIELDS = ("content", "parent_hash", "timestamp", "hash", "signature")
_DEFAULT_GENESIS_PARENTS = ("genesis", "0", "")


class Ed25519PublicKey:
    """Ed25519 public key wrapper for signature verification."""

    def __init__(self, public_key: ed25519.Ed25519PublicKey):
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
    def load(cls, public_key_path: Union[str, os.PathLike]) -> "Ed25519PublicKey":
        """Load a PEM-encoded Ed25519 public key from disk."""
        path = Path(public_key_path)
        public_key = serialization.load_pem_public_key(
            path.read_bytes(),
            backend=default_backend(),
        )
        if not isinstance(public_key, ed25519.Ed25519PublicKey):
            raise TypeError("Loaded key is not an Ed25519 public key")
        return cls(public_key)


PublicKeyLike = Union[Ed25519PublicKey, ed25519.Ed25519PublicKey]
SignerKeyInput = Union[PublicKeyLike, Mapping[str, PublicKeyLike]]


def _unwrap_public_key(key: PublicKeyLike) -> ed25519.Ed25519PublicKey:
    if isinstance(key, Ed25519PublicKey):
        return key.public_key
    if isinstance(key, ed25519.Ed25519PublicKey):
        return key
    raise TypeError(f"Unsupported public key type: {type(key).__name__}")


def _resolve_node_key(
    node: Dict[str, Any],
    public_keys: SignerKeyInput,
) -> Tuple[Optional[ed25519.Ed25519PublicKey], Optional[str]]:
    if isinstance(public_keys, Mapping):
        signer_id = node.get("signer_id")
        if not isinstance(signer_id, str) or not signer_id:
            return None, "Missing or invalid signer_id for multi-signer verification"
        if signer_id not in public_keys:
            return None, f"Untrusted signer_id: {signer_id}"
        return _unwrap_public_key(public_keys[signer_id]), None
    return _unwrap_public_key(public_keys), None


def parse_timestamp(value: Any) -> datetime:
    """Parse a UTC ISO-8601 timestamp string into an aware ``datetime``."""
    if not isinstance(value, str) or not value:
        raise ValueError("Timestamp must be a non-empty ISO-8601 string")
    raw = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError("Timestamp must include UTC timezone ('Z' or offset)")
    return dt.astimezone(timezone.utc)


def verify_node_signature(
    node: Dict[str, Any],
    public_key: SignerKeyInput,
) -> Tuple[bool, str]:
    """Verify the structure, SHA-256 hash, and Ed25519 signature of a node.

    Returns:
        ``(is_valid, message)`` — never raises on malformed node fields.
    """
    if not isinstance(node, dict):
        return False, "Invalid node: expected a dict"

    for field in _REQUIRED_NODE_FIELDS:
        if field not in node:
            return False, f"Missing required field: '{field}'"

    if not isinstance(node["hash"], str) or not isinstance(node["signature"], str):
        return False, "Invalid hash or signature field type"

    resolved_key, key_err = _resolve_node_key(node, public_key)
    if resolved_key is None:
        return False, key_err or "Failed to resolve signer public key"

    try:
        node_to_hash = {
            k: v for k, v in node.items() if k not in ("hash", "signature")
        }
        calculated_hash = hashlib.sha256(canonicalize(node_to_hash)).hexdigest()
    except (TypeError, ValueError) as e:
        return False, f"Node canonicalization failed: {e}"

    if calculated_hash != node["hash"]:
        return False, "Hash mismatch - node has been tampered with"

    try:
        sig_bytes = bytes.fromhex(node["signature"])
    except ValueError:
        return False, "Signature invalid: malformed hex encoding"

    try:
        resolved_key.verify(sig_bytes, canonicalize({"hash": node["hash"]}))
        return True, "Signature valid"
    except Exception as e:
        return False, f"Signature invalid: {e}"


def verify_chain(
    chain: List[Dict[str, Any]],
    public_key: SignerKeyInput,
    *,
    expected_genesis_parents: Sequence[str] = _DEFAULT_GENESIS_PARENTS,
) -> Tuple[bool, str]:
    """Verify the cryptographic integrity of an entire reasoning chain.

    Supports both a single public key (all nodes signed by one agent) and a
    ``Mapping[signer_id, public_key]`` for decentralized multi-agent chains.
    """
    if not chain:
        return False, "Empty chain"

    for i, node in enumerate(chain):
        is_valid, message = verify_node_signature(node, public_key)
        if not is_valid:
            return False, f"Node {i}: {message}"

        parent_hash = node.get("parent_hash")
        if not isinstance(parent_hash, str):
            return False, f"Node {i}: Invalid parent_hash type"

        if i > 0:
            expected_parent_hash = chain[i - 1]["hash"]
            if parent_hash != expected_parent_hash:
                return (
                    False,
                    f"Node {i}: Chain break - parent_hash {parent_hash} does not "
                    f"match previous node hash {expected_parent_hash}",
                )
        else:
            if parent_hash not in expected_genesis_parents:
                return (
                    False,
                    "Node 0: Invalid genesis - parent_hash should be in "
                    f"{list(expected_genesis_parents)}",
                )

    return True, "Chain integrity verified - all nodes cryptographically linked"


def verify_timestamp(
    node: Dict[str, Any],
    *,
    max_age_hours: Optional[float] = 168,
    max_clock_skew_seconds: float = 60.0,
    now: Optional[datetime] = None,
) -> Tuple[bool, str]:
    """Verify that a node's timestamp is valid and within optional bounds.

    Args:
        node: Sealed node dictionary.
        max_age_hours: Maximum allowed node age in hours. Pass ``None`` for
            historical/archival audit chains with no expiration.
        max_clock_skew_seconds: Allowed forward clock skew in seconds (default 60s).
        now: Optional reference UTC ``datetime`` (defaults to current UTC time).
    """
    if not isinstance(node, dict):
        return False, "Invalid node: expected a dict"
    if "timestamp" not in node:
        return False, "Missing required field: 'timestamp'"

    try:
        timestamp = parse_timestamp(node["timestamp"])
    except ValueError:
        return False, "Invalid timestamp format"

    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    age = (ref_now - timestamp).total_seconds()

    if age < -max_clock_skew_seconds:
        return False, "Future timestamp detected"

    if max_age_hours is not None and age > max_age_hours * 3600.0:
        return False, f"Node timestamp is {age / 86400:.1f} days old (exceeds {max_age_hours}h limit)"

    return True, f"Timestamp valid (node age: {max(age, 0.0) / 3600:.1f} hours)"


def verify_chain_complete(
    chain: List[Dict[str, Any]],
    public_key: SignerKeyInput,
    max_age_hours: Optional[float] = 168,
    *,
    max_clock_skew_seconds: float = 60.0,
    check_monotonic: bool = True,
    expected_genesis_parents: Sequence[str] = _DEFAULT_GENESIS_PARENTS,
    now: Optional[datetime] = None,
) -> Tuple[bool, List[str]]:
    """Comprehensive chain verification: hashes, signatures, links, and timestamps.

    Args:
        chain: List of sealed nodes in chronological order.
        public_key: Single ``Ed25519PublicKey`` or ``{signer_id: public_key}`` map.
        max_age_hours: Maximum allowed node age in hours, or ``None`` to disable
            age expiry for archival chains (default 168 = 7 days).
        max_clock_skew_seconds: Allowed forward clock skew in seconds.
        check_monotonic: When ``True``, ensures ``node[i].timestamp >= node[i-1].timestamp``.
        expected_genesis_parents: Allowed ``parent_hash`` values for node 0.
        now: Optional reference UTC ``datetime`` for deterministic testing.
    """
    messages: List[str] = []
    all_valid = True

    is_valid, message = verify_chain(
        chain,
        public_key,
        expected_genesis_parents=expected_genesis_parents,
    )
    messages.append(f"Chain integrity: {message}")
    if not is_valid:
        all_valid = False

    prev_ts: Optional[datetime] = None
    for i, node in enumerate(chain):
        ts_valid, ts_msg = verify_timestamp(
            node,
            max_age_hours=max_age_hours,
            max_clock_skew_seconds=max_clock_skew_seconds,
            now=now,
        )
        cur_ts: Optional[datetime] = None
        if isinstance(node, dict) and "timestamp" in node:
            try:
                cur_ts = parse_timestamp(node["timestamp"])
            except ValueError:
                cur_ts = None

        if check_monotonic and prev_ts is not None and cur_ts is not None and cur_ts < prev_ts:
            ts_valid = False
            ts_msg = (
                f"Non-monotonic timestamp ({node['timestamp']} precedes "
                f"previous node {prev_ts.strftime('%Y-%m-%dT%H:%M:%SZ')})"
            )

        if cur_ts is not None:
            prev_ts = cur_ts

        messages.append(f"Node {i} timestamp: {ts_msg}")
        if not ts_valid:
            all_valid = False

    return all_valid, messages
