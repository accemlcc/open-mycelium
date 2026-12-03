# OpenMycelium

Lightweight cryptographic sealing and verification for file-based (stigmergic) agent reasoning chains.

## Overview

When multiple agents coordinate through shared files (such as append-only JSONL logs), each step needs a verifiable link to its predecessor and an authenticated signer. OpenMycelium provides a minimal Python library that binds each recorded step into a tamper-evident hash chain using:

1. **Deterministic JSON canonicalization** (sorted keys, compact separators, strict JSON with `NaN`/`Infinity` rejected)
2. **SHA-256 content hashing**
3. **Ed25519 signatures** (single-agent or multi-agent via `signer_id`)
4. **Parent hash linking** (`parent_hash` must match the previous node's `hash`)

## Background

The idea behind OpenMycelium emerged roughly ten months ago (early 2026) as a small experiment in lightweight accountability for decentralized, file-based agent workflows — exploring how simple cryptographic primitives (Ed25519 + SHA-256 hash-chaining) can make shared reasoning logs verifiable without heavy blockchain or consensus infrastructure.

## Installation

```bash
pip install -e ".[dev]"
pytest
```

Legacy imports via `from src.seal import ...` remain supported alongside `from open_mycelium import ...`.

## Usage

### Sealing nodes (`open_mycelium.seal`)

Supports both pre-loaded `Ed25519Keypair` instances and disk-loaded PEM keys, with optional `signer_id` for multi-agent chains:

```python
import os
from open_mycelium import Ed25519Keypair, seal_node

# Password for encrypted PEM private keys (recommended via env var)
os.environ["OPENMYCELIUM_KEY_PASSWORD"] = "your_secure_password"

keypair = Ed25519Keypair.load_private("/path/to/private.key")
node = seal_node(
    content={"step": "analysis", "data": "critical_findings"},
    parent_hash="genesis",
    keypair=keypair,
    signer_id="agent-alpha",  # optional; used for multi-agent verification
)

print(f"Node created: {node['hash'][:16]}...")
```

### Verifying chains (`open_mycelium.verify`)

Verify single-agent chains with one public key, or multi-agent chains with a `{signer_id: public_key}` mapping:

```python
import json
from pathlib import Path
from open_mycelium import Ed25519PublicKey, verify_chain_complete

chain = [
    json.loads(line)
    for line in Path("/path/to/chain.jsonl").read_text().splitlines()
    if line.strip()
]

# Single-agent verification:
public_key = Ed25519PublicKey.load("/path/to/public.key")

# Multi-agent verification: pass a {signer_id: public_key} mapping instead
# public_keys = {"agent-alpha": key_a, "agent-beta": key_b}

# Pass max_age_hours=None for archival audit chains that should not expire
is_valid, messages = verify_chain_complete(
    chain,
    public_key,
    max_age_hours=168,
    check_monotonic=True,
)
```

## Security Properties & Scope

- **Ed25519 signatures** and **SHA-256 hash-linking** detect any modification, reordering, or removal of intermediate nodes.
- **Owner-only private keys:** `Ed25519Keypair.save_private()` enforces `0o600` file permissions on POSIX systems.
- **Multi-agent trust maps:** Chains with alternating signers are verified against an explicit `{signer_id: public_key}` allowlist.
- **Timestamp checks:** Configurable `max_age_hours` (or `None` for archives), forward clock-skew tolerance (`max_clock_skew_seconds`), and monotonic ordering (`check_monotonic=True`).

**Limitations:**
- Hash-chaining + Ed25519 proves integrity and signer authorship of recorded steps, not model/hardware attestation of how a step was produced.
- Without an external witness or anchor, an attacker with write access to the log file can still truncate trailing nodes or fork an alternate history if they hold a valid signing key.
- Canonicalization uses Python's deterministic `json.dumps(..., sort_keys=True, allow_nan=False)`. If cross-language RFC 8785 (JCS) equivalence is needed for arbitrary floats or UTF-16 surrogate key ordering, replace `canonicalize()` with an RFC 8785 encoder.

## Examples

See `examples/` for runnable scripts:
- `examples/genesis.py` – Generate keys and create a genesis node
- `examples/chain_creation.py` – Append a multi-step chain to JSONL
- `examples/chain_verification.py` – Verify signatures, hash links, and timestamps

## License

MIT License — see [LICENSE](LICENSE).
