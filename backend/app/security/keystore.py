"""Local runtime Ed25519 private keystore for demonstration agents.

Private keys are written ONLY to the gitignored runtime keystore directory
(default: backend/data/keys/) and are NEVER stored in the database or exposed
through any HTTP/WebSocket response.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from app.config import settings
from app.security.crypto import generate_ed25519_keypair

_SAFE_ID = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def _key_path(agent_id: str) -> Path:
    if not _SAFE_ID.match(agent_id):
        raise ValueError(f"Invalid agent_id for keystore lookup: {agent_id}")
    base = Path(settings.keystore_dir)
    base.mkdir(parents=True, exist_ok=True)
    return base / f"{agent_id}.pem"


def ensure_agent_keypair(agent_id: str) -> tuple[str, str]:
    """Ensure an agent has a private key on disk; return (public_pem, fingerprint)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.security.crypto import sha256_hex

    path = _key_path(agent_id)
    if path.exists():
        private_pem = path.read_text(encoding="ascii")
        private_key = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("Corrupt key in keystore")
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        return public_pem, sha256_hex(public_pem)[:24]

    private_pem, public_pem, fingerprint = generate_ed25519_keypair()
    path.write_text(private_pem, encoding="ascii")
    try:
        os.chmod(path, 0o600)
    except OSError:
        # Windows ACLs handle permissions separately; ignore chmod limitations.
        pass
    return public_pem, fingerprint


def load_private_key_pem(agent_id: str) -> str:
    path = _key_path(agent_id)
    if not path.exists():
        raise FileNotFoundError(f"No private key found in local keystore for agent '{agent_id}'")
    return path.read_text(encoding="ascii")


def has_private_key(agent_id: str) -> bool:
    try:
        return _key_path(agent_id).exists()
    except ValueError:
        return False


def store_private_key_pem(agent_id: str, private_pem: str) -> None:
    path = _key_path(agent_id)
    path.write_text(private_pem, encoding="ascii")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
