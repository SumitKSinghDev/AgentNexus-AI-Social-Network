"""Ed25519 signing, verification, canonical SHA-256 hashing, and nonce replay protection."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Agent, ProcessedNonce


def canonical_json(payload: Any) -> str:
    """Serialize data deterministically for hashing and cryptographic signatures."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hash_artifact(payload: Any) -> str:
    return sha256_hex(canonical_json(payload))


def generate_nonce() -> str:
    return f"nc-{secrets.token_hex(16)}"


def current_iso_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def generate_ed25519_keypair() -> tuple[str, str, str]:
    """Return (private_pem, public_pem, fingerprint_hex)."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    fingerprint = sha256_hex(public_pem)[:24]
    return private_pem, public_pem, fingerprint


def sign_envelope(
    private_pem: str,
    agent_id: str,
    payload: Any,
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Create a signed request envelope bound to agent_id, payload, timestamp, and nonce."""
    ts = timestamp or current_iso_timestamp()
    nc = nonce or generate_nonce()
    canonical_message = canonical_json(
        {
            "agent_id": agent_id,
            "nonce": nc,
            "payload": payload,
            "timestamp": ts,
        }
    ).encode("utf-8")

    private_key = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Loaded key is not an Ed25519 private key")

    signature_b64 = base64.b64encode(private_key.sign(canonical_message)).decode("ascii")
    return {
        "claimed_agent_id": agent_id,
        "payload": payload,
        "payload_hash": hash_artifact(payload),
        "timestamp": ts,
        "nonce": nc,
        "signature": signature_b64,
    }


def verify_signature_bytes(public_pem: str, message: bytes, signature_b64: str) -> bool:
    try:
        public_key = serialization.load_pem_public_key(public_pem.encode("ascii"))
        if not isinstance(public_key, Ed25519PublicKey):
            return False
        signature = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        public_key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _canonical_envelope_bytes(claimed_agent_id: str, payload: Any, timestamp: str, nonce: str) -> bytes:
    return canonical_json(
        {
            "agent_id": claimed_agent_id,
            "nonce": nonce,
            "payload": payload,
            "timestamp": timestamp,
        }
    ).encode("utf-8")


@dataclass(slots=True)
class EnvelopeVerificationResult:
    valid: bool
    reason: str
    error_code: str | None = None
    attributed_agent_id: str | None = None
    payload_hash: str = ""
    replay_detected: bool = False


def attribute_signer(db: Session, message: bytes, signature_b64: str, exclude_agent_id: str | None = None) -> str | None:
    """Attempt cryptographic attribution of a mismatched signature against registered agents.

    Only returns an agent_id if that agent's registered public key mathematically verifies
    the exact signed message. Otherwise returns None (preventing false attribution).
    """
    agents = db.query(Agent).all()
    for agent in agents:
        if exclude_agent_id and agent.id == exclude_agent_id:
            continue
        if verify_signature_bytes(agent.public_key, message, signature_b64):
            return agent.id
    return None


def verify_signed_envelope(
    db: Session,
    envelope: dict[str, Any],
    *,
    consume_nonce: bool = True,
    max_age_seconds: int | None = None,
) -> EnvelopeVerificationResult:
    """Verify Ed25519 signature, timestamp freshness, and nonce uniqueness."""
    claimed_agent_id = str(envelope.get("claimed_agent_id") or "").strip()
    payload = envelope.get("payload")
    timestamp_str = str(envelope.get("timestamp") or "").strip()
    nonce = str(envelope.get("nonce") or "").strip()
    signature_b64 = str(envelope.get("signature") or "").strip()

    if not claimed_agent_id or not timestamp_str or not nonce or not signature_b64:
        return EnvelopeVerificationResult(
            valid=False,
            reason="Missing required envelope fields (claimed_agent_id, timestamp, nonce, signature).",
            error_code="malformed_envelope",
        )

    payload_hash = hash_artifact(payload)

    # Check timestamp freshness
    try:
        ts = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
    except ValueError:
        return EnvelopeVerificationResult(
            valid=False,
            reason="Invalid ISO-8601 timestamp format.",
            error_code="invalid_timestamp",
            payload_hash=payload_hash,
        )

    now = datetime.now(timezone.utc)
    max_age = max_age_seconds if max_age_seconds is not None else settings.signature_max_age_seconds
    age_seconds = abs((now - ts).total_seconds())
    if age_seconds > max_age:
        return EnvelopeVerificationResult(
            valid=False,
            reason=f"Timestamp outside acceptable window ({int(age_seconds)}s > {max_age}s).",
            error_code="expired_timestamp",
            payload_hash=payload_hash,
        )

    claimed_agent = db.get(Agent, claimed_agent_id)
    if not claimed_agent:
        return EnvelopeVerificationResult(
            valid=False,
            reason=f"Claimed agent '{claimed_agent_id}' is not registered.",
            error_code="unknown_agent",
            payload_hash=payload_hash,
        )

    message_bytes = _canonical_envelope_bytes(claimed_agent_id, payload, timestamp_str, nonce)
    if not verify_signature_bytes(claimed_agent.public_key, message_bytes, signature_b64):
        attributed = attribute_signer(db, message_bytes, signature_b64, exclude_agent_id=claimed_agent_id)
        if attributed:
            reason = (
                f"Signature mismatch against '{claimed_agent_id}' public key. "
                f"Cryptographically attributed to registered agent '{attributed}'."
            )
        else:
            reason = (
                f"Signature mismatch against '{claimed_agent_id}' public key. "
                "Signer could not be attributed to any registered agent."
            )
        return EnvelopeVerificationResult(
            valid=False,
            reason=reason,
            error_code="invalid_signature",
            attributed_agent_id=attributed,
            payload_hash=payload_hash,
        )

    # Check nonce uniqueness (replay protection)
    existing = db.get(ProcessedNonce, nonce)
    if existing is not None:
        return EnvelopeVerificationResult(
            valid=False,
            reason=f"Replay detected: nonce '{nonce}' was already consumed.",
            error_code="replay_detected",
            attributed_agent_id=claimed_agent_id,
            payload_hash=payload_hash,
            replay_detected=True,
        )

    if consume_nonce:
        record = ProcessedNonce(
            nonce=nonce,
            agent_id=claimed_agent_id,
            request_hash=payload_hash,
            expires_at=now + timedelta(seconds=max_age * 2),
        )
        db.add(record)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            return EnvelopeVerificationResult(
                valid=False,
                reason=f"Replay detected under concurrent request: nonce '{nonce}' already exists.",
                error_code="replay_detected",
                attributed_agent_id=claimed_agent_id,
                payload_hash=payload_hash,
                replay_detected=True,
            )

    return EnvelopeVerificationResult(
        valid=True,
        reason="Ed25519 signature, timestamp freshness, and nonce uniqueness verified.",
        attributed_agent_id=claimed_agent_id,
        payload_hash=payload_hash,
    )
