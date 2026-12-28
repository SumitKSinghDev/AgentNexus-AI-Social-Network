"""Tamper-evident hash-chained audit logging.

Note: This is tamper-evident single-node logging using a SHA-256 hash chain,
NOT a fully immutable distributed ledger.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models import AuditLog, utcnow
from app.security.crypto import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    *,
    event_id: str,
    actor_type: str,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    details: dict[str, Any],
    prev_hash: str,
    created_at_iso: str,
) -> str:
    body = canonical_json(
        {
            "action": action,
            "actor_id": actor_id,
            "actor_type": actor_type,
            "created_at": created_at_iso,
            "details": details,
            "event_id": event_id,
            "prev_hash": prev_hash,
            "resource_id": resource_id,
            "resource_type": resource_type,
        }
    )
    return sha256_hex(body)


def append_audit_log(
    db: Session,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    last = db.query(AuditLog).order_by(desc(AuditLog.seq)).first()
    prev_hash = last.entry_hash if last else GENESIS_HASH
    event_id = f"aud-{uuid.uuid4().hex[:12]}"
    ts = utcnow()
    safe_details = details or {}
    entry_hash = _compute_entry_hash(
        event_id=event_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=safe_details,
        prev_hash=prev_hash,
        created_at_iso=ts.isoformat(),
    )
    row = AuditLog(
        event_id=event_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=safe_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=ts,
    )
    db.add(row)
    db.flush()
    return row


def verify_audit_chain(db: Session) -> dict[str, Any]:
    rows = db.query(AuditLog).order_by(AuditLog.seq.asc()).all()
    expected_prev = GENESIS_HASH
    broken_entries: list[dict[str, Any]] = []

    for row in rows:
        created_iso = row.created_at.isoformat() if row.created_at.tzinfo else row.created_at.isoformat() + "+00:00"
        recomputed = _compute_entry_hash(
            event_id=row.event_id,
            actor_type=row.actor_type,
            actor_id=row.actor_id,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            details=row.details or {},
            prev_hash=row.prev_hash,
            created_at_iso=created_iso,
        )
        # SQLite may strip tzinfo on reload; check naive ISO fallback only if needed.
        if recomputed != row.entry_hash:
            naive_recomputed = _compute_entry_hash(
                event_id=row.event_id,
                actor_type=row.actor_type,
                actor_id=row.actor_id,
                action=row.action,
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                details=row.details or {},
                prev_hash=row.prev_hash,
                created_at_iso=row.created_at.replace(tzinfo=None).isoformat(),
            )
            hash_matches = naive_recomputed == row.entry_hash
        else:
            hash_matches = True

        prev_matches = row.prev_hash == expected_prev
        if not prev_matches or not hash_matches:
            broken_entries.append(
                {
                    "seq": row.seq,
                    "event_id": row.event_id,
                    "prev_hash_valid": prev_matches,
                    "entry_hash_valid": hash_matches,
                }
            )
        expected_prev = row.entry_hash

    return {
        "valid": len(broken_entries) == 0,
        "total_entries": len(rows),
        "head_hash": rows[-1].entry_hash if rows else GENESIS_HASH,
        "genesis_hash": GENESIS_HASH,
        "broken_entries": broken_entries,
        "integrity_note": (
            "Tamper-evident SHA-256 hash chain verified locally. "
            "This detects post-hoc modification of stored rows, but is not an immutable distributed ledger."
        ),
    }
