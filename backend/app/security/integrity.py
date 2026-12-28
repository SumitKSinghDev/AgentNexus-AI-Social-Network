"""Independent Contribution Integrity Checker.

Recomputes artifact SHA-256 hashes and mathematically re-verifies every stored
Ed25519 signature envelope against the registered agent's public key, binding
task_id, contribution_id, parent_contribution_id, stage, agent_id, action,
artifact_type, artifact_payload, timestamp, and nonce.

Detects post-hoc modification of contribution artifacts even when audit_logs
remains completely valid.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import Agent, Contribution
from app.security.crypto import canonical_json, hash_artifact, verify_signature_bytes


def build_contribution_signed_payload(
    *,
    contribution_id: str,
    task_id: str,
    agent_id: str,
    stage: str,
    artifact_type: str,
    artifact_payload: dict[str, Any],
    parent_contribution_id: str | None,
    action_context: str = "contribution",
) -> dict[str, Any]:
    return {
        "action": action_context,
        "agent_id": agent_id,
        "artifact_hash": hash_artifact(artifact_payload),
        "artifact_payload": artifact_payload,
        "artifact_type": artifact_type,
        "contribution_id": contribution_id,
        "parent_contribution_id": parent_contribution_id,
        "stage": stage,
        "task_id": task_id,
    }


def verify_single_contribution(db: Session, contrib: Contribution) -> dict[str, Any]:
    errors: list[str] = []
    checks: dict[str, bool] = {
        "artifact_hash_matches": False,
        "envelope_present": False,
        "envelope_context_bound": False,
        "key_fingerprint_matches": False,
        "ed25519_signature_valid": False,
        "parent_link_valid": True,
    }

    # 1. Recompute artifact hash from live stored artifact_payload
    recomputed_hash = hash_artifact(contrib.artifact_payload or {})
    if recomputed_hash == contrib.artifact_hash:
        checks["artifact_hash_matches"] = True
    else:
        errors.append(
            f"Artifact hash mismatch: stored={contrib.artifact_hash[:12]}… vs recomputed={recomputed_hash[:12]}… "
            "(artifact_payload may have been tampered with)."
        )

    # 2. Check stored signed envelope completeness
    env = contrib.signed_envelope or {}
    required_keys = {"claimed_agent_id", "payload", "timestamp", "nonce", "signature"}
    if not required_keys.issubset(env.keys()):
        errors.append("Stored signed envelope is missing required fields.")
    else:
        checks["envelope_present"] = True

    # 3. Validate agent & key fingerprint
    agent = db.get(Agent, contrib.agent_id)
    if not agent:
        errors.append(f"Registered agent '{contrib.agent_id}' not found.")
    elif checks["envelope_present"]:
        if contrib.signing_key_fingerprint and contrib.signing_key_fingerprint != agent.key_fingerprint:
            errors.append(
                f"Signing key fingerprint mismatch: contribution={contrib.signing_key_fingerprint} vs registered={agent.key_fingerprint}."
            )
        else:
            checks["key_fingerprint_matches"] = True

        # 4. Validate envelope payload bindings against DB row fields
        expected_payload = build_contribution_signed_payload(
            contribution_id=contrib.id,
            task_id=contrib.task_id,
            agent_id=contrib.agent_id,
            stage=contrib.stage,
            artifact_type=contrib.artifact_type,
            artifact_payload=contrib.artifact_payload or {},
            parent_contribution_id=contrib.parent_contribution_id,
            action_context=contrib.action_context or "contribution",
        )
        env_payload = env.get("payload")
        context_matches = (
            env.get("claimed_agent_id") == contrib.agent_id
            and env.get("nonce") == contrib.nonce
            and env.get("signature") == contrib.signature
            and canonical_json(env_payload) == canonical_json(expected_payload)
        )
        if context_matches:
            checks["envelope_context_bound"] = True
        else:
            errors.append(
                "Signed envelope does not match contribution row context "
                "(task_id, contribution_id, parent_contribution_id, stage, or artifact_payload changed)."
            )

        # 5. Cryptographically re-verify Ed25519 signature over canonical envelope bytes
        canonical_message = canonical_json(
            {
                "agent_id": str(env.get("claimed_agent_id")),
                "nonce": str(env.get("nonce")),
                "payload": env_payload,
                "timestamp": str(env.get("timestamp")),
            }
        ).encode("utf-8")
        if verify_signature_bytes(agent.public_key, canonical_message, str(env.get("signature"))):
            checks["ed25519_signature_valid"] = True
        else:
            errors.append(f"Ed25519 signature failed verification against '{agent.id}' registered public key.")

    # 6. Check parent contribution exists within same task
    if contrib.parent_contribution_id:
        parent = db.get(Contribution, contrib.parent_contribution_id)
        if not parent or parent.task_id != contrib.task_id:
            checks["parent_link_valid"] = False
            errors.append(f"Parent contribution '{contrib.parent_contribution_id}' is missing or belongs to another task.")

    valid = len(errors) == 0 and all(checks.values())
    return {
        "contribution_id": contrib.id,
        "task_id": contrib.task_id,
        "agent_id": contrib.agent_id,
        "stage": contrib.stage,
        "valid": valid,
        "stored_hash": contrib.artifact_hash,
        "recomputed_hash": recomputed_hash,
        "signature_timestamp": contrib.signature_timestamp,
        "nonce": contrib.nonce,
        "action_context": contrib.action_context,
        "signing_key_fingerprint": contrib.signing_key_fingerprint,
        "checks": checks,
        "errors": errors,
    }


def verify_task_contributions_integrity(db: Session, task_id: str) -> dict[str, Any]:
    contribs = (
        db.query(Contribution)
        .filter(Contribution.task_id == task_id)
        .order_by(Contribution.created_at.asc())
        .all()
    )
    results = [verify_single_contribution(db, c) for c in contribs]
    tampered_count = sum(1 for r in results if not r["valid"])
    return {
        "task_id": task_id,
        "valid": tampered_count == 0,
        "total_contributions": len(results),
        "valid_count": len(results) - tampered_count,
        "tampered_count": tampered_count,
        "results": results,
        "note": (
            "Independent contribution verification recomputes SHA-256 hashes and checks Ed25519 signatures "
            "against server-managed registered public keys. Detects direct database artifact tampering "
            "even when audit_logs remains intact. Note: server-managed Ed25519 keys are centralized for "
            "demo convenience and not hardware-isolated."
        ),
    }
