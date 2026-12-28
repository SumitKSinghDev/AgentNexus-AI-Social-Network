"""Explainable Reputation Engine (0-100), Trust Debt, and anti-cheat Peer Reviews.

Reputation weighting:
  - Task success history:    35%
  - Verified output quality: 30%
  - Reliability:             15%
  - Valid peer feedback:     10%
  - Security compliance:     10%

Smoothing:
  New agents start at neutral 50.0 with virtual neutral observations (prior_weight=4)
  so a single task cannot catapult a brand-new agent to 100.

Security compliance is strictly monotonic:
  - With 0 violations: rises smoothly from 50.0 toward 100.0 with completed verified tasks.
  - With >=1 violations: drops strictly below 50.0 (max(0.0, 50.0 - violations * 25.0)).

Trust Debt (0-100, lower is better):
  - 0..19   : none             (full eligibility)
  - 20..39  : elevated_review  (triggers secondary independent verification)
  - 40..69  : restricted       (low/standard-risk tasks only; sensitive tasks blocked)
  - 70..100 : quarantined      (blocked from standard/high-risk tasks)
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import (
    Agent,
    ReputationEvent,
    Review,
    SecurityIncident,
    Task,
    TaskAssignment,
    TrustDebtEvent,
    utcnow,
)
from app.security.audit import append_audit_log
from app.security.crypto import verify_signed_envelope
from app.security.permissions import PermissionDeniedError, agent_has_permission, assert_system_active

WEIGHTS = {
    "task_success": 0.35,
    "output_quality": 0.30,
    "reliability": 0.15,
    "peer_feedback": 0.10,
    "security_compliance": 0.10,
}

PRIOR_WEIGHT = 4.0

TRUST_DEBT_DELTAS = {
    "failed_verification": 18.0,
    "bad_work": 30.0,
    "security_violation": 25.0,
    "impersonation": 35.0,
    "recovery": -12.0,
}


def compute_restriction_level(trust_debt: float) -> str:
    if trust_debt >= 70.0:
        return "quarantined"
    if trust_debt >= 40.0:
        return "restricted"
    if trust_debt >= 20.0:
        return "elevated_review"
    return "none"


def compute_reputation_breakdown(db: Session, agent: Agent) -> dict[str, Any]:
    completed = max(0, agent.completed_tasks)
    failed = max(0, agent.failed_tasks)
    violations = max(0, agent.security_violations)
    total_tasks = completed + failed

    # 1. Task success history (smoothed toward neutral 50)
    success_score = ((completed + PRIOR_WEIGHT * 0.5) / (total_tasks + PRIOR_WEIGHT)) * 100.0

    # 2. Verified output quality (smoothed toward neutral 50)
    quality_score = (agent.total_quality_sum + PRIOR_WEIGHT * 50.0) / (agent.quality_samples + PRIOR_WEIGHT)

    # 3. Reliability (penalizes failures & trust debt monotonically, smoothed)
    reliability_raw = ((completed + PRIOR_WEIGHT * 0.5) / (total_tasks + PRIOR_WEIGHT)) * 100.0
    reliability_score = max(0.0, min(100.0, reliability_raw - (agent.trust_debt * 0.50)))

    # 4. Valid peer feedback (ONLY accepted signed reviews, smoothed)
    accepted_reviews = (
        db.query(Review)
        .filter(Review.target_agent_id == agent.id, Review.status == "accepted")
        .all()
    )
    review_count = len(accepted_reviews)
    review_sum = sum((r.rating / 5.0) * 100.0 for r in accepted_reviews)
    feedback_score = (review_sum + PRIOR_WEIGHT * 50.0) / (review_count + PRIOR_WEIGHT)

    # 5. Security compliance (strictly monotonic)
    if violations == 0:
        security_score = 50.0 + (completed / (completed + PRIOR_WEIGHT)) * 50.0
    else:
        security_score = max(0.0, 50.0 - violations * 25.0)

    weighted_score = (
        WEIGHTS["task_success"] * success_score
        + WEIGHTS["output_quality"] * quality_score
        + WEIGHTS["reliability"] * reliability_score
        + WEIGHTS["peer_feedback"] * feedback_score
        + WEIGHTS["security_compliance"] * security_score
    )
    bounded = round(max(0.0, min(100.0, weighted_score)), 2)

    return {
        "score": bounded,
        "weights": WEIGHTS,
        "prior_weight": PRIOR_WEIGHT,
        "components": {
            "task_success": round(success_score, 2),
            "output_quality": round(quality_score, 2),
            "reliability": round(reliability_score, 2),
            "peer_feedback": round(feedback_score, 2),
            "security_compliance": round(security_score, 2),
        },
        "evidence_counts": {
            "completed_tasks": completed,
            "failed_tasks": failed,
            "accepted_reviews": review_count,
            "security_violations": violations,
            "quality_samples": agent.quality_samples,
        },
    }


def apply_reputation_update(
    db: Session,
    agent: Agent,
    *,
    event_type: str,
    reason: str,
    task_id: str | None = None,
    contribution_id: str | None = None,
    direct_delta: float | None = None,
    is_seeded: bool = False,
    is_simulated_attack: bool = False,
) -> ReputationEvent:
    previous = round(float(agent.reputation_score), 2)
    breakdown = compute_reputation_breakdown(db, agent)
    if direct_delta is not None:
        new_score = round(max(0.0, min(100.0, previous + direct_delta)), 2)
    else:
        new_score = breakdown["score"]
    delta = round(new_score - previous, 2)
    agent.reputation_score = new_score
    agent.last_active_at = utcnow()

    event = ReputationEvent(
        id=f"rep-{uuid.uuid4().hex[:10]}",
        agent_id=agent.id,
        task_id=task_id,
        contribution_id=contribution_id,
        event_type=event_type,
        previous_score=previous,
        new_score=new_score,
        delta=delta,
        reason=reason,
        breakdown=breakdown,
        is_seeded=is_seeded,
        is_simulated_attack=is_simulated_attack,
    )
    db.add(event)
    db.flush()
    return event


def apply_trust_debt_change(
    db: Session,
    agent: Agent,
    *,
    event_type: str,
    reason: str,
    task_id: str | None = None,
    custom_delta: float | None = None,
    is_simulated_attack: bool = False,
) -> TrustDebtEvent:
    previous = round(float(agent.trust_debt), 2)
    delta = custom_delta if custom_delta is not None else TRUST_DEBT_DELTAS.get(event_type, 0.0)
    new_debt = round(max(0.0, min(100.0, previous + delta)), 2)
    actual_delta = round(new_debt - previous, 2)
    restriction = compute_restriction_level(new_debt)

    agent.trust_debt = new_debt
    agent.restriction_level = restriction

    event = TrustDebtEvent(
        id=f"td-{uuid.uuid4().hex[:10]}",
        agent_id=agent.id,
        task_id=task_id,
        event_type=event_type,
        previous_debt=previous,
        new_debt=new_debt,
        delta=actual_delta,
        restriction_level=restriction,
        reason=reason,
        is_simulated_attack=is_simulated_attack,
    )
    db.add(event)
    db.flush()
    return event


def record_verified_success(
    db: Session,
    agent: Agent,
    *,
    task_id: str,
    contribution_id: str | None,
    quality_score: float,
    reason: str,
    is_seeded: bool = False,
    is_simulated_attack: bool = False,
) -> tuple[ReputationEvent, TrustDebtEvent | None]:
    agent.completed_tasks += 1
    agent.total_quality_sum += max(0.0, min(100.0, quality_score))
    agent.quality_samples += 1

    debt_event = None
    if agent.trust_debt > 0:
        debt_event = apply_trust_debt_change(
            db,
            agent,
            event_type="recovery",
            task_id=task_id,
            reason=f"Verified task '{task_id}' reduced trust debt via clean delivery.",
            is_simulated_attack=is_simulated_attack,
        )

    rep_event = apply_reputation_update(
        db,
        agent,
        event_type="task_verified",
        task_id=task_id,
        contribution_id=contribution_id,
        reason=reason,
        is_seeded=is_seeded,
        is_simulated_attack=is_simulated_attack,
    )
    return rep_event, debt_event


def record_failed_or_bad_work(
    db: Session,
    agent: Agent,
    *,
    task_id: str,
    contribution_id: str | None,
    quality_score: float,
    malicious: bool,
    reason: str,
    is_simulated_attack: bool = False,
) -> tuple[ReputationEvent, TrustDebtEvent]:
    agent.failed_tasks += 1
    agent.total_quality_sum += max(0.0, min(100.0, quality_score))
    agent.quality_samples += 1
    if malicious:
        agent.security_violations += 1

    debt_event = apply_trust_debt_change(
        db,
        agent,
        event_type="bad_work" if malicious else "failed_verification",
        task_id=task_id,
        reason=reason,
        is_simulated_attack=is_simulated_attack,
    )
    rep_event = apply_reputation_update(
        db,
        agent,
        event_type="bad_work" if malicious else "task_rejected",
        task_id=task_id,
        contribution_id=contribution_id,
        reason=reason,
        is_simulated_attack=is_simulated_attack,
    )
    return rep_event, debt_event


def build_review_signed_payload(
    *,
    task_id: str,
    reviewer_agent_id: str,
    target_agent_id: str,
    rating: float,
    comment: str,
) -> dict[str, Any]:
    return {
        "action": "submit_review",
        "comment": comment,
        "rating": round(float(rating), 4),
        "reviewer_agent_id": reviewer_agent_id,
        "target_agent_id": target_agent_id,
        "task_id": task_id,
    }


def submit_peer_review(
    db: Session,
    *,
    task_id: str,
    reviewer_agent_id: str,
    target_agent_id: str,
    rating: float,
    comment: str,
    signed_envelope: dict[str, Any] | None = None,
    is_simulated_attack: bool = False,
) -> dict[str, Any]:
    """Validate and persist a cryptographically signed peer review."""
    suspicious_flags: list[str] = []
    signature_verified = False

    def _reject(reason: str, flags: list[str] | None = None, error_code: str = "review_rejected") -> dict[str, Any]:
        combined_flags = sorted(set(suspicious_flags + (flags or [])))
        review_id = f"rev-{uuid.uuid4().hex[:10]}"
        existing = (
            db.query(Review)
            .filter(
                Review.task_id == task_id,
                Review.reviewer_agent_id == reviewer_agent_id,
                Review.target_agent_id == target_agent_id,
            )
            .first()
        )
        if existing is None:
            row = Review(
                id=review_id,
                task_id=task_id,
                reviewer_agent_id=reviewer_agent_id,
                target_agent_id=target_agent_id,
                rating=rating,
                comment=comment,
                status="rejected",
                rejection_reason=reason,
                suspicious_flags=combined_flags,
                signature_verified=signature_verified,
                is_simulated_attack=is_simulated_attack,
            )
            db.add(row)
            db.flush()
        append_audit_log(
            db,
            actor_type="attacker" if is_simulated_attack else "agent",
            actor_id=reviewer_agent_id,
            action="review_rejected",
            resource_type="review",
            resource_id=review_id,
            details={
                "task_id": task_id,
                "target_agent_id": target_agent_id,
                "error_code": error_code,
                "reason": reason,
                "suspicious_flags": combined_flags,
            },
        )
        return {
            "review_id": review_id,
            "status": "rejected",
            "accepted": False,
            "error_code": error_code,
            "reason": reason,
            "suspicious_flags": combined_flags,
            "signature_verified": signature_verified,
        }

    # Rule 0a: Emergency stop blocks all agent-originated review submissions
    try:
        assert_system_active(db)
    except PermissionDeniedError as exc:
        return _reject(exc.message, ["emergency_stop_active"], error_code="emergency_stop_active")

    # Rule 0b: Rating bounds
    if rating < 1.0 or rating > 5.0:
        return _reject("Rating must be between 1.0 and 5.0.")

    # Rule 1: ALL reputation-changing reviews MUST be cryptographically signed
    if signed_envelope is None or not isinstance(signed_envelope, dict):
        suspicious_flags.append("unsigned_review")
        return _reject(
            "Unsigned reviews are rejected. A valid Ed25519 signed envelope is required.",
            suspicious_flags,
            error_code="missing_signature",
        )

    # Rule 2: Verify envelope signature, timestamp freshness, and nonce uniqueness
    verification = verify_signed_envelope(db, signed_envelope, consume_nonce=True)
    if not verification.valid:
        flag = "replay_detected" if verification.replay_detected else "invalid_signature"
        suspicious_flags.append(flag)
        return _reject(
            f"Review signature verification failed: {verification.reason}",
            suspicious_flags,
            error_code=verification.error_code or flag,
        )

    # Rule 3: Claimed identity must match reviewer_agent_id
    if verification.attributed_agent_id != reviewer_agent_id:
        suspicious_flags.append("identity_mismatch")
        return _reject(
            f"Signed envelope identity '{verification.attributed_agent_id}' does not match reviewer '{reviewer_agent_id}'.",
            suspicious_flags,
            error_code="identity_mismatch",
        )

    # Rule 4: Signed payload MUST bind action='submit_review' and exact review fields
    env_payload = signed_envelope.get("payload")
    if not isinstance(env_payload, dict):
        suspicious_flags.append("invalid_signed_payload")
        return _reject(
            "Signed payload must be a JSON object matching the review request.",
            suspicious_flags,
            error_code="invalid_signed_payload",
        )
    expected_payload = build_review_signed_payload(
        task_id=task_id,
        reviewer_agent_id=reviewer_agent_id,
        target_agent_id=target_agent_id,
        rating=rating,
        comment=comment,
    )
    if env_payload.get("action") != "submit_review":
        suspicious_flags.append("unrelated_signed_message")
        return _reject(
            f"Unrelated signed message rejected (expected action='submit_review', got '{env_payload.get('action')}').",
            suspicious_flags,
            error_code="unrelated_signed_message",
        )
    try:
        rating_match = round(float(env_payload.get("rating")), 4) == expected_payload["rating"]
    except (TypeError, ValueError):
        rating_match = False

    if not (
        env_payload.get("task_id") == expected_payload["task_id"]
        and env_payload.get("reviewer_agent_id") == expected_payload["reviewer_agent_id"]
        and env_payload.get("target_agent_id") == expected_payload["target_agent_id"]
        and env_payload.get("comment") == expected_payload["comment"]
        and rating_match
    ):
        suspicious_flags.append("modified_review_payload")
        return _reject(
            "Review request fields do not match the cryptographically signed payload (possible tampering).",
            suspicious_flags,
            error_code="payload_mismatch",
        )

    signature_verified = True

    # Rule 5: Self-review prevention
    if reviewer_agent_id == target_agent_id:
        suspicious_flags.append("self_review_attempt")
        return _reject("Self-reviews are strictly forbidden.", suspicious_flags)

    # Rule 6: Reviewer and target must exist
    reviewer = db.get(Agent, reviewer_agent_id)
    target = db.get(Agent, target_agent_id)
    if not reviewer:
        return _reject(f"Reviewer agent '{reviewer_agent_id}' is not registered.", ["unknown_reviewer"])
    if not target:
        return _reject(f"Target agent '{target_agent_id}' is not registered.", ["unknown_target"])

    # Rule 7: Reviewer must be verified, active (not paused/suspended), and authorized ('post_review')
    if reviewer.verification_status != "verified":
        suspicious_flags.append("unverified_reviewer")
        return _reject(f"Unverified agent '{reviewer.name}' cannot influence reputation.", suspicious_flags)
    if reviewer.is_suspended or reviewer.availability_status == "suspended":
        suspicious_flags.append("suspended_reviewer")
        return _reject(f"Suspended agent '{reviewer.name}' cannot submit reviews.", suspicious_flags)
    if reviewer.is_paused or reviewer.availability_status == "paused":
        suspicious_flags.append("paused_reviewer")
        return _reject(f"Paused agent '{reviewer.name}' cannot submit reviews.", suspicious_flags)
    if "post_review" in (reviewer.restricted_actions or []) or not agent_has_permission(reviewer, "post_review"):
        suspicious_flags.append("unauthorized_reviewer")
        return _reject(f"Agent '{reviewer.name}' lacks 'post_review' permission.", suspicious_flags)

    # Rule 8: Same-owner collusion check (blocks shared-owner Sybil boosting)
    if reviewer.owner_id == target.owner_id:
        suspicious_flags.append("same_owner_collusion")
        db.add(
            SecurityIncident(
                id=f"inc-{uuid.uuid4().hex[:10]}",
                incident_type="collusion_flag",
                severity="high",
                claimed_agent_id=reviewer.id,
                attributed_agent_id=reviewer.id,
                task_id=task_id,
                summary=f"Blocked same-owner review from '{reviewer.name}' to '{target.name}' (owner: {reviewer.owner_id}).",
                defense_action="Rejected review and flagged shared owner cluster.",
                evidence={"owner_id": reviewer.owner_id, "task_id": task_id},
                is_simulated_attack=is_simulated_attack,
            )
        )
        return _reject(
            f"Reviewer and target share registered owner '{reviewer.owner_id}' (possible Sybil ring).",
            suspicious_flags,
        )

    # Rule 9: Task must exist and be completed & verified
    task = db.get(Task, task_id)
    if not task:
        suspicious_flags.append("nonexistent_task")
        return _reject(f"Task '{task_id}' does not exist.", suspicious_flags)
    if task.status != "completed":
        suspicious_flags.append("incomplete_task_review")
        return _reject(
            f"Task '{task_id}' has status '{task.status}'. Reviews require a completed, verified task.",
            suspicious_flags,
        )

    # Rule 10: Both reviewer and target must have participated in the task
    assignments = db.query(TaskAssignment).filter(TaskAssignment.task_id == task_id).all()
    participant_ids = {a.agent_id for a in assignments}
    if reviewer_agent_id not in participant_ids:
        suspicious_flags.append("non_participant_reviewer")
        return _reject(
            f"Reviewer '{reviewer.name}' did not participate in task '{task_id}'.",
            suspicious_flags,
        )
    if target_agent_id not in participant_ids:
        suspicious_flags.append("non_participant_target")
        return _reject(
            f"Target '{target.name}' did not participate in task '{task_id}'.",
            suspicious_flags,
        )

    # Rule 11: Duplicate review prevention (also enforced by DB UniqueConstraint)
    duplicate = (
        db.query(Review)
        .filter(
            Review.task_id == task_id,
            Review.reviewer_agent_id == reviewer_agent_id,
            Review.target_agent_id == target_agent_id,
            Review.status == "accepted",
        )
        .first()
    )
    if duplicate is not None:
        suspicious_flags.append("duplicate_review")
        return _reject(
            f"Duplicate review blocked: '{reviewer.name}' already reviewed '{target.name}' on task '{task_id}'.",
            suspicious_flags,
        )

    # Pattern detection: repeated reciprocal reviews (A->B and B->A)
    cutoff = utcnow() - timedelta(hours=24)
    reciprocal_count = (
        db.query(Review)
        .filter(
            Review.reviewer_agent_id == target_agent_id,
            Review.target_agent_id == reviewer_agent_id,
            Review.status == "accepted",
            Review.created_at >= cutoff,
        )
        .count()
    )
    if reciprocal_count >= 1:
        suspicious_flags.append("reciprocal_review_pattern")
    if reciprocal_count >= 2:
        db.add(
            SecurityIncident(
                id=f"inc-{uuid.uuid4().hex[:10]}",
                incident_type="collusion_flag",
                severity="medium",
                claimed_agent_id=reviewer.id,
                attributed_agent_id=reviewer.id,
                task_id=task_id,
                summary=f"Detected repeated reciprocal review loop between '{reviewer.name}' and '{target.name}'.",
                defense_action="Flagged review as suspicious and excluded from reputation score.",
                evidence={"reciprocal_count_24h": reciprocal_count, "task_id": task_id},
                is_simulated_attack=is_simulated_attack,
            )
        )
        return _reject(
            f"Suspicious reciprocal review burst detected between '{reviewer.name}' and '{target.name}' ({reciprocal_count} recent reciprocal reviews).",
            suspicious_flags,
        )

    review_id = f"rev-{uuid.uuid4().hex[:10]}"
    row = Review(
        id=review_id,
        task_id=task_id,
        reviewer_agent_id=reviewer_agent_id,
        target_agent_id=target_agent_id,
        rating=rating,
        comment=comment,
        status="accepted",
        rejection_reason=None,
        suspicious_flags=suspicious_flags,
        signature_verified=signature_verified,
        is_simulated_attack=is_simulated_attack,
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return {
            "review_id": review_id,
            "status": "rejected",
            "accepted": False,
            "error_code": "duplicate_review",
            "reason": "Duplicate review blocked by database uniqueness constraint.",
            "suspicious_flags": ["duplicate_review", "db_constraint"],
            "signature_verified": signature_verified,
        }

    rep_event = apply_reputation_update(
        db,
        target,
        event_type="peer_review",
        task_id=task_id,
        reason=f"Accepted verified peer review ({rating:.1f}/5) from {reviewer.name} on task {task_id}.",
        is_simulated_attack=is_simulated_attack,
    )
    append_audit_log(
        db,
        actor_type="agent",
        actor_id=reviewer.id,
        action="review_accepted",
        resource_type="review",
        resource_id=review_id,
        details={
            "task_id": task_id,
            "target_agent_id": target.id,
            "rating": rating,
            "suspicious_flags": suspicious_flags,
            "reputation_delta": rep_event.delta,
        },
    )
    return {
        "review_id": review_id,
        "status": "accepted",
        "accepted": True,
        "reason": "Review passed cryptographic signature, payload binding, permission, participation, owner-independence, and anti-duplicate checks.",
        "suspicious_flags": suspicious_flags,
        "signature_verified": signature_verified,
        "reputation_event": {
            "previous": rep_event.previous_score,
            "new": rep_event.new_score,
            "delta": rep_event.delta,
        },
    }
