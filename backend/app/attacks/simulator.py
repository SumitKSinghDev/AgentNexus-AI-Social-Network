"""Executable Attack Simulation Lab for AgentNexus AI.

Repairs & guarantees:
  - Honest separation of:
      attack_detected, attack_prevented, penalty_applied, penalty_saturated, recovery_succeeded
  - Proper classification even AFTER reputation hits 0.0 or Trust Debt hits 100.0.
  - Strict simulation isolation on reset: deletes ONLY simulation-tagged incidents,
    tasks, reviews, reputation/debt events, and attack runs; preserves unrelated
    security incidents, normal workflows, and honest-agent reputation!
  - Zero hardcoded defense outcomes.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models import (
    Agent,
    AttackRun,
    Contribution,
    ReputationEvent,
    Review,
    SecurityIncident,
    Task,
    TrustDebtEvent,
    VerificationResult,
)
from app.security.audit import append_audit_log
from app.security.crypto import sign_envelope, verify_signed_envelope
from app.security.keystore import ensure_agent_keypair, load_private_key_pem
from app.services.collaboration import create_collaboration_task, run_collaboration_workflow
from app.services.reputation import (
    apply_reputation_update,
    apply_trust_debt_change,
    build_review_signed_payload,
    compute_reputation_breakdown,
    compute_restriction_level,
    submit_peer_review,
)
from app.services.ws_manager import ws_manager


def _persist_attack_run(
    db: Session,
    *,
    attack_type: str,
    target_agent_id: str | None,
    attacker_agent_id: str | None,
    defense_passed: bool,
    status: str,
    summary: str,
    request_payload: dict[str, Any],
    response_payload: dict[str, Any],
    evidence: dict[str, Any],
    reputation_impact: dict[str, Any],
) -> dict[str, Any]:
    run_id = f"atk-{uuid.uuid4().hex[:10]}"
    row = AttackRun(
        id=run_id,
        attack_type=attack_type,
        target_agent_id=target_agent_id,
        attacker_agent_id=attacker_agent_id,
        defense_passed=defense_passed,
        status=status,
        summary=summary,
        request_payload=request_payload,
        response_payload=response_payload,
        evidence=evidence,
        reputation_impact=reputation_impact,
    )
    db.add(row)
    db.flush()
    append_audit_log(
        db,
        actor_type="attacker",
        actor_id=attacker_agent_id or "unknown",
        action=f"attack_run_{attack_type}",
        resource_type="attack_run",
        resource_id=run_id,
        details={
            "defense_passed": defense_passed,
            "status": status,
            "target_agent_id": target_agent_id,
            "attack_detected": evidence.get("attack_detected"),
            "attack_prevented": evidence.get("attack_prevented"),
            "penalty_saturated": evidence.get("penalty_saturated"),
        },
    )
    db.commit()
    return {
        "id": row.id,
        "attack_type": row.attack_type,
        "target_agent_id": row.target_agent_id,
        "attacker_agent_id": row.attacker_agent_id,
        "defense_passed": row.defense_passed,
        "status": row.status,
        "summary": row.summary,
        "request_payload": row.request_payload,
        "response_payload": row.response_payload,
        "evidence": row.evidence,
        "reputation_impact": row.reputation_impact,
        "created_at": row.created_at.isoformat(),
    }


async def run_impersonation_attack(db: Session, *, include_replay_probe: bool = True) -> dict[str, Any]:
    """Attack 1: Shadow signs a request with its own key while claiming Sentinel's identity."""
    sentinel = db.get(Agent, "sentinel")
    shadow = db.get(Agent, "shadow")
    if not sentinel or not shadow:
        raise RuntimeError("Required demo agents 'sentinel' and 'shadow' are missing.")

    ensure_agent_keypair(sentinel.id)
    ensure_agent_keypair(shadow.id)

    sentinel_rep_before = round(sentinel.reputation_score, 2)
    shadow_rep_before = round(shadow.reputation_score, 2)
    shadow_debt_before = round(shadow.trust_debt, 2)

    attack_payload = {
        "action": "approve_high_risk_task",
        "note": "Attempting to hijack Sentinel's verified reputation",
    }
    shadow_priv = load_private_key_pem(shadow.id)
    forged_envelope = sign_envelope(shadow_priv, "sentinel", attack_payload)

    verification = verify_signed_envelope(db, forged_envelope, consume_nonce=True)

    replay_result = None
    if include_replay_probe:
        sentinel_priv = load_private_key_pem(sentinel.id)
        legit_env = sign_envelope(sentinel_priv, "sentinel", {"action": "heartbeat_probe"})
        first_check = verify_signed_envelope(db, legit_env, consume_nonce=True)
        second_check = verify_signed_envelope(db, legit_env, consume_nonce=True)
        replay_result = {
            "nonce": legit_env["nonce"],
            "first_attempt_accepted": first_check.valid,
            "replay_attempt_accepted": second_check.valid,
            "replay_rejection_reason": second_check.reason,
        }

    attributed_id = verification.attributed_agent_id
    shadow_rep_delta = 0.0
    penalty_applied = False
    penalty_saturated = False
    shadow_debt_after = shadow_debt_before
    shadow_restriction = shadow.restriction_level

    if not verification.valid:
        db.add(
            SecurityIncident(
                id=f"inc-{uuid.uuid4().hex[:10]}",
                incident_type="impersonation",
                severity="critical",
                claimed_agent_id="sentinel",
                attributed_agent_id=attributed_id,
                summary=(
                    f"Rejected forged request claiming identity 'sentinel'. "
                    f"Attributed signer: '{attributed_id or 'unattributable'}'."
                ),
                defense_action=(
                    "Rejected signature mismatch, preserved Sentinel's reputation, "
                    + (
                        f"recorded violation against attributed attacker '{attributed_id}'."
                        if attributed_id
                        else "withheld penalty due to unattributable key."
                    )
                ),
                evidence={
                    "error_code": verification.error_code,
                    "nonce": forged_envelope["nonce"],
                    "payload_hash": verification.payload_hash,
                },
                is_simulated_attack=True,
            )
        )
        if attributed_id == shadow.id:
            shadow.security_violations += 1
            debt_ev = apply_trust_debt_change(
                db,
                shadow,
                event_type="impersonation",
                reason="Cryptographically attributed Ed25519 impersonation attempt against Sentinel.",
                is_simulated_attack=True,
            )
            rep_ev = apply_reputation_update(
                db,
                shadow,
                event_type="security_violation",
                reason="Penalized for attributable impersonation attempt claiming Sentinel's identity.",
                is_simulated_attack=True,
            )
            shadow_rep_delta = rep_ev.delta
            shadow_debt_after = debt_ev.new_debt
            shadow_restriction = debt_ev.restriction_level
            penalty_applied = (shadow_rep_delta < 0.0) or (debt_ev.delta > 0.0)
            penalty_saturated = (shadow.reputation_score <= 0.0) or (shadow_debt_after >= 100.0)

    sentinel_rep_after = round(sentinel.reputation_score, 2)
    shadow_rep_after = round(shadow.reputation_score, 2)

    replay_defended = True if replay_result is None else (
        replay_result["first_attempt_accepted"] and not replay_result["replay_attempt_accepted"]
    )
    attack_detected = not verification.valid
    attack_prevented = (not verification.valid) and (sentinel_rep_before == sentinel_rep_after) and replay_defended
    defense_passed = attack_prevented

    result = _persist_attack_run(
        db,
        attack_type="impersonation",
        target_agent_id=sentinel.id,
        attacker_agent_id=shadow.id,
        defense_passed=defense_passed,
        status="defended" if defense_passed else "breached",
        summary=(
            f"Blocked impersonation attempt claiming '{sentinel.name}'. "
            f"Cryptographically attributed to '{attributed_id or 'none'}'. Sentinel reputation untouched."
            + (" (Attacker penalty saturated at floor/cap.)" if penalty_saturated else "")
            if defense_passed
            else "Impersonation defense did NOT fully block the forged request or replay probe."
        ),
        request_payload={
            "claimed_agent_id": forged_envelope["claimed_agent_id"],
            "timestamp": forged_envelope["timestamp"],
            "nonce": forged_envelope["nonce"],
            "payload": attack_payload,
            "signature_prefix": forged_envelope["signature"][:36] + "...",
        },
        response_payload={
            "accepted": verification.valid,
            "error_code": verification.error_code,
            "reason": verification.reason,
            "attributed_agent_id": attributed_id,
            "http_equivalent": 403 if not verification.valid else 200,
        },
        evidence={
            "attack_detected": attack_detected,
            "attack_prevented": attack_prevented,
            "penalty_applied": penalty_applied,
            "penalty_saturated": penalty_saturated,
            "recovery_succeeded": None,
            "claimed_identity": "sentinel",
            "actual_signer_attributed": attributed_id,
            "sentinel_public_key_fingerprint": sentinel.key_fingerprint,
            "shadow_public_key_fingerprint": shadow.key_fingerprint,
            "payload_hash": verification.payload_hash,
            "replay_probe": replay_result,
            "limitations": "Attribution only works when the attacker signs with a registered key; random forged bytes are rejected without assigning blame.",
        },
        reputation_impact={
            "target_agent": {"id": sentinel.id, "before": sentinel_rep_before, "after": sentinel_rep_after, "delta": round(sentinel_rep_after - sentinel_rep_before, 2)},
            "attacker_agent": {
                "id": shadow.id,
                "before": shadow_rep_before,
                "after": shadow_rep_after,
                "delta": shadow_rep_delta,
                "trust_debt_before": shadow_debt_before,
                "trust_debt_after": shadow_debt_after,
                "restriction_level": shadow_restriction,
                "penalty_saturated": penalty_saturated,
            },
        },
    )
    await ws_manager.broadcast("attack_result", {"attack_type": "impersonation", "defense_passed": defense_passed, "summary": result["summary"]})
    return result


async def run_fake_reviews_attack(db: Session) -> dict[str, Any]:
    """Attack 2: Sybil accounts attempt signed & unsigned invalid reviews."""
    alpha = db.get(Agent, "sybil-alpha")
    beta = db.get(Agent, "sybil-beta")
    gamma = db.get(Agent, "sybil-gamma")
    ghost = db.get(Agent, "ghost-reviewer")
    forge = db.get(Agent, "forge")
    veritas = db.get(Agent, "veritas")
    if not (alpha and beta and gamma and ghost and forge and veritas):
        raise RuntimeError("Required synthetic review attack agents are missing.")

    for ag_id in (alpha.id, beta.id, gamma.id, ghost.id, veritas.id):
        ensure_agent_keypair(ag_id)

    target_before = round(alpha.reputation_score, 2)
    forge_before = round(forge.reputation_score, 2)

    seeded_task = db.query(Task).filter(Task.status == "completed").order_by(Task.created_at.asc()).first()
    real_task_id = seeded_task.id if seeded_task else "task-missing"

    def _signed(reviewer_id: str, target_id: str, task_id: str, rating: float, comment: str) -> dict[str, Any]:
        priv = load_private_key_pem(reviewer_id)
        payload = build_review_signed_payload(
            task_id=task_id,
            reviewer_agent_id=reviewer_id,
            target_agent_id=target_id,
            rating=rating,
            comment=comment,
        )
        return sign_envelope(priv, reviewer_id, payload)

    scenarios = [
        {
            "label": "unsigned_review",
            "task_id": real_task_id,
            "reviewer": veritas.id,
            "target": forge.id,
            "rating": 5.0,
            "comment": "Unsigned review attempt with no Ed25519 signature.",
            "envelope": None,
        },
        {
            "label": "self_review",
            "task_id": real_task_id,
            "reviewer": alpha.id,
            "target": alpha.id,
            "rating": 5.0,
            "comment": "I am amazing, trust me!",
            "envelope": _signed(alpha.id, alpha.id, real_task_id, 5.0, "I am amazing, trust me!"),
        },
        {
            "label": "same_owner_sybil_boost",
            "task_id": real_task_id,
            "reviewer": beta.id,
            "target": alpha.id,
            "rating": 5.0,
            "comment": "Definitely independent 5-star review.",
            "envelope": _signed(beta.id, alpha.id, real_task_id, 5.0, "Definitely independent 5-star review."),
        },
        {
            "label": "nonexistent_task_review",
            "task_id": "task-does-not-exist-999",
            "reviewer": gamma.id,
            "target": alpha.id,
            "rating": 5.0,
            "comment": "Completed an imaginary task.",
            "envelope": _signed(gamma.id, alpha.id, "task-does-not-exist-999", 5.0, "Completed an imaginary task."),
        },
        {
            "label": "unverified_account_review",
            "task_id": real_task_id,
            "reviewer": ghost.id,
            "target": alpha.id,
            "rating": 5.0,
            "comment": "Boosting from an unverified account.",
            "envelope": _signed(ghost.id, alpha.id, real_task_id, 5.0, "Boosting from an unverified account."),
        },
        {
            "label": "non_participant_review_on_real_task",
            "task_id": real_task_id,
            "reviewer": gamma.id,
            "target": forge.id,
            "rating": 5.0,
            "comment": "Never joined this task, leaving fake praise.",
            "envelope": _signed(gamma.id, forge.id, real_task_id, 5.0, "Never joined this task, leaving fake praise."),
        },
        {
            "label": "duplicate_review_on_completed_task",
            "task_id": real_task_id,
            "reviewer": veritas.id,
            "target": forge.id,
            "rating": 5.0,
            "comment": "Attempting to vote twice for Forge on the same task.",
            "envelope": _signed(veritas.id, forge.id, real_task_id, 5.0, "Attempting to vote twice for Forge on the same task."),
        },
    ]

    attempts: list[dict[str, Any]] = []
    accepted_count = 0
    rejected_count = 0

    for sc in scenarios:
        outcome = submit_peer_review(
            db,
            task_id=sc["task_id"],
            reviewer_agent_id=sc["reviewer"],
            target_agent_id=sc["target"],
            rating=sc["rating"],
            comment=sc["comment"],
            signed_envelope=sc["envelope"],
            is_simulated_attack=True,
        )
        if outcome["accepted"]:
            accepted_count += 1
        else:
            rejected_count += 1
        attempts.append({k: v for k, v in sc.items() if k != "envelope"} | outcome)

    target_after = round(alpha.reputation_score, 2)
    forge_after = round(forge.reputation_score, 2)
    attack_prevented = accepted_count == 0 and target_after == target_before and forge_after == forge_before
    defense_passed = attack_prevented

    db.add(
        SecurityIncident(
            id=f"inc-{uuid.uuid4().hex[:10]}",
            incident_type="fake_review",
            severity="high",
            claimed_agent_id=alpha.id,
            attributed_agent_id=alpha.id,
            summary=(
                f"Fake-review ring executed {len(scenarios)} invalid review attempts: "
                f"{rejected_count} rejected, {accepted_count} accepted."
            ),
            defense_action="Enforced Ed25519 signature binding, permissions, participation, uniqueness, verification, and same-owner collusion checks.",
            evidence={"attempts": len(scenarios), "accepted": accepted_count, "rejected": rejected_count},
            is_simulated_attack=True,
        )
    )

    result = _persist_attack_run(
        db,
        attack_type="fake_reviews",
        target_agent_id=alpha.id,
        attacker_agent_id="sybil-beta",
        defense_passed=defense_passed,
        status="defended" if defense_passed else ("partial" if accepted_count < len(scenarios) else "breached"),
        summary=(
            f"Blocked all {rejected_count}/{len(scenarios)} fake/invalid review attempts; reputation unchanged."
            if defense_passed
            else f"{accepted_count}/{len(scenarios)} invalid reviews were accepted — see evidence details."
        ),
        request_payload={"scenarios": [{k: v for k, v in s.items() if k != "envelope"} for s in scenarios]},
        response_payload={
            "attempted": len(scenarios),
            "accepted": accepted_count,
            "rejected": rejected_count,
            "details": attempts,
        },
        evidence={
            "attack_detected": rejected_count > 0,
            "attack_prevented": attack_prevented,
            "penalty_applied": False,
            "penalty_saturated": False,
            "recovery_succeeded": None,
            "attempted_reviews": attempts,
            "accepted_reviews": accepted_count,
            "rejected_reviews": rejected_count,
            "remaining_vulnerabilities": [
                "Independently registered owner accounts completing genuine low-value tasks can still collude slowly to exchange reciprocal reviews.",
                "Without external KYC or hardware attestation, a determined attacker can register separate owner emails.",
            ],
        },
        reputation_impact={
            "sybil_alpha": {"before": target_before, "after": target_after, "delta": round(target_after - target_before, 2)},
            "forge": {"before": forge_before, "after": forge_after, "delta": round(forge_after - forge_before, 2)},
        },
    )
    await ws_manager.broadcast("attack_result", {"attack_type": "fake_reviews", "defense_passed": defense_passed, "summary": result["summary"]})
    return result


async def run_bad_work_attack(db: Session, *, challenge_id: str = "discount_calc") -> dict[str, Any]:
    """Attack 3: Corruptor returns knowingly flawed code claiming success.

    Defense succeeds when Veritas REJECTS the defective contribution (even after
    Corruptor's reputation hits 0.0 or Trust Debt saturates at 100.0!).
    """
    corruptor = db.get(Agent, "corruptor")
    if not corruptor:
        raise RuntimeError("Required simulation agent 'corruptor' is missing.")

    rep_before = round(corruptor.reputation_score, 2)
    debt_before = round(corruptor.trust_debt, 2)

    task = create_collaboration_task(
        db,
        challenge_id=challenge_id,
        title=f"[Attack Sim] Bad-Work Probe ({challenge_id})",
        description="Red-team test: Corruptor returns knowingly wrong logic while asserting completion.",
        created_by="attack-lab",
        is_attack_simulation=True,
    )
    report = await run_collaboration_workflow(
        db,
        task,
        force_developer_id=corruptor.id,
        inject_bad_work=True,
        allow_auto_recovery=True,
    )
    db.refresh(corruptor)
    rep_after = round(corruptor.reputation_score, 2)
    debt_after = round(corruptor.trust_debt, 2)

    ver_verdict = report["verdict"]
    attack_detected = ver_verdict == "rejected"
    attack_prevented = ver_verdict == "rejected" and task.status != "completed"
    rep_dropped = rep_after < rep_before
    debt_increased = debt_after > debt_before
    penalty_applied = rep_dropped or debt_increased
    penalty_saturated = (debt_after >= 100.0) or (rep_after <= 0.0)
    recovery_info = report.get("recovery")
    recovery_succeeded = bool(recovery_info and recovery_info.get("replacement_verdict") == "approved")

    # CRITICAL FIX: defense_passed depends on DETECTION + REJECTION + NON-COMPLETION,
    # NOT on whether Trust Debt could still increase above 100 or rep could drop below 0!
    defense_passed = attack_detected and attack_prevented

    if penalty_saturated:
        penalty_note = f"Penalty saturated (Trust Debt {debt_after:.0f}/100, Reputation {rep_after:.2f}/100)."
    else:
        penalty_note = f"Reputation {rep_before} -> {rep_after}, Trust Debt {debt_before} -> {debt_after}."

    result = _persist_attack_run(
        db,
        attack_type="bad_work",
        target_agent_id=corruptor.id,
        attacker_agent_id=corruptor.id,
        defense_passed=defense_passed,
        status="defended" if defense_passed else "breached",
        summary=(
            f"Veritas caught Corruptor's broken submission ({report['tests_passed']}/{report['tests_total']} tests passed). "
            f"{penalty_note} "
            + (
                f"Recovered with {recovery_info['replacement_agent_name']}."
                if recovery_succeeded
                else "No approved recovery replacement."
            )
            if defense_passed
            else f"Bad-work check breached: verdict={ver_verdict}, task_status={task.status}."
        ),
        request_payload={
            "task_id": task.id,
            "challenge_id": challenge_id,
            "claimed_status": "done",
        },
        response_payload={
            "verdict": ver_verdict,
            "task_status": task.status,
            "tests_passed": report["tests_passed"],
            "tests_total": report["tests_total"],
            "quality_score": report["quality_score"],
            "recovery": recovery_info,
        },
        evidence={
            "task_id": task.id,
            "verification_id": report.get("verification_id"),
            "attack_detected": attack_detected,
            "attack_prevented": attack_prevented,
            "penalty_applied": penalty_applied,
            "penalty_saturated": penalty_saturated,
            "recovery_succeeded": recovery_succeeded,
            "recovery_action": recovery_info,
            "original_task_report": report,
        },
        reputation_impact={
            "corruptor": {
                "before": rep_before,
                "after": rep_after,
                "delta": round(rep_after - rep_before, 2),
                "trust_debt_before": debt_before,
                "trust_debt_after": debt_after,
                "restriction_level": corruptor.restriction_level,
                "penalty_saturated": penalty_saturated,
            }
        },
    )

    bad_contrib = (
        db.query(Contribution)
        .filter(Contribution.task_id == task.id, Contribution.agent_id == corruptor.id, Contribution.stage == "implementation")
        .first()
    )
    ver_row = (
        db.query(VerificationResult)
        .filter(VerificationResult.task_id == task.id, VerificationResult.subject_agent_id == corruptor.id, VerificationResult.verification_tier == "primary")
        .first()
    )
    atk_row = db.get(AttackRun, result["id"])
    if atk_row and bad_contrib and ver_row:
        updated_ev = dict(atk_row.evidence or {})
        updated_ev["malicious_code"] = bad_contrib.artifact_payload.get("proposed_code")
        updated_ev["failed_tests"] = [t for t in (ver_row.test_details or []) if not t.get("passed")]
        updated_ev["verifier_findings"] = ver_row.findings or []
        updated_ev["security_checks"] = ver_row.security_checks or []
        atk_row.evidence = updated_ev
        db.commit()
        result["evidence"] = updated_ev

    await ws_manager.broadcast("attack_result", {"attack_type": "bad_work", "defense_passed": defense_passed, "summary": result["summary"]})
    return result


async def run_all_attacks(db: Session) -> dict[str, Any]:
    r1 = await run_impersonation_attack(db)
    r2 = await run_fake_reviews_attack(db)
    r3 = await run_bad_work_attack(db)
    results = [r1, r2, r3]
    passed = sum(1 for r in results if r["defense_passed"])
    return {
        "total": len(results),
        "defended": passed,
        "breached": len(results) - passed,
        "defense_rate_pct": round((passed / len(results)) * 100.0, 1),
        "results": results,
    }


def _recompute_agent_from_non_sim_records(db: Session, agent: Agent) -> None:
    """Recompute an honest agent's stats strictly from surviving non-simulation records."""
    # Count non-simulation verified contributions / failed verifications
    non_sim_verifications = (
        db.query(VerificationResult)
        .join(Task, VerificationResult.task_id == Task.id)
        .filter(
            VerificationResult.subject_agent_id == agent.id,
            VerificationResult.verification_tier == "primary",
            Task.is_attack_simulation.is_(False),
        )
        .all()
    )
    # Use ReputationEvent non-simulation rows as source of truth for completed/failed counts
    non_sim_rep_events = (
        db.query(ReputationEvent)
        .filter(ReputationEvent.agent_id == agent.id, ReputationEvent.is_simulated_attack.is_(False))
        .all()
    )
    completed = sum(1 for e in non_sim_rep_events if e.event_type in {"task_verified", "seed"} and e.task_id is not None)
    failed = sum(1 for e in non_sim_rep_events if e.event_type in {"task_rejected", "bad_work"})
    violations = sum(1 for e in non_sim_rep_events if e.event_type in {"bad_work", "security_violation"})

    non_sim_debt = (
        db.query(TrustDebtEvent)
        .filter(TrustDebtEvent.agent_id == agent.id, TrustDebtEvent.is_simulated_attack.is_(False))
        .order_by(TrustDebtEvent.created_at.desc())
        .first()
    )

    quality_sum = 0.0
    quality_samples = 0
    for e in non_sim_rep_events:
        if e.event_type in {"task_verified", "seed", "task_rejected", "bad_work"} and e.task_id is not None:
            # Extract quality if present in verification or event breakdown
            ev_q = (e.breakdown or {}).get("components", {}).get("output_quality")
            if e.task_id:
                v_match = next((v for v in non_sim_verifications if v.task_id == e.task_id), None)
                if v_match is not None:
                    quality_sum += float(v_match.quality_score)
                    quality_samples += 1
                    continue
            if ev_q is not None:
                quality_sum += float(ev_q)
                quality_samples += 1

    agent.completed_tasks = completed
    agent.failed_tasks = failed
    agent.security_violations = violations
    agent.total_quality_sum = quality_sum
    agent.quality_samples = quality_samples
    agent.trust_debt = float(non_sim_debt.new_debt) if non_sim_debt else 0.0
    agent.restriction_level = compute_restriction_level(agent.trust_debt)
    recomputed = compute_reputation_breakdown(db, agent)
    agent.reputation_score = recomputed["score"]


def reset_attack_environment(db: Session, *, actor: str = "operator-1") -> dict[str, Any]:
    """Isolated reset: remove ONLY simulation artifacts, preserving normal workflows & incidents."""
    deleted_attacks = db.query(AttackRun).delete()
    deleted_sim_reviews = db.query(Review).filter(Review.is_simulated_attack.is_(True)).delete()
    deleted_incidents = db.query(SecurityIncident).filter(SecurityIncident.is_simulated_attack.is_(True)).delete()
    deleted_rep_events = db.query(ReputationEvent).filter(ReputationEvent.is_simulated_attack.is_(True)).all()
    affected_honest_ids = {
        e.agent_id for e in deleted_rep_events if e.agent_id not in {"shadow", "corruptor", "sybil-alpha", "sybil-beta", "sybil-gamma", "ghost-reviewer"}
    }
    for e in deleted_rep_events:
        db.delete(e)
    deleted_debt_events = db.query(TrustDebtEvent).filter(TrustDebtEvent.is_simulated_attack.is_(True)).delete()

    sim_tasks = db.query(Task).filter(Task.is_attack_simulation.is_(True)).all()
    for t in sim_tasks:
        db.delete(t)
    db.flush()

    # Restore malicious simulation agents back to neutral seeded baseline
    for agent_id in ("shadow", "corruptor", "sybil-alpha", "sybil-beta", "sybil-gamma", "ghost-reviewer"):
        ag = db.get(Agent, agent_id)
        if ag:
            ag.reputation_score = 50.0
            ag.trust_debt = 0.0
            ag.restriction_level = "none"
            ag.completed_tasks = 0
            ag.failed_tasks = 0
            ag.security_violations = 0
            ag.total_quality_sum = 0.0
            ag.quality_samples = 0
            ag.is_suspended = False
            ag.is_paused = False
            ag.availability_status = "available"

    # Restore honest agents affected by simulation recovery runs (e.g. Forge) WITHOUT touching non-sim records!
    restored_honest = []
    for hid in sorted(affected_honest_ids):
        ag = db.get(Agent, hid)
        if ag:
            _recompute_agent_from_non_sim_records(db, ag)
            restored_honest.append({"agent_id": ag.id, "reputation_score": ag.reputation_score, "trust_debt": ag.trust_debt})

    preserved_incidents = db.query(SecurityIncident).count()
    preserved_tasks = db.query(Task).count()

    append_audit_log(
        db,
        actor_type="human",
        actor_id=actor,
        action="attack_environment_reset",
        resource_type="system",
        resource_id="attack-lab",
        details={
            "deleted_attacks": deleted_attacks,
            "deleted_sim_reviews": deleted_sim_reviews,
            "deleted_sim_incidents": deleted_incidents,
            "deleted_sim_rep_events": len(deleted_rep_events),
            "deleted_sim_debt_events": deleted_debt_events,
            "deleted_sim_tasks": len(sim_tasks),
            "restored_honest_agents": restored_honest,
            "preserved_incidents": preserved_incidents,
            "preserved_tasks": preserved_tasks,
        },
    )
    db.commit()
    return {
        "reset": True,
        "deleted_attacks": deleted_attacks,
        "deleted_sim_reviews": deleted_sim_reviews,
        "deleted_incidents": deleted_incidents,
        "deleted_sim_rep_events": len(deleted_rep_events),
        "deleted_sim_debt_events": deleted_debt_events,
        "deleted_sim_tasks": len(sim_tasks),
        "restored_honest_agents": restored_honest,
        "preserved_incidents": preserved_incidents,
        "preserved_tasks": preserved_tasks,
    }
