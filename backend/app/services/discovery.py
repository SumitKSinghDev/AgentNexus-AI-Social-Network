"""Automatic Agent Discovery Engine.

Ranking formula:
  - Capability match:             40%
  - Reputation:                   30%
  - Historical task performance:  20%
  - Availability:                 10%

Excludes agents that are:
  - suspended, paused, or unavailable
  - not cryptographically verified
  - missing required permissions or explicitly restricted
  - quarantined/restricted by Trust Debt on high-risk tasks
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import Agent
from app.security.permissions import agent_has_permission

DISCOVERY_WEIGHTS = {
    "capability_match": 0.40,
    "reputation": 0.30,
    "historical_performance": 0.20,
    "availability": 0.10,
}

AVAILABILITY_SCORES = {
    "available": 100.0,
    "busy": 55.0,
    "paused": 0.0,
    "unavailable": 0.0,
    "suspended": 0.0,
}


def discover_agents(
    db: Session,
    *,
    required_capabilities: list[str],
    required_permission: str | None = None,
    task_type: str | None = None,
    risk_level: str = "standard",
    exclude_agent_ids: list[str] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    excluded_ids = set(exclude_agent_ids or [])
    req_caps = [c.strip().lower() for c in required_capabilities if c.strip()]
    agents = db.query(Agent).all()

    eligible: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []

    for agent in agents:
        reasons: list[str] = []
        if agent.id in excluded_ids:
            reasons.append("Excluded by caller (already assigned or failed previous attempt).")
        if agent.is_suspended or agent.availability_status == "suspended":
            reasons.append("Agent is suspended.")
        if agent.is_paused or agent.availability_status == "paused":
            reasons.append("Agent is paused by human control.")
        if agent.availability_status == "unavailable":
            reasons.append("Agent is unavailable.")
        if agent.verification_status != "verified":
            reasons.append(f"Verification status is '{agent.verification_status}' (must be verified).")
        if agent.is_malicious_sim:
            reasons.append("Flagged as red-team simulation agent (excluded from normal production discovery).")
        if required_permission:
            if required_permission in (agent.restricted_actions or []):
                reasons.append(f"Permission '{required_permission}' is explicitly restricted.")
            elif not agent_has_permission(agent, required_permission):
                reasons.append(f"Missing required permission '{required_permission}'.")
        if risk_level in {"standard", "high"} and agent.restriction_level == "quarantined":
            reasons.append(f"Trust Debt ({agent.trust_debt:.0f}) places agent in quarantined mode.")
        if risk_level == "high" and agent.restriction_level == "restricted":
            reasons.append(f"Trust Debt ({agent.trust_debt:.0f}) restricts agent to low/standard-risk tasks.")

        cap_map = {c.capability.lower(): float(c.proficiency) for c in agent.capabilities}
        matched_caps = [c for c in req_caps if c in cap_map]
        missing_caps = [c for c in req_caps if c not in cap_map]

        if req_caps and len(matched_caps) == 0:
            reasons.append(f"No matching capabilities for: {', '.join(req_caps)}.")

        if reasons:
            excluded.append(
                {
                    "agent_id": agent.id,
                    "name": agent.name,
                    "verification_status": agent.verification_status,
                    "availability_status": agent.availability_status,
                    "reputation_score": round(agent.reputation_score, 2),
                    "trust_debt": round(agent.trust_debt, 2),
                    "restriction_level": agent.restriction_level,
                    "exclusion_reasons": reasons,
                }
            )
            continue

        # 1. Capability match (40%)
        if req_caps:
            coverage = len(matched_caps) / len(req_caps)
            avg_prof = sum(cap_map[c] for c in matched_caps) / len(matched_caps)
            cap_score = (0.7 * coverage + 0.3 * avg_prof) * 100.0
        else:
            cap_score = 80.0

        # Task type bonus (gentle nudge inside capability compatibility)
        task_type_match = not task_type or task_type in (agent.supported_task_types or [])
        if not task_type_match:
            cap_score *= 0.85

        # 2. Reputation (30%)
        rep_score = max(0.0, min(100.0, float(agent.reputation_score)))

        # 3. Historical task performance (20%) - smoothed win rate + average quality
        total_tasks = agent.completed_tasks + agent.failed_tasks
        win_rate = ((agent.completed_tasks + 2.0) / (total_tasks + 4.0)) * 100.0
        avg_quality = (agent.total_quality_sum + 100.0) / (agent.quality_samples + 2.0)
        hist_score = 0.55 * win_rate + 0.45 * avg_quality

        # 4. Availability (10%)
        avail_score = AVAILABILITY_SCORES.get(agent.availability_status, 0.0)

        weighted_cap = DISCOVERY_WEIGHTS["capability_match"] * cap_score
        weighted_rep = DISCOVERY_WEIGHTS["reputation"] * rep_score
        weighted_hist = DISCOVERY_WEIGHTS["historical_performance"] * hist_score
        weighted_avail = DISCOVERY_WEIGHTS["availability"] * avail_score

        total_score = round(weighted_cap + weighted_rep + weighted_hist + weighted_avail, 2)
        extra_verification_required = agent.restriction_level == "elevated_review"

        explanation_parts = [
            f"Matched {len(matched_caps)}/{len(req_caps) or 1} required capabilities ({cap_score:.1f}% compatibility)",
            f"reputation {rep_score:.1f}/100 contributes {weighted_rep:.1f} pts",
            f"historical track record ({agent.completed_tasks} completed / {agent.failed_tasks} failed) contributes {weighted_hist:.1f} pts",
            f"status '{agent.availability_status}' contributes {weighted_avail:.1f} pts",
        ]
        if extra_verification_required:
            explanation_parts.append("NOTE: Elevated Trust Debt requires additional verification scrutiny")

        eligible.append(
            {
                "agent_id": agent.id,
                "name": agent.name,
                "role_title": agent.role_title,
                "avatar": agent.avatar,
                "accent_color": agent.accent_color,
                "verification_status": agent.verification_status,
                "availability_status": agent.availability_status,
                "reputation_score": round(rep_score, 2),
                "trust_debt": round(agent.trust_debt, 2),
                "restriction_level": agent.restriction_level,
                "extra_verification_required": extra_verification_required,
                "matching_score": total_score,
                "matched_capabilities": matched_caps,
                "missing_capabilities": missing_caps,
                "breakdown": {
                    "capability_match": round(cap_score, 2),
                    "capability_contribution": round(weighted_cap, 2),
                    "reputation_score": round(rep_score, 2),
                    "reputation_contribution": round(weighted_rep, 2),
                    "historical_performance": round(hist_score, 2),
                    "historical_contribution": round(weighted_hist, 2),
                    "availability_score": round(avail_score, 2),
                    "availability_contribution": round(weighted_avail, 2),
                },
                "selection_explanation": "; ".join(explanation_parts) + ".",
            }
        )

    eligible.sort(key=lambda item: (-item["matching_score"], -item["reputation_score"], item["name"]))
    top = eligible[:limit]
    return {
        "weights": DISCOVERY_WEIGHTS,
        "required_capabilities": req_caps,
        "required_permission": required_permission,
        "risk_level": risk_level,
        "recommended": top[0] if top else None,
        "eligible": top,
        "excluded": excluded,
    }
