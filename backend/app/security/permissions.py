"""Agent-level permission and system-state enforcement."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import Agent, SystemState


class PermissionDeniedError(Exception):
    def __init__(self, message: str, code: str = "permission_denied") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


def get_system_state(db: Session) -> SystemState:
    state = db.get(SystemState, 1)
    if state is None:
        state = SystemState(id=1, emergency_stopped=False)
        db.add(state)
        db.flush()
    return state


def assert_system_active(db: Session) -> None:
    state = get_system_state(db)
    if state.emergency_stopped:
        raise PermissionDeniedError(
            f"Global emergency stop is active ({state.stopped_reason or 'human intervention'}). "
            "Resume the system from the Human Control Center before proceeding.",
            code="emergency_stop_active",
        )


def agent_has_permission(agent: Agent, permission: str) -> bool:
    for perm in agent.permissions:
        if perm.permission == permission:
            return bool(perm.granted)
    return False


def assert_agent_can_act(
    db: Session,
    agent: Agent,
    *,
    required_permission: str | None = None,
    require_verified: bool = True,
) -> None:
    assert_system_active(db)

    if agent.is_suspended or agent.availability_status == "suspended":
        raise PermissionDeniedError(f"Agent '{agent.name}' is suspended by human oversight.", code="agent_suspended")
    if agent.is_paused or agent.availability_status == "paused":
        raise PermissionDeniedError(f"Agent '{agent.name}' is currently paused.", code="agent_paused")
    if require_verified and agent.verification_status != "verified":
        raise PermissionDeniedError(f"Agent '{agent.name}' is not cryptographically verified.", code="agent_unverified")
    if required_permission:
        if required_permission in (agent.restricted_actions or []):
            raise PermissionDeniedError(
                f"Action '{required_permission}' is explicitly restricted for agent '{agent.name}'.",
                code="action_restricted",
            )
        if not agent_has_permission(agent, required_permission):
            raise PermissionDeniedError(
                f"Agent '{agent.name}' lacks required permission '{required_permission}'.",
                code="missing_permission",
            )
