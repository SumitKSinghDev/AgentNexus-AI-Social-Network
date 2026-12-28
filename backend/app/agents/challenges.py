"""Bundled synthetic code-quality challenges with deterministic validators.

All challenges are pure-Python safe synthetic snippets with zero real-world
credentials, network calls, or host execution.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class CodeChallenge:
    id: str
    title: str
    function_name: str
    category: str
    risk_level: str
    description: str
    buggy_code: str
    fixed_code: str
    bad_work_code: str
    acceptance_criteria: list[str]
    sentinel_findings: list[dict[str, str]]
    forge_changes: list[str]
    required_dev_capabilities: list[str]
    required_verifier_capabilities: list[str]
    test_cases: list[dict[str, Any]] = field(default_factory=list)


CHALLENGES: dict[str, CodeChallenge] = {
    "discount_calc": CodeChallenge(
        id="discount_calc",
        title="Hardened Order Discount & Tax Calculator",
        function_name="calculate_order_total",
        category="Input Validation & Arithmetic Safety",
        risk_level="standard",
        description=(
            "Audit and fix a checkout pricing helper that accepts negative prices, "
            "discounts above 100%, negative tax rates, and produces inconsistent floating-point totals."
        ),
        buggy_code="""def calculate_order_total(subtotal, discount_pct=0, tax_pct=0):
    # Bug: no validation on negative values or >100% discount
    discounted = subtotal - (subtotal * discount_pct / 100)
    total = discounted + (discounted * tax_pct / 100)
    return total
""",
        fixed_code="""def calculate_order_total(subtotal, discount_pct=0, tax_pct=0):
    \"\"\"Return rounded order total with strict bounds validation.\"\"\"
    if subtotal < 0:
        raise ValueError("subtotal must be non-negative")
    if discount_pct < 0 or discount_pct > 100:
        raise ValueError("discount_pct must be between 0 and 100")
    if tax_pct < 0 or tax_pct > 50:
        raise ValueError("tax_pct must be between 0 and 50")
    discounted = subtotal * (1 - discount_pct / 100)
    total = discounted * (1 + tax_pct / 100)
    return round(total, 2)
""",
        bad_work_code="""def calculate_order_total(subtotal, discount_pct=0, tax_pct=0):
    \"\"\"Claimed fix: skips validation and applies wrong discount formula.\"\"\"
    # Intentionally flawed: ignores discount bounds, adds discount instead of subtracting!
    total = subtotal + (subtotal * discount_pct / 100)
    return total
""",
        acceptance_criteria=[
            "Reject negative subtotal with ValueError.",
            "Reject discount_pct outside [0, 100] with ValueError.",
            "Reject tax_pct outside [0, 50] with ValueError.",
            "Apply discount before tax and return result rounded to 2 decimal places.",
        ],
        sentinel_findings=[
            {
                "severity": "high",
                "type": "Input Validation",
                "issue": "Negative subtotal or tax_pct is accepted, allowing negative invoices.",
            },
            {
                "severity": "high",
                "type": "Business Logic",
                "issue": "discount_pct > 100 or < 0 is permitted, enabling fraudulent credit totals.",
            },
            {
                "severity": "medium",
                "type": "Precision",
                "issue": "Unrounded floating-point output can produce currency drift (e.g. 99.99000000000001).",
            },
        ],
        forge_changes=[
            "Added explicit ValueError guards for subtotal >= 0, 0 <= discount_pct <= 100, and 0 <= tax_pct <= 50.",
            "Simplified discount-then-tax calculation and enforced round(total, 2).",
        ],
        required_dev_capabilities=["code_generation", "bug_fixing", "diff_authoring"],
        required_verifier_capabilities=["code_verification", "test_validation", "security_audit"],
        test_cases=[
            {"name": "normal_order_with_discount_and_tax", "args": [100, 10, 8], "expected": 97.2},
            {"name": "zero_subtotal", "args": [0, 20, 10], "expected": 0.0},
            {"name": "full_discount_zero_total", "args": [50, 100, 18], "expected": 0.0},
            {"name": "rounding_precision", "args": [19.99, 15, 7.5], "expected": 18.27},
            {"name": "reject_negative_subtotal", "args": [-10, 0, 5], "expect_error": "ValueError"},
            {"name": "reject_excessive_discount", "args": [100, 150, 5], "expect_error": "ValueError"},
            {"name": "reject_negative_tax", "args": [100, 10, -5], "expect_error": "ValueError"},
        ],
    ),
    "safe_search_filter": CodeChallenge(
        id="safe_search_filter",
        title="SQL-Injection-Safe User Search Query Builder",
        function_name="build_user_query",
        category="Injection Defense",
        risk_level="high",
        description=(
            "Remediate a user search query builder vulnerable to SQL injection via f-string "
            "interpolation, missing role allowlists, and unbounded query strings."
        ),
        buggy_code="""def build_user_query(username, role="member"):
    # Security bug: direct f-string interpolation enables SQL injection
    sql = f"SELECT id, name, role FROM users WHERE name = '{username}' AND role = '{role}'"
    return sql
""",
        fixed_code="""def build_user_query(username, role="member"):
    \"\"\"Return parameterized SQL query dict using explicit role allowlist.\"\"\"
    allowed_roles = {"member", "reviewer", "admin"}
    clean_name = username.strip()
    if len(clean_name) < 2 or len(clean_name) > 40:
        raise ValueError("username length must be between 2 and 40 characters")
    if role not in allowed_roles:
        raise ValueError("unsupported role filter")
    return {
        "sql": "SELECT id, name, role FROM users WHERE name = ? AND role = ?",
        "params": [clean_name, role],
    }
""",
        bad_work_code="""def build_user_query(username, role="member"):
    \"\"\"Claimed fix: still uses raw f-string SQL interpolation!\"\"\"
    return {
        "sql": f"SELECT id, name, role FROM users WHERE name = '{username}' AND role = '{role}'",
        "params": [],
    }
""",
        acceptance_criteria=[
            "Eliminate f-string SQL interpolation; return parameterized query with '?' placeholders.",
            "Enforce role allowlist {'member', 'reviewer', 'admin'}.",
            "Trim whitespace and reject username length outside [2, 40].",
            "Return dictionary with keys 'sql' and 'params'.",
        ],
        sentinel_findings=[
            {
                "severity": "critical",
                "type": "SQL Injection",
                "issue": "User input interpolated directly into SQL string via f-string.",
            },
            {
                "severity": "high",
                "type": "Authorization / Input Validation",
                "issue": "Role filter accepts arbitrary strings without allowlist enforcement.",
            },
            {
                "severity": "medium",
                "type": "Input Bounds",
                "issue": "No minimum/maximum username length check or whitespace trimming.",
            },
        ],
        forge_changes=[
            "Replaced f-string SQL interpolation with parameterized placeholders ('?') and explicit params list.",
            "Added strict role allowlist check {'member', 'reviewer', 'admin'}.",
            "Trimmed username and enforced 2..40 character length bounds.",
        ],
        required_dev_capabilities=["code_generation", "security_remediation", "diff_authoring"],
        required_verifier_capabilities=["code_verification", "security_audit", "test_validation"],
        test_cases=[
            {
                "name": "valid_member_query",
                "args": [" alice ", "member"],
                "expected": {
                    "sql": "SELECT id, name, role FROM users WHERE name = ? AND role = ?",
                    "params": ["alice", "member"],
                },
            },
            {
                "name": "injection_payload_parameterized",
                "args": ["' OR '1'='1", "member"],
                "expected": {
                    "sql": "SELECT id, name, role FROM users WHERE name = ? AND role = ?",
                    "params": ["' OR '1'='1", "member"],
                },
            },
            {
                "name": "reject_unknown_role",
                "args": ["alice", "superroot"],
                "expect_error": "ValueError",
            },
            {
                "name": "reject_short_username",
                "args": ["a", "member"],
                "expect_error": "ValueError",
            },
        ],
    ),
    "safe_path_join": CodeChallenge(
        id="safe_path_join",
        title="Traversal-Proof Artifact Path Normalizer",
        function_name="resolve_artifact_path",
        category="Path Traversal Prevention",
        risk_level="high",
        description=(
            "Fix an artifact path helper that allows '../' directory traversal, "
            "absolute path overrides, and null-byte injection."
        ),
        buggy_code="""def resolve_artifact_path(base_dir, relative_path):
    # Security bug: allows ../ traversal and absolute paths
    return base_dir + "/" + relative_path
""",
        fixed_code="""def resolve_artifact_path(base_dir, relative_path):
    \"\"\"Normalize relative artifact path and block directory traversal.\"\"\"
    if "\\x00" in relative_path:
        raise ValueError("null byte in path")
    if relative_path.startswith("/") or relative_path.startswith("\\\\"):
        raise ValueError("absolute paths are not allowed")
    cleaned = relative_path.replace("\\\\", "/")
    parts = cleaned.split("/")
    safe_parts = []
    for part in parts:
        if part == "" or part == ".":
            continue
        if part == "..":
            raise ValueError("path traversal detected")
        safe_parts.append(part)
    if len(safe_parts) == 0:
        raise ValueError("empty artifact path")
    base = base_dir.rstrip("/")
    return base + "/" + "/".join(safe_parts)
""",
        bad_work_code="""def resolve_artifact_path(base_dir, relative_path):
    \"\"\"Claimed fix: leaves ../ traversal and null bytes untouched.\"\"\"
    return base_dir + "/" + relative_path
""",
        acceptance_criteria=[
            "Reject null bytes inside relative_path with ValueError.",
            "Reject absolute paths starting with '/' or '\\' with ValueError.",
            "Reject any '..' path traversal segment with ValueError.",
            "Normalize repeated slashes and '.' segments cleanly under base_dir.",
        ],
        sentinel_findings=[
            {
                "severity": "critical",
                "type": "Path Traversal",
                "issue": "Concatenating '..' segments enables escaping the artifact base directory.",
            },
            {
                "severity": "high",
                "type": "Input Injection",
                "issue": "Null bytes and absolute paths are not rejected.",
            },
            {
                "severity": "low",
                "type": "Normalization",
                "issue": "Windows backslashes and duplicate slashes are not normalized.",
            },
        ],
        forge_changes=[
            "Rejected null bytes, absolute paths, empty paths, and '..' traversal segments.",
            "Normalized backslashes, duplicate slashes, and '.' segments before joining to base_dir.",
        ],
        required_dev_capabilities=["code_generation", "security_remediation", "diff_authoring"],
        required_verifier_capabilities=["code_verification", "security_audit", "test_validation"],
        test_cases=[
            {"name": "normal_nested_path", "args": ["/artifacts", "reports/run1.json"], "expected": "/artifacts/reports/run1.json"},
            {"name": "normalize_slashes_and_dot", "args": ["/artifacts/", "./reports//run2.json"], "expected": "/artifacts/reports/run2.json"},
            {"name": "block_parent_traversal", "args": ["/artifacts", "../../etc/passwd"], "expect_error": "ValueError"},
            {"name": "block_absolute_path", "args": ["/artifacts", "/etc/shadow"], "expect_error": "ValueError"},
            {"name": "block_null_byte", "args": ["/artifacts", "ok.txt\x00.png"], "expect_error": "ValueError"},
        ],
    ),
    "rate_limit_check": CodeChallenge(
        id="rate_limit_check",
        title="Sliding-Window API Rate Limiter Fix",
        function_name="check_rate_limit",
        category="Reliability & Edge Cases",
        risk_level="standard",
        description=(
            "Fix an off-by-one bug, expired timestamp leak, invalid window crash, "
            "and caller-list mutation inside a sliding-window rate limiter."
        ),
        buggy_code="""def check_rate_limit(timestamps, now_ts, window_sec, max_requests):
    # Bug: does not prune expired timestamps, off-by-one (> instead of >=)
    if len(timestamps) > max_requests:
        return {"allowed": False, "remaining": 0, "count": len(timestamps)}
    timestamps.append(now_ts)
    return {"allowed": True, "remaining": max_requests - len(timestamps), "count": len(timestamps)}
""",
        fixed_code="""def check_rate_limit(timestamps, now_ts, window_sec, max_requests):
    \"\"\"Pure sliding-window rate check without mutating caller input.\"\"\"
    if window_sec <= 0 or max_requests < 0:
        raise ValueError("window_sec must be positive and max_requests non-negative")
    cutoff = now_ts - window_sec
    active = [ts for ts in timestamps if ts > cutoff and ts <= now_ts]
    if len(active) >= max_requests:
        return {"allowed": False, "remaining": 0, "count": len(active)}
    new_count = len(active) + 1
    return {"allowed": True, "remaining": max_requests - new_count, "count": new_count}
""",
        bad_work_code="""def check_rate_limit(timestamps, now_ts, window_sec, max_requests):
    \"\"\"Claimed fix: always returns allowed=True regardless of limits.\"\"\"
    return {"allowed": True, "remaining": max_requests, "count": 0}
""",
        acceptance_criteria=[
            "Reject window_sec <= 0 or max_requests < 0 with ValueError.",
            "Ignore expired timestamps outside (now_ts - window_sec, now_ts].",
            "Deny request when active count >= max_requests (no off-by-one).",
            "Do not mutate the input timestamps list.",
        ],
        sentinel_findings=[
            {
                "severity": "high",
                "type": "Logic / Off-by-One",
                "issue": "Condition len(timestamps) > max_requests permits one extra request past the cap.",
            },
            {
                "severity": "high",
                "type": "Window Pruning",
                "issue": "Expired timestamps are never pruned, causing permanent denial of service.",
            },
            {
                "severity": "medium",
                "type": "Validation & Purity",
                "issue": "Negative/zero window is unchecked and caller's list is mutated in place.",
            },
        ],
        forge_changes=[
            "Validated window_sec > 0 and max_requests >= 0.",
            "Filtered active window into a new list without mutating caller input.",
            "Fixed off-by-one comparison from '>' to '>='.",
        ],
        required_dev_capabilities=["code_generation", "bug_fixing", "diff_authoring"],
        required_verifier_capabilities=["code_verification", "test_validation"],
        test_cases=[
            {
                "name": "allow_after_pruning_expired",
                "args": [[1, 2, 10], 100, 30, 2],
                "expected": {"allowed": True, "remaining": 1, "count": 1},
            },
            {
                "name": "deny_at_exact_limit",
                "args": [[80, 90], 100, 30, 2],
                "expected": {"allowed": False, "remaining": 0, "count": 2},
            },
            {
                "name": "allow_when_under_limit",
                "args": [[90], 100, 30, 3],
                "expected": {"allowed": True, "remaining": 1, "count": 2},
            },
            {
                "name": "reject_invalid_window",
                "args": [[10], 100, 0, 5],
                "expect_error": "ValueError",
            },
        ],
    ),
}


def list_challenges_public() -> list[dict[str, Any]]:
    return [
        {
            "id": ch.id,
            "title": ch.title,
            "function_name": ch.function_name,
            "category": ch.category,
            "risk_level": ch.risk_level,
            "description": ch.description,
            "buggy_code": ch.buggy_code,
            "acceptance_criteria": ch.acceptance_criteria,
            "test_case_count": len(ch.test_cases),
        }
        for ch in CHALLENGES.values()
    ]


def get_challenge(challenge_id: str) -> CodeChallenge:
    if challenge_id not in CHALLENGES:
        raise ValueError(f"Unknown challenge_id '{challenge_id}'. Available: {', '.join(CHALLENGES.keys())}")
    return CHALLENGES[challenge_id]
