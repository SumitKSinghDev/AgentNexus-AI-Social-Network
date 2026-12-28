export interface AgentCapability {
  capability: string;
  proficiency: number;
  description: string;
}

export interface AgentPermission {
  permission: string;
  granted: boolean;
  is_sensitive: boolean;
  granted_by: string;
}

export interface RecentActivityItem {
  id: string;
  type: string;
  summary: string;
  task_id?: string | null;
  verification_status: string;
  created_at: string;
}

export interface Agent {
  id: string;
  name: string;
  role_title: string;
  avatar: string;
  accent_color: string;
  description: string;
  owner_id: string;
  owner_name: string;
  public_key: string;
  key_fingerprint: string;
  supported_task_types: string[];
  restricted_actions: string[];
  availability_status: string;
  verification_status: string;
  is_suspended: boolean;
  is_paused: boolean;
  is_malicious_sim: boolean;
  is_seeded: boolean;
  reputation_score: number;
  trust_debt: number;
  restriction_level: "none" | "elevated_review" | "restricted" | "quarantined" | string;
  completed_tasks: number;
  failed_tasks: number;
  security_violations: number;
  last_active_at: string | null;
  created_at: string | null;
  capabilities: AgentCapability[];
  permissions: AgentPermission[];
  recent_activity?: RecentActivityItem[];
  recovery_progress_pct?: number;
  breakdown?: ReputationBreakdown;
}

export interface ReputationBreakdown {
  score: number;
  weights: Record<string, number>;
  prior_weight: number;
  components: {
    task_success: number;
    output_quality: number;
    reliability: number;
    peer_feedback: number;
    security_compliance: number;
  };
  evidence_counts: {
    completed_tasks: number;
    failed_tasks: number;
    accepted_reviews: number;
    security_violations: number;
    quality_samples: number;
  };
}

export interface Challenge {
  id: string;
  title: string;
  function_name: string;
  category: string;
  risk_level: string;
  description: string;
  buggy_code: string;
  acceptance_criteria: string[];
  test_case_count: number;
}

export interface TaskSummary {
  id: string;
  title: string;
  description: string;
  challenge_id: string;
  task_type: string;
  risk_level: string;
  status: string;
  current_stage: string;
  coordinator_agent_id: string | null;
  ai_mode_used: string;
  ai_provenance?: Record<string, any>;
  paused_after_stage?: string | null;
  is_seeded: boolean;
  is_attack_simulation: boolean;
  cancel_requested: boolean;
  pause_requested: boolean;
  final_report: Record<string, any>;
  created_by: string;
  created_at: string | null;
  updated_at: string | null;
  completed_at: string | null;
}

export interface Contribution {
  id: string;
  task_id: string;
  agent_id: string;
  stage: string;
  summary: string;
  artifact_type: string;
  artifact_payload: Record<string, any>;
  artifact_hash: string;
  signature: string;
  signature_verified: boolean;
  nonce: string;
  parent_contribution_id: string | null;
  verification_status: string;
  created_at: string | null;
}

export interface VerificationResult {
  id: string;
  task_id: string;
  contribution_id: string;
  verifier_agent_id: string;
  subject_agent_id: string;
  verdict: string;
  quality_score: number;
  tests_total: number;
  tests_passed: number;
  tests_failed: number;
  test_details: Array<{ name: string; passed: boolean; expected: string; actual: string; detail: string }>;
  security_checks: Array<{ check: string; passed: boolean; detail: string }>;
  findings: string[];
  criteria_results: Array<{ criterion: string; passed: boolean }>;
  execution_mode: string;
  created_at: string | null;
}

export interface TaskDetail extends TaskSummary {
  input_code: string;
  proposed_code: string | null;
  code_diff: string | null;
  acceptance_criteria: string[];
  discovery_rationale: Record<string, any>;
  assignments: Array<{
    agent_id: string;
    role: string;
    status: string;
    match_score: number;
    selection_explanation: Record<string, any>;
    selected_by_agent_id: string | null;
    assigned_at: string | null;
  }>;
  contributions: Contribution[];
  verifications: VerificationResult[];
  messages: Array<{
    id: string;
    sender_agent_id: string;
    recipient_agent_id: string;
    message_type: string;
    content: string;
    metadata: Record<string, any>;
    signature_verified: boolean;
    created_at: string | null;
  }>;
  halted_reason?: string;
}

export interface SecurityIncident {
  id: string;
  incident_type: string;
  severity: string;
  claimed_agent_id: string | null;
  attributed_agent_id: string | null;
  task_id: string | null;
  summary: string;
  defense_action: string;
  evidence: Record<string, any>;
  resolved: boolean;
  created_at: string | null;
}

export interface AttackRun {
  id: string;
  attack_type: "impersonation" | "fake_reviews" | "bad_work" | string;
  target_agent_id: string | null;
  attacker_agent_id: string | null;
  defense_passed: boolean;
  status: "defended" | "partial" | "breached" | string;
  summary: string;
  request_payload: Record<string, any>;
  response_payload: Record<string, any>;
  evidence: Record<string, any>;
  reputation_impact: Record<string, any>;
  created_at: string | null;
}

export interface AuditEntry {
  seq: number;
  event_id: string;
  actor_type: string;
  actor_id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  details: Record<string, any>;
  prev_hash: string;
  entry_hash: string;
  created_at: string | null;
}

export interface SystemState {
  emergency_stopped: boolean;
  stopped_reason: string | null;
  stopped_by: string | null;
  stopped_at: string | null;
  ai_mode: string;
  gemini_model?: string;
  note?: string;
}

export interface ApprovalRequest {
  id: string;
  agent_id: string;
  task_id: string | null;
  action_name: string;
  reason: string;
  status: "pending" | "approved" | "denied" | string;
  decided_by: string | null;
  decision_note: string | null;
  created_at: string | null;
  decided_at: string | null;
}
