import type {
  Agent,
  ApprovalRequest,
  AttackRun,
  AuditEntry,
  Challenge,
  SecurityIncident,
  SystemState,
  TaskDetail,
  TaskSummary,
} from "./types";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "";
const TOKEN_KEY = "agentnexus_operator_token";

export function getOperatorToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_KEY) || (import.meta.env.VITE_OPERATOR_TOKEN as string) || "";
  } catch {
    return "";
  }
}

export function setOperatorToken(token: string): void {
  try {
    sessionStorage.setItem(TOKEN_KEY, token.trim());
  } catch {
    // ignore storage limits
  }
}

export function clearOperatorToken(): void {
  try {
    sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const token = getOperatorToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options?.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["X-Operator-Token"] = token;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (typeof errBody.detail === "string") message = errBody.detail;
      else if (errBody.detail?.reason) message = errBody.detail.reason;
      else if (errBody.detail) message = JSON.stringify(errBody.detail);
    } catch {
      // ignore parse errors
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export const api = {
  verifyOperatorToken: () => request<{ authenticated: boolean; operator: string }>("/api/auth/operator-verify"),

  getDashboard: () => request<any>("/api/dashboard"),
  getAgents: (params?: Record<string, string>) => {
    const qs = params ? `?${new URLSearchParams(params).toString()}` : "";
    return request<Agent[]>(`/api/agents${qs}`);
  },
  getAgent: (id: string) => request<Agent>(`/api/agents/${id}`),
  createAgent: (payload: Record<string, any>) =>
    request<Agent>("/api/agents", { method: "POST", body: JSON.stringify(payload) }),
  verifyAgent: (id: string) =>
    request<{ agent_id: string; verified: boolean; verification_status: string; reason: string; key_fingerprint: string }>(
      `/api/agents/${id}/verify`,
      { method: "POST" }
    ),
  suspendAgent: (id: string) => request<Agent>(`/api/agents/${id}/suspend`, { method: "POST" }),
  unsuspendAgent: (id: string) => request<Agent>(`/api/agents/${id}/unsuspend`, { method: "POST" }),
  pauseAgent: (id: string) => request<Agent>(`/api/agents/${id}/pause`, { method: "POST" }),
  resumeAgent: (id: string) => request<Agent>(`/api/agents/${id}/resume`, { method: "POST" }),
  togglePermission: (id: string, permission: string, granted: boolean) =>
    request<Agent>(`/api/agents/${id}/permissions`, {
      method: "POST",
      body: JSON.stringify({ permission, granted }),
    }),
  discoverAgents: (payload: Record<string, any>) =>
    request<any>("/api/agents/discover", { method: "POST", body: JSON.stringify(payload) }),

  getChallenges: () => request<Challenge[]>("/api/challenges"),
  getTasks: () => request<TaskSummary[]>("/api/tasks"),
  getTask: (id: string) => request<TaskDetail>(`/api/tasks/${id}`),
  createTask: (payload: { challenge_id: string; title?: string; description?: string; auto_run?: boolean }) =>
    request<TaskDetail>("/api/tasks", { method: "POST", body: JSON.stringify(payload) }),
  cancelTask: (id: string) => request<TaskSummary>(`/api/tasks/${id}/cancel`, { method: "POST" }),
  pauseTask: (id: string) => request<TaskSummary>(`/api/tasks/${id}/pause`, { method: "POST" }),
  resumeTask: (id: string) => request<TaskDetail>(`/api/tasks/${id}/resume`, { method: "POST" }),
  getTaskEvidence: (id: string) => request<any>(`/api/tasks/${id}/evidence`),
  checkTaskIntegrity: (id: string) => request<any>(`/api/tasks/${id}/integrity`),

  getTrustSummary: () => request<any>("/api/trust/summary"),
  getReputation: (agentId: string) => request<any>(`/api/reputation/${agentId}`),

  runImpersonation: () => request<AttackRun>("/api/attacks/impersonation", { method: "POST" }),
  runFakeReviews: () => request<AttackRun>("/api/attacks/fake-reviews", { method: "POST" }),
  runBadWork: (challengeId = "discount_calc") =>
    request<AttackRun>("/api/attacks/bad-work", {
      method: "POST",
      body: JSON.stringify({ challenge_id: challengeId }),
    }),
  runAllAttacks: () => request<any>("/api/attacks/run-all", { method: "POST" }),
  resetAttacks: () => request<any>("/api/attacks/reset", { method: "POST" }),
  getAttackHistory: () =>
    request<{ total_runs: number; defended: number; breached: number; defense_rate_pct: number | null; runs: AttackRun[] }>(
      "/api/attacks/history"
    ),

  getSystemState: () => request<SystemState>("/api/system/state"),
  emergencyStop: (reason: string) =>
    request<any>("/api/system/emergency-stop", { method: "POST", body: JSON.stringify({ reason }) }),
  resumeSystem: () => request<any>("/api/system/resume", { method: "POST", body: JSON.stringify({ actor: "operator-1" }) }),

  getApprovals: () => request<ApprovalRequest[]>("/api/approvals"),
  decideApproval: (id: string, decision: "approved" | "denied", note: string) =>
    request<ApprovalRequest>(`/api/approvals/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, note }),
    }),
  getIncidents: () => request<SecurityIncident[]>("/api/incidents"),

  getAudit: (limit = 120) => request<AuditEntry[]>(`/api/audit?limit=${limit}`),
  verifyAudit: () => request<any>("/api/audit/verify"),

  getNetworkGraph: () => request<{ nodes: Agent[]; edges: any[] }>("/api/network/graph"),
};
