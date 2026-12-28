import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  OctagonAlert,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import type { Agent, ApprovalRequest, SecurityIncident, SystemState } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  SectionHeader,
  StatusBadge,
} from "@/components/ui/primitives";

export function ControlCenterPage({
  onChanged,
  onSelectAgent,
  refreshKey,
}: {
  onChanged: () => void;
  onSelectAgent: (id: string) => void;
  refreshKey: number;
}) {
  const [sysState, setSysState] = useState<SystemState | null>(null);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [incidents, setIncidents] = useState<SecurityIncident[]>([]);
  const [reason, setReason] = useState("Operator-initiated safety pause.");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const load = () => {
    api.getSystemState().then(setSysState).catch(console.error);
    api.getAgents().then(setAgents).catch(console.error);
    api.getApprovals().then(setApprovals).catch(console.error);
    api.getIncidents().then(setIncidents).catch(console.error);
  };

  useEffect(() => {
    load();
  }, [refreshKey]);

  const act = async (fn: () => Promise<any>) => {
    setBusy(true);
    setErr(null);
    try {
      await fn();
      load();
      onChanged();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Human Control Center"
        subtitle="Continuous human oversight: global emergency stop, individual agent suspension, permission revocation, and sensitive action approvals."
      />

      {err && (
        <div className="rounded-lg border border-red-500/35 bg-red-950/40 px-4 py-3 text-xs text-red-300">
          {err}
        </div>
      )}

      {/* Global Emergency Stop Card */}
      <Card className={sysState?.emergency_stopped ? "border-red-500/60 bg-red-950/30" : "border-emerald-500/30"}>
        <CardContent className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              {sysState?.emergency_stopped ? (
                <ShieldAlert className="h-5 w-5 text-red-400" />
              ) : (
                <ShieldCheck className="h-5 w-5 text-emerald-400" />
              )}
              <h2 className="text-base font-bold text-white">
                {sysState?.emergency_stopped ? "System Halted — Emergency Stop Active" : "Autonomous Operations Active"}
              </h2>
            </div>
            <p className="text-xs text-slate-300 max-w-2xl">
              {sysState?.note ||
                "Emergency stop blocks all new tasks, cancels active workflows cooperatively, and rejects agent actions until explicitly resumed by a human."}
            </p>
            {sysState?.emergency_stopped && (
              <p className="text-xs text-red-300">Reason: {sysState.stopped_reason}</p>
            )}
          </div>
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
            {!sysState?.emergency_stopped && (
              <input
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Reason for stop…"
                className="rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-xs text-white w-60"
              />
            )}
            {sysState?.emergency_stopped ? (
              <Button variant="emerald" disabled={busy} onClick={() => act(() => api.resumeSystem())}>
                <Play className="h-4 w-4" /> Explicit Human Resume
              </Button>
            ) : (
              <Button variant="danger" disabled={busy} onClick={() => act(() => api.emergencyStop(reason))}>
                <OctagonAlert className="h-4 w-4" /> Activate Emergency Stop
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {/* Pending Approvals */}
      <Card>
        <CardHeader>
          <h2 className="text-sm font-semibold text-white">Sensitive Action Approval Queue (Simulated Demonstration)</h2>
          <p className="text-[11px] text-slate-400">
            Requires <code className="text-cyan-300">X-Operator-Token</code>. Seeded entries demonstrate human-in-the-loop approval logging; no external exports or real-world actions occur.
          </p>
        </CardHeader>
        <CardContent className="space-y-2.5">
          {approvals.map((ap) => (
            <div key={ap.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-navy-800 bg-navy-950/60 p-3 text-xs">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-cyan-300">{ap.action_name}</span>
                  <StatusBadge status={ap.status} />
                </div>
                <p className="mt-1 text-slate-300">{ap.reason}</p>
                <p className="mt-0.5 text-[10px] text-slate-500">agent: {ap.agent_id} • {formatDateTime(ap.created_at)}</p>
              </div>
              {ap.status === "pending" && (
                <div className="flex items-center gap-2 shrink-0">
                  <Button
                    size="sm"
                    variant="emerald"
                    disabled={busy}
                    onClick={() => act(() => api.decideApproval(ap.id, "approved", "Approved by operator in Control Center."))}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" /> Approve
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busy}
                    onClick={() => act(() => api.decideApproval(ap.id, "denied", "Denied by operator in Control Center."))}
                  >
                    <XCircle className="h-3.5 w-3.5" /> Deny
                  </Button>
                </div>
              )}
            </div>
          ))}
        </CardContent>
      </Card>

      {/* Agent Restrictions & Permissions */}
      <Card>
        <CardHeader>
          <h2 className="text-sm font-semibold text-white">Agent Controls & Permission Management</h2>
        </CardHeader>
        <CardContent className="space-y-3">
          {agents.map((ag) => (
            <div key={ag.id} className="rounded-lg border border-navy-800 bg-navy-950/50 p-3.5 flex flex-col gap-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <button onClick={() => onSelectAgent(ag.id)} className="text-sm font-bold text-white hover:text-cyan-300">
                    {ag.name}
                  </button>
                  <StatusBadge status={ag.availability_status} />
                  <StatusBadge status={ag.verification_status} />
                  {ag.trust_debt > 0 && <Badge variant="amber">Debt {ag.trust_debt.toFixed(0)}</Badge>}
                </div>
                <div className="flex items-center gap-2">
                  {ag.is_paused ? (
                    <Button size="sm" variant="emerald" disabled={busy} onClick={() => act(() => api.resumeAgent(ag.id))}>
                      <Play className="h-3 w-3" /> Resume
                    </Button>
                  ) : (
                    <Button size="sm" disabled={busy} onClick={() => act(() => api.pauseAgent(ag.id))}>
                      <Pause className="h-3 w-3" /> Pause
                    </Button>
                  )}
                  {ag.is_suspended ? (
                    <Button size="sm" variant="emerald" disabled={busy} onClick={() => act(() => api.unsuspendAgent(ag.id))}>
                      Reinstate
                    </Button>
                  ) : (
                    <Button size="sm" variant="danger" disabled={busy} onClick={() => act(() => api.suspendAgent(ag.id))}>
                      Suspend
                    </Button>
                  )}
                </div>
              </div>
              {ag.permissions.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {ag.permissions.map((p) => (
                    <button
                      key={p.permission}
                      disabled={busy}
                      onClick={() => act(() => api.togglePermission(ag.id, p.permission, !p.granted))}
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] transition-colors ${
                        p.granted
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-red-500/15 hover:text-red-300"
                          : "border-red-500/35 bg-red-500/10 text-red-300 hover:bg-emerald-500/15 hover:text-emerald-300"
                      }`}
                      title="Click to grant or revoke permission"
                    >
                      {p.permission}: {p.granted ? "ON" : "OFF"}
                    </button>
                  ))}
                </div>
              )}
            </div>
          ))}
        </CardContent>
      </Card>

      {/* Security Incidents */}
      <Card>
        <CardHeader>
          <h2 className="text-sm font-semibold text-white">Security Incident History ({incidents.length})</h2>
        </CardHeader>
        <CardContent className="space-y-2 max-h-80 overflow-y-auto">
          {incidents.map((inc) => (
            <div key={inc.id} className="rounded-lg border border-navy-800 bg-navy-950/60 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Badge variant={inc.severity === "critical" ? "red" : "amber"}>{inc.severity}</Badge>
                  <span className="font-mono text-white">{inc.incident_type}</span>
                </div>
                <span className="text-[10px] text-slate-500">{formatDateTime(inc.created_at)}</span>
              </div>
              <p className="mt-1 text-slate-300">{inc.summary}</p>
              <p className="mt-0.5 text-[11px] text-emerald-300/90">Defense: {inc.defense_action}</p>
            </div>
          ))}
          {incidents.length === 0 && (
            <p className="text-center text-xs text-slate-500 py-6">No security incidents recorded yet.</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
