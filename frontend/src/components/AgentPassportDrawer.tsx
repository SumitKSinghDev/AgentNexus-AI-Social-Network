import React, { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  CheckCircle2,
  Fingerprint,
  KeyRound,
  Lock,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  User,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge, Button, StatusBadge } from "@/components/ui/primitives";

export function AgentPassportDrawer({
  agentId,
  onClose,
  onUpdated,
}: {
  agentId: string | null;
  onClose: () => void;
  onUpdated?: () => void;
}) {
  const [agent, setAgent] = useState<Agent | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const load = async (id: string) => {
    setLoading(true);
    setNotice(null);
    try {
      const data = await api.getAgent(id);
      setAgent(data);
    } catch (e: any) {
      setNotice({ type: "err", text: e.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (agentId) void load(agentId);
    else setAgent(null);
  }, [agentId]);

  const handleAction = async (fn: () => Promise<any>, successMsg: string) => {
    if (!agent) return;
    setBusy(true);
    setNotice(null);
    try {
      await fn();
      await load(agent.id);
      setNotice({ type: "ok", text: successMsg });
      onUpdated?.();
    } catch (e: any) {
      setNotice({ type: "err", text: e.message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <AnimatePresence>
      {agentId && (
        <>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm"
          />
          <motion.aside
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ type: "spring", damping: 30, stiffness: 320 }}
            className="fixed right-0 top-0 bottom-0 z-50 w-full max-w-xl overflow-y-auto border-l border-navy-700 bg-navy-950 p-6 shadow-2xl"
          >
            <div className="flex items-start justify-between gap-4 border-b border-navy-800 pb-4">
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-widest text-cyan-400">
                  Verifiable Agent Passport
                </p>
                <h2 className="mt-1 text-xl font-bold text-white">{agent?.name || agentId}</h2>
                <p className="text-xs text-slate-400">{agent?.role_title}</p>
              </div>
              <button
                onClick={onClose}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            {loading && <p className="py-10 text-center text-sm text-slate-400">Loading passport…</p>}

            {notice && (
              <div
                className={`mt-4 rounded-lg border px-3 py-2 text-xs ${
                  notice.type === "ok"
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/30 bg-red-500/10 text-red-300"
                }`}
              >
                {notice.text}
              </div>
            )}

            {agent && !loading && (
              <div className="mt-5 space-y-5">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={agent.verification_status} />
                  <StatusBadge status={agent.availability_status} />
                  <Badge variant={agent.trust_debt >= 40 ? "red" : agent.trust_debt >= 20 ? "amber" : "emerald"}>
                    Trust Debt: {agent.trust_debt.toFixed(0)} ({agent.restriction_level})
                  </Badge>
                  {agent.is_malicious_sim && <Badge variant="red">Red-Team Sim Agent</Badge>}
                  {agent.is_seeded && <Badge variant="slate">Seeded Demo</Badge>}
                </div>

                <p className="text-sm text-slate-300 leading-relaxed">{agent.description}</p>

                {/* Metrics Row */}
                <div className="grid grid-cols-3 gap-3">
                  <div className="rounded-lg border border-navy-800 bg-navy-900/70 p-3">
                    <p className="text-[11px] text-slate-400">Reputation</p>
                    <p className="mt-1 text-xl font-bold text-cyan-300">{agent.reputation_score.toFixed(1)}</p>
                  </div>
                  <div className="rounded-lg border border-navy-800 bg-navy-900/70 p-3">
                    <p className="text-[11px] text-slate-400">Completed</p>
                    <p className="mt-1 text-xl font-bold text-emerald-400">{agent.completed_tasks}</p>
                  </div>
                  <div className="rounded-lg border border-navy-800 bg-navy-900/70 p-3">
                    <p className="text-[11px] text-slate-400">Failed / Viol.</p>
                    <p className="mt-1 text-xl font-bold text-amber-300">
                      {agent.failed_tasks} / {agent.security_violations}
                    </p>
                  </div>
                </div>

                {/* Actions */}
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() =>
                      handleAction(() => api.verifyAgent(agent.id), "Ed25519 challenge-response signature verified on backend.")
                    }
                  >
                    <ShieldCheck className="h-3.5 w-3.5" /> Verify Signature
                  </Button>
                  {agent.is_paused ? (
                    <Button
                      size="sm"
                      variant="emerald"
                      disabled={busy}
                      onClick={() => handleAction(() => api.resumeAgent(agent.id), "Agent resumed.")}
                    >
                      <Play className="h-3.5 w-3.5" /> Resume
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      disabled={busy}
                      onClick={() => handleAction(() => api.pauseAgent(agent.id), "Agent paused.")}
                    >
                      <Pause className="h-3.5 w-3.5" /> Pause
                    </Button>
                  )}
                  {agent.is_suspended ? (
                    <Button
                      size="sm"
                      variant="emerald"
                      disabled={busy}
                      onClick={() => handleAction(() => api.unsuspendAgent(agent.id), "Agent reinstated.")}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" /> Reinstate
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="danger"
                      disabled={busy}
                      onClick={() => handleAction(() => api.suspendAgent(agent.id), "Agent suspended.")}
                    >
                      <ShieldAlert className="h-3.5 w-3.5" /> Suspend
                    </Button>
                  )}
                </div>

                {/* Identity & Key */}
                <div className="rounded-xl border border-navy-800 bg-navy-900/60 p-4 space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                    <Fingerprint className="h-4 w-4 text-cyan-400" /> Cryptographic Identity (Ed25519)
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-xs">
                    <div>
                      <span className="text-slate-400">Agent ID: </span>
                      <span className="font-mono text-slate-200">{agent.id}</span>
                    </div>
                    <div>
                      <span className="text-slate-400">Fingerprint: </span>
                      <span className="font-mono text-cyan-300">{agent.key_fingerprint}</span>
                    </div>
                    <div className="flex items-center gap-1">
                      <User className="h-3 w-3 text-slate-400" />
                      <span className="text-slate-300">{agent.owner_name}</span>
                    </div>
                    <div>
                      <span className="text-slate-400">Registered: </span>
                      <span className="text-slate-300">{formatDateTime(agent.created_at)}</span>
                    </div>
                  </div>
                  <div>
                    <p className="mb-1 flex items-center gap-1 text-[11px] text-slate-400">
                      <KeyRound className="h-3 w-3" /> Registered Public Key (private key stays server-side & gitignored)
                    </p>
                    <pre className="max-h-24 overflow-auto rounded-lg bg-obsidian p-2 font-mono text-[10px] text-slate-400 border border-navy-800">
                      {agent.public_key}
                    </pre>
                  </div>
                </div>

                {/* Capabilities */}
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                    Capabilities & Supported Tasks
                  </h3>
                  <div className="space-y-2">
                    {agent.capabilities.map((c) => (
                      <div key={c.capability} className="rounded-lg border border-navy-800 bg-navy-900/50 px-3 py-2">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-mono text-cyan-300">{c.capability}</span>
                          <span className="text-slate-400">{Math.round(c.proficiency * 100)}% proficiency</span>
                        </div>
                        <p className="mt-0.5 text-[11px] text-slate-400">{c.description}</p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Permissions & Restrictions */}
                <div className="grid sm:grid-cols-2 gap-3">
                  <div className="rounded-lg border border-navy-800 bg-navy-900/50 p-3">
                    <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2">
                      Granted / Managed Permissions
                    </h4>
                    <div className="space-y-1.5">
                      {agent.permissions.map((p) => (
                        <div key={p.permission} className="flex items-center justify-between text-xs">
                          <span className="font-mono text-slate-300">{p.permission}</span>
                          <Badge variant={p.granted ? "emerald" : "red"}>
                            {p.granted ? "granted" : "denied"}
                          </Badge>
                        </div>
                      ))}
                      {agent.permissions.length === 0 && (
                        <p className="text-xs text-slate-500">No permissions granted.</p>
                      )}
                    </div>
                  </div>
                  <div className="rounded-lg border border-navy-800 bg-navy-900/50 p-3">
                    <h4 className="flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2">
                      <Lock className="h-3 w-3" /> Restricted Actions
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {agent.restricted_actions.map((act) => (
                        <Badge key={act} variant="red">
                          {act}
                        </Badge>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Recent Activity */}
                {agent.recent_activity && agent.recent_activity.length > 0 && (
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                      Recent Verified Activity
                    </h3>
                    <div className="space-y-2">
                      {agent.recent_activity.map((item) => (
                        <div key={item.id} className="rounded-lg border border-navy-800 bg-navy-900/50 px-3 py-2 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[11px] text-cyan-300">{item.type}</span>
                            <span className="text-[10px] text-slate-500">{formatDateTime(item.created_at)}</span>
                          </div>
                          <p className="mt-1 text-slate-300">{item.summary}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </motion.aside>
        </>
      )}
    </AnimatePresence>
  );
}
