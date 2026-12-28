import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  CheckCircle2,
  Code2,
  Pause,
  Play,
  ShieldCheck,
  Sparkles,
  StopCircle,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import type { Challenge, TaskDetail, TaskSummary } from "@/lib/types";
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

function DiffViewer({ diff }: { diff: string | null }) {
  if (!diff) return <p className="text-xs text-slate-500">No diff generated yet.</p>;
  return (
    <pre className="max-h-96 overflow-auto rounded-lg border border-navy-800 bg-obsidian p-3 font-mono text-[11px] leading-relaxed">
      {diff.split("\n").map((line, idx) => {
        let cls = "text-slate-300";
        if (line.startsWith("+") && !line.startsWith("+++")) cls = "text-emerald-300 bg-emerald-500/10 block";
        else if (line.startsWith("-") && !line.startsWith("---")) cls = "text-red-300 bg-red-500/10 block";
        else if (line.startsWith("@@") || line.startsWith("---") || line.startsWith("+++")) cls = "text-cyan-400";
        return (
          <div key={idx} className={cls}>
            {line || " "}
          </div>
        );
      })}
    </pre>
  );
}

export function WorkspacePage({
  onSelectAgent,
  refreshKey,
}: {
  onSelectAgent: (id: string) => void;
  refreshKey: number;
}) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [challenges, setChallenges] = useState<Challenge[]>([]);
  const [tasks, setTasks] = useState<TaskSummary[]>([]);
  const [selectedTask, setSelectedTask] = useState<TaskDetail | null>(null);
  const [challengeId, setChallengeId] = useState("discount_calc");
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [tab, setTab] = useState<"diff" | "code" | "discovery" | "messages">("diff");

  const loadTasks = async (preferredId?: string) => {
    const list = await api.getTasks();
    setTasks(list);
    const idToLoad = preferredId || searchParams.get("task") || list[0]?.id;
    if (idToLoad) {
      const detail = await api.getTask(idToLoad);
      setSelectedTask(detail);
    }
  };

  useEffect(() => {
    api.getChallenges().then(setChallenges).catch(console.error);
    loadTasks().catch(console.error);
  }, [refreshKey]);

  const handleRunTask = async () => {
    setErr(null);
    setRunning(true);
    try {
      const created = await api.createTask({ challenge_id: challengeId, auto_run: true });
      setSearchParams({ task: created.id });
      await loadTasks(created.id);
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setRunning(false);
    }
  };

  const handleSelectTask = async (id: string) => {
    setSearchParams({ task: id });
    const detail = await api.getTask(id);
    setSelectedTask(detail);
  };

  const handleControl = async (action: "pause" | "resume" | "cancel") => {
    if (!selectedTask) return;
    setErr(null);
    try {
      if (action === "pause") await api.pauseTask(selectedTask.id);
      if (action === "resume") await api.resumeTask(selectedTask.id);
      if (action === "cancel") await api.cancelTask(selectedTask.id);
      await loadTasks(selectedTask.id);
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const activeChallenge = challenges.find((c) => c.id === challengeId);
  const verification = selectedTask?.verifications?.[0];

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Three-Agent Collaboration Workspace"
        subtitle="Sentinel analyzes code → automatically discovers Forge & Veritas → Forge submits a signed patch → Veritas validates safely."
      />

      {err && (
        <div className="rounded-lg border border-red-500/30 bg-red-950/40 px-4 py-3 text-sm text-red-300">{err}</div>
      )}

      {/* Task Launcher */}
      <Card>
        <CardContent className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="flex-1 space-y-2">
            <label className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Select Synthetic Code-Quality Challenge
            </label>
            <select
              value={challengeId}
              onChange={(e) => setChallengeId(e.target.value)}
              className="w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
            >
              {challenges.map((ch) => (
                <option key={ch.id} value={ch.id}>
                  {ch.title} — {ch.category} ({ch.test_case_count} deterministic tests)
                </option>
              ))}
            </select>
            {activeChallenge && (
              <p className="text-xs text-slate-400">{activeChallenge.description}</p>
            )}
          </div>
          <Button variant="primary" size="lg" disabled={running} onClick={handleRunTask} className="shrink-0">
            <Sparkles className="h-4 w-4" />
            {running ? "Running 3-Agent Workflow…" : "Run Autonomous Workflow"}
          </Button>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
        {/* Task list */}
        <Card className="xl:col-span-1 max-h-[780px] overflow-y-auto">
          <CardHeader>
            <h2 className="text-sm font-semibold text-white">Task Runs ({tasks.length})</h2>
          </CardHeader>
          <CardContent className="space-y-2 p-3">
            {tasks.map((t) => (
              <button
                key={t.id}
                onClick={() => handleSelectTask(t.id)}
                className={`w-full rounded-lg border p-3 text-left transition-colors ${
                  selectedTask?.id === t.id
                    ? "border-cyan-500/60 bg-cyan-500/10"
                    : "border-navy-800 bg-navy-950/50 hover:border-navy-600"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-xs font-semibold text-white">{t.title}</span>
                </div>
                <div className="mt-1.5 flex items-center justify-between gap-1">
                  <StatusBadge status={t.status} />
                  {t.is_seeded && <Badge variant="slate">seeded</Badge>}
                  {t.is_attack_simulation && <Badge variant="red">attack</Badge>}
                </div>
                <p className="mt-1 text-[10px] font-mono text-slate-500">{formatDateTime(t.created_at)}</p>
              </button>
            ))}
          </CardContent>
        </Card>

        {/* Active Task Detail */}
        <div className="xl:col-span-3 space-y-5">
          {selectedTask ? (
            <>
              <Card>
                <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <h2 className="text-lg font-bold text-white">{selectedTask.title}</h2>
                      <StatusBadge status={selectedTask.status} />
                      <Badge variant="cyan">{selectedTask.ai_mode_used} mode</Badge>
                      {selectedTask.ai_provenance?.fallback_used && (
                        <Badge variant="amber">deterministic fallback</Badge>
                      )}
                      {selectedTask.final_report?.secondary_verification && (
                        <Badge variant="amber">elevated Trust Debt dual-check</Badge>
                      )}
                    </div>
                    <p className="mt-1 text-xs text-slate-400 font-mono">{selectedTask.id} • stage: {selectedTask.current_stage}</p>
                  </div>
                  {["pending", "running", "paused"].includes(selectedTask.status) && (
                    <div className="flex items-center gap-2">
                      {selectedTask.status === "paused" ? (
                        <Button size="sm" variant="emerald" onClick={() => handleControl("resume")}>
                          <Play className="h-3.5 w-3.5" /> Resume
                        </Button>
                      ) : (
                        <Button size="sm" onClick={() => handleControl("pause")}>
                          <Pause className="h-3.5 w-3.5" /> Pause
                        </Button>
                      )}
                      <Button size="sm" variant="danger" onClick={() => handleControl("cancel")}>
                        <StopCircle className="h-3.5 w-3.5" /> Cancel
                      </Button>
                    </div>
                  )}
                </CardHeader>
                <CardContent className="space-y-4">
                  {/* Participating Agents */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    {selectedTask.assignments.map((a) => (
                      <button
                        key={`${a.agent_id}-${a.role}`}
                        onClick={() => onSelectAgent(a.agent_id)}
                        className="rounded-lg border border-navy-800 bg-navy-950/60 p-3 text-left hover:border-cyan-500/40 transition-colors"
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-[10px] font-semibold uppercase tracking-wider text-cyan-400">
                            {a.role.replace("_", " ")}
                          </span>
                          <StatusBadge status={a.status} />
                        </div>
                        <p className="mt-1 text-sm font-bold text-white capitalize">{a.agent_id}</p>
                        <p className="mt-0.5 text-[11px] text-slate-400">
                          Match score: <span className="font-mono text-slate-200">{a.match_score.toFixed(1)}</span>
                        </p>
                      </button>
                    ))}
                  </div>

                  {/* Final Report Banner */}
                  {selectedTask.final_report?.summary && (
                    <div
                      className={`rounded-xl border p-4 text-sm ${
                        selectedTask.final_report.verdict === "approved"
                          ? "border-emerald-500/30 bg-emerald-950/25 text-emerald-200"
                          : "border-red-500/30 bg-red-950/25 text-red-200"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <span className="font-semibold flex items-center gap-2">
                          <ShieldCheck className="h-4 w-4" /> {selectedTask.final_report.summary}
                        </span>
                        <Badge variant={selectedTask.final_report.verdict === "approved" ? "emerald" : "red"}>
                          Quality {selectedTask.final_report.quality_score}/100
                        </Badge>
                      </div>
                    </div>
                  )}

                  {/* Tabs */}
                  <div className="flex gap-1 border-b border-navy-800">
                    {(
                      [
                        ["diff", "Code Diff"],
                        ["code", "Input vs Proposed"],
                        ["discovery", "Auto-Discovery Rationale"],
                        ["messages", `Agent Messages (${selectedTask.messages.length})`],
                      ] as const
                    ).map(([id, label]) => (
                      <button
                        key={id}
                        onClick={() => setTab(id)}
                        className={`px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
                          tab === id
                            ? "border-cyan-400 text-cyan-300"
                            : "border-transparent text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>

                  {tab === "diff" && <DiffViewer diff={selectedTask.code_diff} />}

                  {tab === "code" && (
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      <div>
                        <p className="mb-1.5 flex items-center gap-1 text-xs font-semibold text-amber-300">
                          <Code2 className="h-3.5 w-3.5" /> Original Buggy Code
                        </p>
                        <pre className="max-h-80 overflow-auto rounded-lg border border-navy-800 bg-obsidian p-3 font-mono text-[11px] text-slate-300">
                          {selectedTask.input_code}
                        </pre>
                      </div>
                      <div>
                        <p className="mb-1.5 flex items-center gap-1 text-xs font-semibold text-emerald-300">
                          <Code2 className="h-3.5 w-3.5" /> Proposed Remediated Code
                        </p>
                        <pre className="max-h-80 overflow-auto rounded-lg border border-navy-800 bg-obsidian p-3 font-mono text-[11px] text-slate-300">
                          {selectedTask.proposed_code || "No proposal submitted."}
                        </pre>
                      </div>
                    </div>
                  )}

                  {tab === "discovery" && (
                    <div className="space-y-4">
                      {selectedTask.discovery_rationale?.developer_search ? (
                        <>
                          {["developer_search", "verifier_search"].map((key) => {
                            const searchObj = selectedTask.discovery_rationale[key];
                            if (!searchObj) return null;
                            return (
                              <div key={key} className="rounded-lg border border-navy-800 bg-navy-950/50 p-4 space-y-2">
                                <h4 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
                                  {key === "developer_search" ? "Developer Discovery Ranking" : "Verifier Discovery Ranking"}
                                </h4>
                                <p className="text-[11px] text-slate-400">
                                  Required capabilities: {searchObj.required_capabilities.join(", ")} (weights: 40% cap, 30% rep, 20% perf, 10% avail)
                                </p>
                                <div className="space-y-2">
                                  {searchObj.eligible.map((cand: any, i: number) => (
                                    <div key={cand.agent_id} className="rounded-lg border border-navy-800 bg-navy-900/70 p-2.5 text-xs">
                                      <div className="flex items-center justify-between">
                                        <span className="font-bold text-white">
                                          #{i + 1} {cand.name}
                                        </span>
                                        <Badge variant={i === 0 ? "emerald" : "slate"}>
                                          Score {cand.matching_score.toFixed(1)}
                                        </Badge>
                                      </div>
                                      <p className="mt-1 text-[11px] text-slate-300">{cand.selection_explanation}</p>
                                    </div>
                                  ))}
                                </div>
                                {searchObj.excluded?.length > 0 && (
                                  <div className="pt-2 border-t border-navy-800">
                                    <p className="text-[11px] font-semibold text-slate-400 mb-1">Excluded Candidates</p>
                                    <div className="flex flex-wrap gap-1.5">
                                      {searchObj.excluded.map((ex: any) => (
                                        <span key={ex.agent_id} title={ex.exclusion_reasons.join(" | ")} className="rounded bg-red-950/40 border border-red-500/20 px-2 py-0.5 text-[10px] text-red-300">
                                          {ex.name}: {ex.exclusion_reasons[0]}
                                        </span>
                                      ))}
                                    </div>
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </>
                      ) : (
                        <p className="text-xs text-slate-400">
                          {selectedTask.discovery_rationale?.note || "Run a live workflow to inspect full candidate scoring breakdowns."}
                        </p>
                      )}
                    </div>
                  )}

                  {tab === "messages" && (
                    <div className="space-y-2">
                      {selectedTask.messages.map((m) => (
                        <div key={m.id} className="rounded-lg border border-navy-800 bg-navy-950/50 p-3 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-cyan-300">
                              {m.sender_agent_id} → {m.recipient_agent_id} ({m.message_type})
                            </span>
                            <span className="text-[10px] text-slate-500">{formatDateTime(m.created_at)}</span>
                          </div>
                          <p className="mt-1 text-slate-200">{m.content}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Verification Report */}
              {verification && (
                <Card>
                  <CardHeader className="flex items-center justify-between">
                    <div>
                      <h3 className="text-sm font-semibold text-white">
                        Independent Verification Report ({verification.verifier_agent_id} → {verification.subject_agent_id})
                      </h3>
                      <p className="text-xs text-slate-400">
                        Executed safely via <span className="font-mono">{verification.execution_mode}</span> (zero host exec/eval)
                      </p>
                    </div>
                    <StatusBadge status={verification.verdict} />
                  </CardHeader>
                  <CardContent className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <div>
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                        Deterministic Test Cases ({verification.tests_passed}/{verification.tests_total})
                      </h4>
                      <div className="space-y-1.5">
                        {verification.test_details.map((tc) => (
                          <div key={tc.name} className="flex items-start justify-between gap-2 rounded-lg border border-navy-800 bg-navy-950/50 px-3 py-2 text-xs">
                            <div className="flex items-start gap-2">
                              {tc.passed ? (
                                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                              ) : (
                                <XCircle className="h-4 w-4 text-red-400 shrink-0 mt-0.5" />
                              )}
                              <div>
                                <p className="font-mono text-slate-200">{tc.name}</p>
                                <p className="text-[11px] text-slate-400">{tc.detail}</p>
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                    <div>
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                        AST Static Security Checks
                      </h4>
                      <div className="space-y-1.5">
                        {verification.security_checks.map((sc) => (
                          <div key={sc.check} className="flex items-start gap-2 rounded-lg border border-navy-800 bg-navy-950/50 px-3 py-2 text-xs">
                            {sc.passed ? (
                              <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                            ) : (
                              <XCircle className="h-4 w-4 text-red-400 shrink-0 mt-0.5" />
                            )}
                            <div>
                              <p className="font-mono text-slate-200">{sc.check}</p>
                              <p className="text-[11px] text-slate-400">{sc.detail}</p>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}
            </>
          ) : (
            <Card className="p-10 text-center text-sm text-slate-400">Select or launch a task workflow.</Card>
          )}
        </div>
      </div>
    </div>
  );
}
