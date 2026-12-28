import React, { useEffect, useMemo, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { CheckCircle2, FileCheck2, GitFork, ShieldCheck, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import type { AuditEntry, TaskSummary } from "@/lib/types";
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

const NODE_STYLE_BY_TYPE: Record<string, string> = {
  task: "border-blue-500/70 bg-blue-950/40",
  agent: "border-cyan-500/70 bg-navy-900",
  contribution: "border-indigo-400/70 bg-indigo-950/40",
  verification: "border-emerald-500/70 bg-emerald-950/35",
  reputation: "border-amber-500/70 bg-amber-950/30",
};

function EvidenceNode({ data }: { data: { item: any } }) {
  const n = data.item;
  const style = NODE_STYLE_BY_TYPE[n.type] || "border-slate-600 bg-navy-900";
  return (
    <div className={`min-w-[180px] max-w-[230px] rounded-xl border-2 px-3 py-2 shadow-xl ${style}`}>
      <Handle type="target" position={Position.Left} className="!bg-cyan-400" />
      <p className="text-[9px] font-bold uppercase tracking-widest text-slate-400">{n.type}</p>
      <p className="text-xs font-bold text-white truncate mt-0.5">{n.label}</p>
      <p className="text-[10px] font-mono text-slate-300 truncate mt-0.5">{n.subtitle}</p>
      <Handle type="source" position={Position.Right} className="!bg-cyan-400" />
    </div>
  );
}

const nodeTypes = { evidenceNode: EvidenceNode };

export function EvidenceExplorerPage({ refreshKey }: { refreshKey: number }) {
  const [tasks, setTasks] = useState<TaskSummary[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string>("");
  const [evidence, setEvidence] = useState<any>(null);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [chainResult, setChainResult] = useState<any>(null);
  const [integrityResult, setIntegrityResult] = useState<any>(null);
  const [verifying, setVerifying] = useState(false);
  const [checkingIntegrity, setCheckingIntegrity] = useState(false);

  useEffect(() => {
    api.getTasks().then((list) => {
      setTasks(list);
      if (!selectedTaskId && list.length > 0) setSelectedTaskId(list[0].id);
    });
    api.getAudit(60).then(setAuditLogs).catch(console.error);
  }, [refreshKey]);

  useEffect(() => {
    if (!selectedTaskId) return;
    setSelectedNode(null);
    setIntegrityResult(null);
    api.getTaskEvidence(selectedTaskId).then(setEvidence).catch(console.error);
  }, [selectedTaskId, refreshKey]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    try {
      const res = await api.verifyAudit();
      setChainResult(res);
    } finally {
      setVerifying(false);
    }
  };

  const handleVerifyContributions = async () => {
    if (!selectedTaskId) return;
    setCheckingIntegrity(true);
    try {
      const res = await api.checkTaskIntegrity(selectedTaskId);
      setIntegrityResult(res);
    } finally {
      setCheckingIntegrity(false);
    }
  };

  const { nodes, edges } = useMemo(() => {
    if (!evidence) return { nodes: [] as Node[], edges: [] as Edge[] };
    const cols: Record<string, number> = { task: 0, agent: 1, contribution: 2, verification: 3, reputation: 4 };
    const rowCounter: Record<number, number> = { 0: 0, 1: 0, 2: 0, 3: 0, 4: 0 };

    const rfNodes: Node[] = evidence.nodes.map((n: any) => {
      const col = cols[n.type] ?? 2;
      const row = rowCounter[col] ?? 0;
      rowCounter[col] = row + 1;
      return {
        id: n.id,
        type: "evidenceNode",
        position: { x: 40 + col * 270, y: 50 + row * 120 },
        data: { item: n },
      };
    });

    const rfEdges: Edge[] = evidence.edges.map((e: any) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      animated: e.label === "parent_hash",
      style: { stroke: "#38bdf8", strokeWidth: 1.5 },
      labelStyle: { fill: "#94a3b8", fontSize: 9 },
      labelBgStyle: { fill: "#050912", fillOpacity: 0.85 },
      markerEnd: { type: MarkerType.ArrowClosed, color: "#38bdf8" },
    }));

    return { nodes: rfNodes, edges: rfEdges };
  }, [evidence]);

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Evidence Explorer & Proof-of-Contribution Graph"
        subtitle="Trace every reputation change back to cryptographically signed contributions, artifact hashes, and independent verifications."
        action={
          <>
            <Button variant="primary" size="sm" disabled={checkingIntegrity || !selectedTaskId} onClick={handleVerifyContributions}>
              <FileCheck2 className="h-4 w-4" />
              {checkingIntegrity ? "Checking Artifacts…" : "Verify Contribution Integrity"}
            </Button>
            <Button variant="emerald" size="sm" disabled={verifying} onClick={handleVerifyChain}>
              <ShieldCheck className="h-4 w-4" />
              {verifying ? "Verifying SHA-256 Chain…" : "Verify Audit Hash Chain"}
            </Button>
          </>
        }
      />

      {integrityResult && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs flex items-start gap-3 ${
            integrityResult.valid
              ? "border-emerald-500/35 bg-emerald-950/30 text-emerald-200"
              : "border-red-500/40 bg-red-950/40 text-red-200"
          }`}
        >
          {integrityResult.valid ? (
            <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />
          ) : (
            <XCircle className="h-5 w-5 text-red-400 shrink-0" />
          )}
          <div>
            <p className="font-semibold">
              {integrityResult.valid
                ? `Contribution Integrity VERIFIED (${integrityResult.valid_count}/${integrityResult.total_contributions} signed artifacts intact).`
                : `CONTRIBUTION TAMPERING DETECTED (${integrityResult.tampered_count} invalid artifact(s))!`}
            </p>
            <p className="mt-0.5 text-[11px] opacity-85">{integrityResult.note}</p>
          </div>
        </div>
      )}

      {chainResult && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs flex items-start gap-3 ${
            chainResult.valid
              ? "border-emerald-500/35 bg-emerald-950/30 text-emerald-200"
              : "border-red-500/40 bg-red-950/40 text-red-200"
          }`}
        >
          {chainResult.valid ? (
            <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />
          ) : (
            <XCircle className="h-5 w-5 text-red-400 shrink-0" />
          )}
          <div>
            <p className="font-semibold">
              {chainResult.valid
                ? `Integrity VERIFIED across ${chainResult.total_entries} audit entries.`
                : `TAMPERING DETECTED in ${chainResult.broken_entries.length} entry/entries!`}
            </p>
            <p className="mt-0.5 text-[11px] opacity-85">{chainResult.integrity_note}</p>
            <p className="mt-1 font-mono text-[10px] opacity-75">Head hash: {chainResult.head_hash}</p>
          </div>
        </div>
      )}

      {/* Task Selector */}
      <Card>
        <CardContent className="flex flex-col sm:flex-row sm:items-center gap-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300 shrink-0">
            <GitFork className="h-4 w-4" /> Select Task Graph:
          </div>
          <select
            value={selectedTaskId}
            onChange={(e) => setSelectedTaskId(e.target.value)}
            className="flex-1 rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white"
          >
            {tasks.map((t) => (
              <option key={t.id} value={t.id}>
                {t.title} ({t.id}) — {t.status}
              </option>
            ))}
          </select>
        </CardContent>
      </Card>

      {/* React Flow PCG + Node Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <Card className="xl:col-span-2 h-[540px] overflow-hidden">
          {evidence ? (
            <ReactFlow
              nodes={nodes}
              edges={edges}
              nodeTypes={nodeTypes}
              fitView
              onNodeClick={(_evt, node) => setSelectedNode(node.data.item)}
              proOptions={{ hideAttribution: true }}
            >
              <Background color="#1f3255" gap={24} size={1} />
              <Controls />
            </ReactFlow>
          ) : (
            <div className="flex h-full items-center justify-center text-sm text-slate-400">Loading graph…</div>
          )}
        </Card>

        <Card className="h-[540px] flex flex-col">
          <CardHeader>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <FileCheck2 className="h-4 w-4 text-cyan-400" /> Evidence Node Inspector
            </h3>
          </CardHeader>
          <CardContent className="flex-1 overflow-y-auto text-xs space-y-3">
            {selectedNode ? (
              <>
                <div className="flex items-center gap-2">
                  <Badge variant="cyan">{selectedNode.type}</Badge>
                  <StatusBadge status={selectedNode.status} />
                </div>
                <p className="text-sm font-bold text-white">{selectedNode.label}</p>
                <p className="font-mono text-[11px] text-slate-400">{selectedNode.subtitle}</p>
                <pre className="rounded-lg border border-navy-800 bg-obsidian p-3 font-mono text-[10px] text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">
                  {JSON.stringify(selectedNode.data, null, 2)}
                </pre>
              </>
            ) : (
              <p className="text-slate-400 py-8 text-center">
                Click any node in the Proof-of-Contribution Graph to inspect its SHA-256 artifact hash, Ed25519 signature,
                parent link, and verification details.
              </p>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Hash-Chained Audit Log */}
      <Card>
        <CardHeader className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">Tamper-Evident Audit Log (SHA-256 Hash Chain)</h2>
            <p className="text-xs text-slate-400">
              Tamper-evident single-node hash chain — not a distributed immutable blockchain ledger.
            </p>
          </div>
          <Badge variant="slate">{auditLogs.length} latest rows</Badge>
        </CardHeader>
        <CardContent className="overflow-x-auto p-0 max-h-96 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-navy-800 bg-navy-950/70 text-[10px] uppercase tracking-wider text-slate-400 sticky top-0">
              <tr>
                <th className="px-4 py-2.5">Seq</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Actor</th>
                <th className="px-4 py-2.5">Prev Hash</th>
                <th className="px-4 py-2.5">Entry Hash</th>
                <th className="px-4 py-2.5">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-800/70 font-mono text-[11px]">
              {auditLogs.map((row) => (
                <tr key={row.event_id} className="hover:bg-navy-800/40">
                  <td className="px-4 py-2 text-slate-400">#{row.seq}</td>
                  <td className="px-4 py-2 text-cyan-300">{row.action}</td>
                  <td className="px-4 py-2 text-slate-200">{row.actor_id}</td>
                  <td className="px-4 py-2 text-slate-500">{row.prev_hash.slice(0, 10)}…</td>
                  <td className="px-4 py-2 text-emerald-300">{row.entry_hash.slice(0, 10)}…</td>
                  <td className="px-4 py-2 text-slate-400 font-sans text-[11px]">{formatDateTime(row.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
