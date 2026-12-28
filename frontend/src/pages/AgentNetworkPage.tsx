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
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";
import { Badge, Card, SectionHeader } from "@/components/ui/primitives";

function AgentGraphNode({ data }: { data: { agent: Agent } }) {
  const ag = data.agent;
  const borderClass = ag.is_suspended
    ? "border-red-500 bg-red-950/40"
    : ag.is_malicious_sim
    ? "border-amber-500/70 bg-amber-950/25"
    : ag.verification_status === "verified"
    ? "border-cyan-500/60 bg-navy-900"
    : "border-slate-600 bg-navy-950";

  return (
    <div className={`min-w-[185px] rounded-xl border-2 px-3.5 py-2.5 shadow-xl ${borderClass}`}>
      <Handle type="target" position={Position.Left} className="!bg-cyan-400" />
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: ag.accent_color }} />
          <span className="text-xs font-bold text-white">{ag.name}</span>
        </div>
        {ag.verification_status === "verified" ? (
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
        ) : (
          <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
        )}
      </div>
      <p className="mt-0.5 text-[10px] text-slate-400 truncate">{ag.role_title}</p>
      <div className="mt-2 flex items-center justify-between text-[10px]">
        <span className="font-mono text-cyan-300">Rep {ag.reputation_score.toFixed(1)}</span>
        <span className={ag.is_suspended ? "text-red-300" : ag.trust_debt > 0 ? "text-amber-300" : "text-emerald-400"}>
          {ag.is_suspended ? "SUSPENDED" : ag.trust_debt > 0 ? `Debt ${ag.trust_debt.toFixed(0)}` : ag.availability_status}
        </span>
      </div>
      <Handle type="source" position={Position.Right} className="!bg-cyan-400" />
    </div>
  );
}

const nodeTypes = { agentNode: AgentGraphNode };

export function AgentNetworkPage({
  onSelectAgent,
  refreshKey,
}: {
  onSelectAgent: (id: string) => void;
  refreshKey: number;
}) {
  const [graphData, setGraphData] = useState<{ nodes: Agent[]; edges: any[] } | null>(null);

  useEffect(() => {
    api.getNetworkGraph().then(setGraphData).catch(console.error);
  }, [refreshKey]);

  const { nodes, edges } = useMemo(() => {
    if (!graphData) return { nodes: [] as Node[], edges: [] as Edge[] };

    const core = graphData.nodes.filter((a) => !a.is_malicious_sim);
    const sim = graphData.nodes.filter((a) => a.is_malicious_sim);

    const laidOut: Node[] = [];
    core.forEach((ag, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      laidOut.push({
        id: ag.id,
        type: "agentNode",
        position: { x: 80 + col * 290, y: 80 + row * 170 },
        data: { agent: ag },
      });
    });
    sim.forEach((ag, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      laidOut.push({
        id: ag.id,
        type: "agentNode",
        position: { x: 80 + col * 290, y: 440 + row * 150 },
        data: { agent: ag },
      });
    });

    const rfEdges: Edge[] = graphData.edges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      animated: e.kind === "collaboration",
      style: {
        stroke: e.kind === "collaboration" ? "#06b6d4" : "#10b981",
        strokeWidth: e.kind === "collaboration" ? 2 : 1.5,
        strokeDasharray: e.kind === "trust_review" ? "5 4" : undefined,
      },
      labelStyle: { fill: "#cbd5e1", fontSize: 10, fontWeight: 600 },
      labelBgStyle: { fill: "#0b1324", fillOpacity: 0.9 },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: e.kind === "collaboration" ? "#06b6d4" : "#10b981",
      },
    }));

    return { nodes: laidOut, edges: rfEdges };
  }, [graphData]);

  return (
    <div className="space-y-4">
      <SectionHeader
        title="Interactive Agent Network"
        subtitle="Click any agent node to inspect its cryptographic digital passport, permissions, and trust history."
        action={
          <div className="flex items-center gap-2">
            <Badge variant="cyan">Solid = Collaboration</Badge>
            <Badge variant="emerald">Dashed = Verified Review</Badge>
            <Badge variant="amber">Amber = Attack Sim</Badge>
          </div>
        }
      />
      <Card className="h-[680px] overflow-hidden">
        {graphData ? (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            fitView
            onNodeClick={(_evt, node) => onSelectAgent(node.id)}
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#1f3255" gap={24} size={1} />
            <Controls />
          </ReactFlow>
        ) : (
          <div className="flex h-full items-center justify-center text-sm text-slate-400">
            Building network topology…
          </div>
        )}
      </Card>
    </div>
  );
}
