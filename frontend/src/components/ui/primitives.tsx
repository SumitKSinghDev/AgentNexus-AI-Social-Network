import React from "react";
import { cn } from "@/lib/utils";

export function Card({
  className,
  children,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "rounded-xl border border-navy-700/70 bg-navy-900/75 backdrop-blur-sm shadow-lg shadow-black/25",
        className
      )}
      {...props}
    >
      {children}
    </div>
  );
}

export function CardHeader({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return <div className={cn("px-5 py-4 border-b border-navy-700/60", className)}>{children}</div>;
}

export function CardContent({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return <div className={cn("p-5", className)}>{children}</div>;
}

type BadgeVariant = "default" | "cyan" | "emerald" | "amber" | "red" | "slate" | "blue";

const badgeVariants: Record<BadgeVariant, string> = {
  default: "bg-navy-800 text-slate-200 border-navy-700",
  cyan: "bg-cyan-500/10 text-cyan-300 border-cyan-500/30",
  blue: "bg-blue-500/10 text-blue-300 border-blue-500/30",
  emerald: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  amber: "bg-amber-500/10 text-amber-300 border-amber-500/30",
  red: "bg-red-500/10 text-red-300 border-red-500/30",
  slate: "bg-slate-500/10 text-slate-300 border-slate-500/30",
};

export function Badge({
  variant = "default",
  className,
  children,
}: {
  variant?: BadgeVariant;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-medium tracking-wide",
        badgeVariants[variant],
        className
      )}
    >
      {children}
    </span>
  );
}

type ButtonVariant = "primary" | "secondary" | "danger" | "emerald" | "ghost";

const buttonVariants: Record<ButtonVariant, string> = {
  primary:
    "bg-gradient-to-r from-cyan-500 to-blue-600 text-white hover:from-cyan-400 hover:to-blue-500 border border-cyan-400/30 shadow-glow",
  secondary:
    "bg-navy-800 text-slate-100 hover:bg-navy-700 border border-navy-700/90",
  danger:
    "bg-red-600/90 text-white hover:bg-red-500 border border-red-400/40 shadow-glow-red",
  emerald:
    "bg-emerald-600/90 text-white hover:bg-emerald-500 border border-emerald-400/30 shadow-glow-emerald",
  ghost: "bg-transparent text-slate-300 hover:bg-navy-800 hover:text-white border border-transparent",
};

export function Button({
  variant = "secondary",
  size = "md",
  className,
  children,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: "sm" | "md" | "lg";
}) {
  const sizes = {
    sm: "px-2.5 py-1.5 text-xs",
    md: "px-3.5 py-2 text-sm",
    lg: "px-5 py-2.5 text-sm font-semibold",
  };
  return (
    <button
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-all duration-150 disabled:opacity-50 disabled:cursor-not-allowed",
        buttonVariants[variant],
        sizes[size],
        className
      )}
      {...props}
    >
      {children}
    </button>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const s = (status || "").toLowerCase();
  if (["verified", "approved", "completed", "available", "defended", "none"].includes(s)) {
    return <Badge variant="emerald">{status}</Badge>;
  }
  if (["running", "active", "informational"].includes(s)) {
    return <Badge variant="cyan">{status}</Badge>;
  }
  if (["pending", "paused", "busy", "elevated_review", "partial", "flagged"].includes(s)) {
    return <Badge variant="amber">{status.replace("_", " ")}</Badge>;
  }
  if (["rejected", "failed", "suspended", "breached", "cancelled", "restricted", "quarantined", "revoked", "denied"].includes(s)) {
    return <Badge variant="red">{status.replace("_", " ")}</Badge>;
  }
  return <Badge variant="slate">{status}</Badge>;
}

export function SectionHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between mb-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
      </div>
      {action && <div className="flex items-center gap-2 flex-wrap">{action}</div>}
    </div>
  );
}

export function MetricCard({
  label,
  value,
  hint,
  icon,
  tone = "cyan",
}: {
  label: string;
  value: string | number;
  hint?: string;
  icon: React.ReactNode;
  tone?: "cyan" | "emerald" | "amber" | "red" | "blue";
}) {
  const toneStyles = {
    cyan: "text-cyan-400 bg-cyan-500/10 border-cyan-500/20",
    blue: "text-blue-400 bg-blue-500/10 border-blue-500/20",
    emerald: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    amber: "text-amber-400 bg-amber-500/10 border-amber-500/20",
    red: "text-red-400 bg-red-500/10 border-red-500/20",
  };
  return (
    <Card className="p-4 hover:border-navy-600 transition-colors">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-white">{value}</p>
          {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
        </div>
        <div className={cn("rounded-lg border p-2.5", toneStyles[tone])}>{icon}</div>
      </div>
    </Card>
  );
}

export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="rounded-xl border border-dashed border-navy-700 bg-navy-900/40 p-8 text-center">
      <p className="text-sm font-semibold text-slate-200">{title}</p>
      <p className="mt-1 text-xs text-slate-400">{description}</p>
    </div>
  );
}
