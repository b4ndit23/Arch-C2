// Small shared display bits for ARCH-C2 panels.
// Everything is styled with the palette tokens from index.css.

import type { ReactNode } from "react";

import { ProgressBar } from "@/components/dithercn/progress-bar";
import type { DitherColor } from "@/lib/dither";
import type { Severity } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Accent tone names shared by the shell, Panel and Bits. */
export type Tone = "cyan" | "pink" | "amber" | "mint" | "violet" | "danger" | "muted";

export const TONE_TEXT: Record<Tone, string> = {
  amber: "text-amber",
  cyan: "text-cyan",
  danger: "text-danger",
  mint: "text-mint",
  muted: "text-muted-foreground",
  pink: "text-pink",
  violet: "text-violet",
};

export const TONE_BG: Record<Tone, string> = {
  amber: "bg-amber",
  cyan: "bg-cyan",
  danger: "bg-danger",
  mint: "bg-mint",
  muted: "bg-muted-foreground",
  pink: "bg-pink",
  violet: "bg-violet",
};

export const TONE_BORDER: Record<Tone, string> = {
  amber: "border-amber",
  cyan: "border-cyan",
  danger: "border-danger",
  mint: "border-mint",
  muted: "border-muted-foreground",
  pink: "border-pink",
  violet: "border-violet",
};

export const TONE_CHIP: Record<Tone, string> = {
  amber: "border-amber/40 bg-amber/10 text-amber",
  cyan: "border-cyan/40 bg-cyan/10 text-cyan",
  danger: "border-danger/40 bg-danger/10 text-danger",
  mint: "border-mint/40 bg-mint/10 text-mint",
  muted: "border-edge bg-panel-2 text-muted-foreground",
  pink: "border-pink/40 bg-pink/10 text-pink",
  violet: "border-violet/40 bg-violet/10 text-violet",
};

const SEVERITY_LOOK: Record<Severity, { label: string; tone: Tone }> = {
  crit: { label: "CRIT", tone: "danger" },
  warn: { label: "WARN", tone: "amber" },
  info: { label: "INFO", tone: "cyan" },
  ok: { label: "OK", tone: "mint" },
};

export interface SeverityBadgeProps {
  severity: Severity;
  /** Optional count appended after the label (e.g. findings count). */
  count?: number | null;
  title?: string;
  className?: string;
}

/** `● CRIT 2` style chip, coloured by finding severity. */
export function SeverityBadge({ severity, count, title, className }: SeverityBadgeProps) {
  const look = SEVERITY_LOOK[severity] ?? { label: String(severity ?? "?").toUpperCase(), tone: "muted" as Tone };
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1 rounded-[2px] border px-1.5 py-[2px] text-[10px] font-medium uppercase leading-none tracking-[0.12em] tabular-nums",
        TONE_CHIP[look.tone],
        className,
      )}
    >
      <span aria-hidden className={cn("size-[5px] rounded-full", TONE_BG[look.tone])} />
      {look.label}
      {typeof count === "number" ? <span className="ml-0.5 opacity-80">{count}</span> : null}
    </span>
  );
}

export interface KVProps {
  label: ReactNode;
  value: ReactNode;
  tone?: Tone;
  title?: string;
  className?: string;
}

/** One key/value line: muted uppercase label on the left, value right-aligned. */
export function KV({ label, value, tone, title, className }: KVProps) {
  return (
    <div
      className={cn(
        "flex items-baseline justify-between gap-3 py-[3px] text-[11.5px] leading-tight",
        className,
      )}
    >
      <span className="shrink-0 text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
        {label}
      </span>
      <span
        title={title ?? (typeof value === "string" ? value : undefined)}
        className={cn("min-w-0 truncate text-right tabular-nums text-fg", tone && TONE_TEXT[tone])}
      >
        {value}
      </span>
    </div>
  );
}

export interface BarProps {
  /** 0–100; clamped and NaN-safe. */
  percent: number;
  tone?: Tone;
  title?: string;
  className?: string;
}

const BAR_COLOR: Record<Tone, DitherColor> = {
  amber: "--chart-3",
  cyan: "--chart-1",
  danger: "--destructive",
  mint: "--chart-4",
  muted: "--muted-foreground",
  pink: "--chart-2",
  violet: "--chart-5",
};

/** Dithered progress meter (dithercn ProgressBar) for percentages. */
export function Bar({ percent, tone = "cyan", title, className }: BarProps) {
  const value = Number.isFinite(percent) ? Math.min(100, Math.max(0, percent)) : 0;
  return (
    <ProgressBar
      label={title ?? "usage"}
      value={value}
      max={100}
      valueText={`${Math.round(value)}%`}
      aria-valuenow={Math.round(value)}
      hideLabel
      size="sm"
      color={BAR_COLOR[tone]}
      title={title}
      className={cn("rounded-[1px]", className)}
    />
  );
}

export interface TagProps {
  children: ReactNode;
  tone?: Tone;
  title?: string;
  className?: string;
}

/** Small bordered label chip. Neutral unless a tone is given. */
export function Tag({ children, tone, title, className }: TagProps) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1 rounded-[2px] border px-1.5 py-[2px] text-[10px] uppercase leading-none tracking-[0.12em]",
        tone ? TONE_CHIP[tone] : "border-edge bg-panel-2 text-muted-foreground",
        className,
      )}
    >
      {children}
    </span>
  );
}

export interface SectionTitleProps {
  children: ReactNode;
  right?: ReactNode;
  tone?: Tone;
  className?: string;
}

/** Sub-section header: accent tick, uppercase title, hairline, optional right slot. */
export function SectionTitle({ children, right, tone = "cyan", className }: SectionTitleProps) {
  return (
    <div className={cn("mb-2 flex items-center gap-2", className)}>
      <span aria-hidden className={cn("h-3 w-[3px] shrink-0", TONE_BG[tone])} />
      <h3 className="whitespace-nowrap text-[10.5px] font-medium uppercase tracking-[0.2em] text-fg/85">
        {children}
      </h3>
      <span aria-hidden className="h-px min-w-2 flex-1 bg-edge" />
      {right ? (
        <div className="shrink-0 text-[10px] leading-none text-muted-foreground">{right}</div>
      ) : null}
    </div>
  );
}

export interface StatProps {
  label: ReactNode;
  value: ReactNode;
  hint?: ReactNode;
  tone?: Tone;
  title?: string;
  className?: string;
}

/** Compact stat: muted label, tabular value, optional hint line. */
export function Stat({ label, value, hint, tone, title, className }: StatProps) {
  return (
    <div className={cn("min-w-0", className)} title={title}>
      <div className="truncate text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
        {label}
      </div>
      <div
        className={cn(
          "mt-0.5 truncate text-[15px] font-medium leading-tight tabular-nums text-fg",
          tone && TONE_TEXT[tone],
        )}
      >
        {value}
      </div>
      {hint ? (
        <div className="mt-0.5 truncate text-[10px] leading-tight text-muted-foreground">{hint}</div>
      ) : null}
    </div>
  );
}
