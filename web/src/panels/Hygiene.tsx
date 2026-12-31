// HYGIENE — storage scan, cache/disk bars and the on-demand cleanup plan
// (dry-run planning is read-only; cleanup.run is gated behind a confirm step
// and never fires automatically).

import { useCallback, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

import { Bar, SectionTitle, Stat, Tag } from "@/components/Bits";
import { Panel } from "@/components/Panel";
import { DonutChart } from "@/components/dithercn/donut-chart";
import { apiGet, apiPost, useApi } from "@/lib/api";
import { DASH, humanBytes, relTime, shortTime } from "@/lib/format";
import type {
  ActionResult,
  CleanupItem,
  CleanupPlanData,
  CleanupRunData,
  JournalScopeInfo,
  StorageData,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const TH =
  "whitespace-nowrap px-2 py-1 text-left text-[9.5px] font-medium uppercase tracking-[0.14em] text-muted-foreground";
const TD = "px-2 py-[5px] align-top text-[10.5px] leading-snug";

const BTN =
  "inline-flex items-center gap-1.5 rounded-[2px] border px-2 py-1 text-[10px] uppercase leading-none tracking-[0.16em] transition-colors disabled:cursor-not-allowed disabled:opacity-40";
const BTN_CYAN = "border-cyan/40 bg-cyan/10 text-cyan hover:bg-cyan/20";
const BTN_MINT = "border-mint/40 bg-mint/10 text-mint hover:bg-mint/20";
const BTN_DANGER = "border-danger/50 bg-danger/15 text-danger hover:bg-danger/25";
const BTN_GHOST = "border-edge text-muted-foreground hover:border-fg/30 hover:text-fg";

// Cleanup ids with an automated, argv-only runner in cleanup.py (contract with
// AUTOMATED_RUNNERS). Everything else is manual-only: the UI still lets you
// select it, but RUN SELECTED never sends root/manual ids — each row command
// has its own COPY button, and any CLI refusal is shown with its command and a
// copy button.
const EXECUTABLE_CLEANUP_IDS = new Set([
  "trash.old",
  "cache.thumbnails",
  "cache.pnpm_store",
]);

/** Per-item result row (new shape) plus the legacy `applied` row keys. */
type CleanupResultRow = {
  id: string;
  label?: string;
  status?: "applied" | "refused" | "skipped";
  bytes_before?: number;
  bytes_after?: number;
  freed_bytes?: number;
  error?: string | null;
  command?: string;
  bytes_freed?: number;
  ok?: boolean;
  detail?: string;
};

type CleanupRunDataExt = Omit<CleanupRunData, "applied"> & {
  applied: CleanupResultRow[];
  results?: CleanupResultRow[];
};

/** Journal suggestion plus optional fields added by storage.py (forward-compatible). */
type JournalSuggestionExt = {
  id: string;
  scope: string;
  label: string;
  command: string;
  requires_root: boolean;
  plan_only: boolean;
  cleanup_id?: string | null;
  executable?: boolean;
};

/** Normalize a cleanup.run result row (new `results` or legacy `applied`). */
function resultRow(row: CleanupResultRow): Required<Pick<CleanupResultRow, "id" | "status" | "freed_bytes">> &
  CleanupResultRow {
  const status = row.status ?? (row.ok === false ? "skipped" : "applied");
  return {
    ...row,
    status,
    label: row.label ?? row.id,
    freed_bytes: row.freed_bytes ?? row.bytes_freed ?? 0,
  };
}

function CopyButton({ text, label = "COPY" }: { text: string; label?: string }) {
  const [state, setState] = useState<"idle" | "ok" | "err">("idle");
  const copy = async (): Promise<void> => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(text);
      setState("ok");
    } catch {
      setState("err");
    }
    window.setTimeout(() => setState("idle"), 1500);
  };
  return (
    <button
      type="button"
      onClick={() => void copy()}
      title={`copy command: ${text}`}
      className={cn(
        BTN,
        "shrink-0 px-1.5 py-[3px] text-[9px] tracking-[0.12em]",
        state === "err" ? BTN_DANGER : BTN_GHOST,
      )}
    >
      {state === "ok" ? "COPIED" : state === "err" ? "NO CLIPBOARD" : label}
    </button>
  );
}

/**
 * Calm, collapsed-by-default note list for permission-limited probes. These are
 * notes, not errors: one muted strip instead of a wall of amber alerts.
 */
function NotesStrip({ label, notes }: { label: string; notes: string[] }) {
  const [open, setOpen] = useState(false);
  if (notes.length === 0) return null;
  return (
    <div className="rounded-[2px] border border-edge bg-panel-2">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        className="flex w-full items-center gap-1.5 px-2 py-1 text-left text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground transition-colors hover:text-fg"
      >
        <span aria-hidden className="text-[9px]">
          {open ? "▾" : "▸"}
        </span>
        <span>
          {label} ({notes.length})
        </span>
        <span className="ml-auto hidden normal-case tracking-normal text-[9px] text-muted-foreground/60 sm:inline">
          {open ? "hide notes" : "permission-limited probes · notes, not errors"}
        </span>
      </button>
      {open ? (
        <ul className="space-y-1 border-t border-edge/60 px-2.5 py-1.5">
          {notes.map((note, index) => (
            <li
              key={`${index}-${note}`}
              className="flex items-start gap-1.5 text-[10px] leading-snug text-muted-foreground"
            >
              <span aria-hidden className="shrink-0 text-muted-foreground/50">
                ·
              </span>
              <span className="min-w-0 break-words">{note}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function useNowTick(ms: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), ms);
    return () => window.clearInterval(timer);
  }, [ms]);
  return now;
}

function PanelNote({
  children,
  tone = "amber",
}: {
  children: ReactNode;
  tone?: "amber" | "danger" | "mint";
}) {
  const look =
    tone === "danger"
      ? "border-danger/35 bg-danger-soft text-danger"
      : tone === "mint"
        ? "border-mint/30 bg-mint-soft text-mint"
        : "border-amber/30 bg-amber-soft text-amber";
  return (
    <div
      role={tone === "danger" ? "alert" : undefined}
      className={cn(
        "flex items-start gap-1.5 rounded-[2px] border px-2 py-1.5 text-[10px] leading-snug",
        look,
      )}
    >
      <span aria-hidden className="font-semibold">
        !
      </span>
      <span className="min-w-0 break-words">{children}</span>
    </div>
  );
}

const CACHE_LABELS: Record<string, string> = {
  pacman: "PACMAN",
  journal: "JOURNAL",
  trash: "TRASH",
  thumb: "THUMBNAILS",
  pip_cache: "PIP CACHE",
  npm_cache: "NPM CACHE",
  pnpm_store: "PNPM STORE",
  hermes_cache: "HERMES CACHE",
};

function cacheLabel(key: string): string {
  const base = key.replace(/_bytes$/, "");
  return CACHE_LABELS[base] ?? base.replace(/_/g, " ").toUpperCase();
}

function diskTone(percent: number): "danger" | "amber" | "mint" {
  if (percent >= 90) return "danger";
  if (percent >= 75) return "amber";
  return "mint";
}

function SumLine({ label, value, tone }: { label: string; value: ReactNode; tone?: "mint" | "amber" | "danger" }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-[3px] text-[10.5px]">
      <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">{label}</span>
      <span
        className={cn(
          "tabular-nums text-fg",
          tone === "mint" && "text-mint",
          tone === "amber" && "text-amber",
          tone === "danger" && "text-danger",
        )}
      >
        {value}
      </span>
    </div>
  );
}

function relativeLogPath(root: string, path: string): string {
  const prefix = root.endsWith("/") ? root : `${root}/`;
  return path.startsWith(prefix) ? path.slice(prefix.length) : path;
}

function JournalScopeRow({
  label,
  scope,
  color,
  tone,
  share,
  now,
}: {
  label: string;
  scope: JournalScopeInfo | null | undefined;
  color: string;
  tone: "cyan" | "amber" | "mint";
  /** Share of the donut total (0..100) for the bar. */
  share: number;
  now: number;
}) {
  if (!scope) {
    return (
      <div className="border-b border-edge/40 pb-1.5 last:border-b-0 last:pb-0">
        <div className="flex items-baseline justify-between gap-2">
          <span className="flex items-center gap-1.5 text-[10px] uppercase tracking-[0.12em] text-fg/85">
            <span aria-hidden className="size-2 shrink-0 rounded-[1px]" style={{ background: `var(${color})` }} />
            {label}
            <span className="normal-case tracking-normal text-muted-foreground/70">unavailable</span>
          </span>
          <span className="text-[10.5px] tabular-nums text-muted-foreground/70">{DASH}</span>
        </div>
        <Bar percent={0} tone={tone} className="mt-1" title={`${label} unavailable`} />
      </div>
    );
  }
  const sizeTitle =
    scope.bytes == null
      ? "journalctl --disk-usage unavailable"
      : `journalctl --disk-usage${scope.file_count != null ? ` · ${scope.file_count} files` : ""}${
          scope.file_bytes != null ? ` · ${humanBytes(scope.file_bytes)} sum of file sizes (stat)` : ""
        }`;
  const metaTitle = [
    scope.file_count != null ? `${scope.file_count} files` : null,
    scope.archived_count != null ? `${scope.archived_count} archived` : null,
    scope.boots != null ? `${scope.boots} boots` : null,
    scope.writable ? "writable" : "not writable",
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <div className="border-b border-edge/30 pb-1.5 last:border-b-0 last:pb-0">
      <div className="flex items-baseline gap-2">
        <span
          className="flex min-w-0 items-center gap-1.5 text-[10px] uppercase tracking-[0.12em] text-fg/85"
          title={scope.dirs.length > 0 ? scope.dirs.join(" · ") : undefined}
        >
          <span aria-hidden className="size-2 shrink-0 rounded-[1px]" style={{ background: `var(${color})` }} />
          <span className="truncate">{label}</span>
        </span>
        <span
          className={cn(
            "ml-auto shrink-0 text-[10.5px] tabular-nums",
            scope.bytes == null ? "text-muted-foreground/70" : "text-fg",
          )}
          title={sizeTitle}
        >
          {humanBytes(scope.bytes)}
        </span>
      </div>
      <Bar percent={share} tone={tone} className="mt-1" title={sizeTitle} />
      <div
        className="mt-1 flex flex-wrap items-center gap-x-2 text-[9.5px] tabular-nums text-muted-foreground"
        title={metaTitle}
      >
        <span>{scope.file_count != null ? `${scope.file_count} files` : "files n/a"}</span>
        {scope.boots != null ? <span>{scope.boots} boots</span> : null}
        <span className="ml-auto" title={scope.oldest_mtime ?? undefined}>
          newest {relTime(scope.newest_mtime, now)}
        </span>
      </div>
    </div>
  );
}

function JournalSuggestionRow({
  suggestion,
  rowResult,
  canRun,
  runBusy,
  confirming,
  onAskRun,
  onConfirmRun,
  onCancelRun,
}: {
  suggestion: JournalSuggestionExt;
  rowResult: CleanupResultRow | null;
  canRun: boolean;
  runBusy: boolean;
  confirming: boolean;
  onAskRun: () => void;
  onConfirmRun: () => void;
  onCancelRun: () => void;
}) {
  return (
    <div className="border-b border-edge/30 pb-1.5 last:border-b-0 last:pb-0">
      <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-1">
        <span className="text-[10px] font-medium text-fg">{suggestion.label}</span>
        {suggestion.requires_root ? (
          <Tag tone="danger">needs root</Tag>
        ) : (
          <Tag tone="mint">no root</Tag>
        )}
      </div>
      <div className="mt-1 flex items-start gap-1.5">
        <code className="min-w-0 flex-1 break-all rounded-[2px] border border-edge bg-bg px-1.5 py-1 font-mono text-[10px] leading-snug text-fg/80">
          {suggestion.command}
        </code>
        <div className="flex shrink-0 flex-col items-end gap-1">
          {canRun ? (
            confirming ? (
              <>
                <button
                  type="button"
                  onClick={onConfirmRun}
                  disabled={runBusy}
                  className={cn(BTN, BTN_DANGER)}
                >
                  {runBusy ? <span className="blink">running…</span> : "CONFIRM RUN"}
                </button>
                <button
                  type="button"
                  onClick={onCancelRun}
                  disabled={runBusy}
                  className={cn(BTN, BTN_GHOST)}
                >
                  CANCEL
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={onAskRun}
                disabled={runBusy}
                title={`run cleanup.run --yes --id ${suggestion.cleanup_id ?? suggestion.id} (inline two-click confirm)`}
                className={cn(BTN, BTN_MINT)}
              >
                RUN
              </button>
            )
          ) : (
            <CopyButton text={suggestion.command} label="COPY CMD" />
          )}
        </div>
      </div>
      {rowResult ? (
        <div
          className={cn(
            "mt-1 text-[9.5px] tabular-nums",
            rowResult.status === "applied" && rowResult.ok !== false
              ? "text-mint"
              : rowResult.status === "refused"
                ? "text-amber"
                : "text-danger",
          )}
        >
          {rowResult.status === "applied" && rowResult.ok !== false
            ? `applied · freed ${humanBytes(rowResult.freed_bytes)}`
            : `${rowResult.status ?? "failed"} · ${rowResult.error ?? rowResult.detail ?? "no detail"}`}
        </div>
      ) : null}
    </div>
  );
}

export default function Hygiene() {
  const now = useNowTick(15000);
  // Quick scan only on mount and poll (60s). Deep scan is strictly explicit:
  // the DEEP SCAN button fetches /api/storage?deep=1 and keeps the quick data
  // on screen while it runs; polling never touches deep=1.
  const storage = useApi<StorageData>("/api/storage", { refreshMs: 60000 });
  const [deepData, setDeepData] = useState<StorageData | null>(null);
  const [deepBusy, setDeepBusy] = useState(false);
  const [deepErr, setDeepErr] = useState<string | null>(null);
  const [quickBusy, setQuickBusy] = useState(false);
  const [quickErr, setQuickErr] = useState<string | null>(null);
  const data = deepData ?? storage.data;

  // QUICK SCAN is the same probe the panel polls every 60 s, run on demand:
  // fresh=1 bypasses the server's 60 s quick cache so the snapshot really
  // advances, and dropping any deep snapshot returns the view to quick data.
  const runQuickScan = async (): Promise<void> => {
    if (quickBusy) return;
    setQuickBusy(true);
    setQuickErr(null);
    try {
      await apiGet<StorageData>("/api/storage?fresh=1");
      setDeepData(null);
      storage.refresh();
    } catch (err) {
      setQuickErr(err instanceof Error ? err.message : String(err));
    } finally {
      setQuickBusy(false);
    }
  };

  const runDeepScan = async (): Promise<void> => {
    if (deepBusy) return;
    setDeepBusy(true);
    setDeepErr(null);
    try {
      const res = await apiGet<StorageData>("/api/storage?deep=1");
      setDeepData(res);
    } catch (err) {
      setDeepErr(err instanceof Error ? err.message : String(err));
    } finally {
      setDeepBusy(false);
    }
  };

  const [planRes, setPlanRes] = useState<ActionResult<CleanupPlanData> | null>(null);
  const [planBusy, setPlanBusy] = useState(false);
  const [planErr, setPlanErr] = useState<string | null>(null);
  const [checked, setChecked] = useState<Record<string, boolean>>({});
  const [runConfirm, setRunConfirm] = useState(false);
  const [runBusy, setRunBusy] = useState(false);
  const [suggestionConfirm, setSuggestionConfirm] = useState<string | null>(null);
  const [runRes, setRunRes] = useState<ActionResult<CleanupRunDataExt> | null>(null);
  const [runErr, setRunErr] = useState<string | null>(null);

  const plan = planRes?.result.data ?? null;

  const fetchPlan = useCallback(async (): Promise<void> => {
    setPlanBusy(true);
    setPlanErr(null);
    try {
      const res = await apiPost<ActionResult<CleanupPlanData>>("/api/action", {
        action: "cleanup.plan",
      });
      setPlanRes(res);
      // Preserve explicit user choices across refreshes; newly discovered safe
      // items default to checked, stale ids are dropped.
      setChecked((prev) => {
        const next: Record<string, boolean> = {};
        for (const item of res.result.data?.items ?? []) {
          if (item.id in prev) next[item.id] = prev[item.id];
          else if (item.safe && !item.requires_root) next[item.id] = true;
        }
        return next;
      });
    } catch (err) {
      setPlanErr(err instanceof Error ? err.message : String(err));
    } finally {
      setPlanBusy(false);
    }
  }, []);

  // cleanup.plan is a fast read-only command (sizes only): load it once on mount so
  // the checklist is usable right away; REFRESH PLAN and post-run refresh keep it fresh.
  useEffect(() => {
    void fetchPlan();
  }, [fetchPlan]);

  const runCleanup = async (ids: string[]): Promise<void> => {
    if (ids.length === 0) return;
    setRunBusy(true);
    setRunErr(null);
    try {
      const res = await apiPost<ActionResult<CleanupRunDataExt>>("/api/action", {
        action: "cleanup.run",
        confirm: true,
        ids,
      });
      setRunRes(res);
      setRunConfirm(false);
      // Refresh the cleanup plan and the quick storage snapshot after the run;
      // drop any stale deep snapshot so the panel shows the fresh quick state.
      await fetchPlan();
      setDeepData(null);
      storage.refresh();
    } catch (err) {
      setRunRes(null);
      setRunErr(err instanceof Error ? err.message : String(err));
      setRunConfirm(false);
    } finally {
      setRunBusy(false);
    }
  };

  const toggleItem = (item: CleanupItem): void => {
    setChecked((prev) => ({ ...prev, [item.id]: !prev[item.id] }));
  };

  const cacheEntries = useMemo(() => {
    if (!data) return [] as { key: string; label: string; bytes: number }[];
    return Object.entries(data.caches)
      // journal_bytes is shown in the dedicated journals & logs section
      .filter(([key]) => key !== "journal_bytes")
      .map(([key, bytes]) => ({ key, label: cacheLabel(key), bytes }))
      .sort((a, b) => b.bytes - a.bytes);
  }, [data]);
  const cacheTotal = cacheEntries.reduce((sum, entry) => sum + entry.bytes, 0);
  const maxCache = cacheEntries[0]?.bytes ?? 0;

  const journals = data?.journals ?? null;
  const journalSlices = useMemo(() => {
    if (!journals) return [] as { label: string; value: number; color: string }[];
    const raw = [
      { label: "system journal", value: journals.system?.bytes ?? null, color: "--chart-1" },
      { label: "user journal", value: journals.user?.bytes ?? null, color: "--chart-3" },
      {
        label: "/var/log other",
        value: journals.logs?.available ? journals.logs.total_bytes : null,
        color: "--chart-4",
      },
    ];
    return raw.filter(
      (slice): slice is { label: string; value: number; color: string } =>
        typeof slice.value === "number" && slice.value > 0,
    );
  }, [journals]);
  const logs = journals?.logs ?? null;

  const maxDir = useMemo(() => {
    const dirs = data?.top_dirs ?? [];
    return dirs.reduce((max, dir) => Math.max(max, dir.bytes), 0);
  }, [data]);

  const warnings = data?.warnings ?? [];
  const planWarnings = planRes?.result.warnings ?? [];
  const planError = planRes?.result.error ?? null;
  const allItems = plan?.items ?? [];
  const checkedItems = allItems.filter((item) => checked[item.id]);
  const checkedSafeItems = checkedItems.filter((item) => item.safe && !item.requires_root);
  const checkedRootItems = checkedItems.filter((item) => item.requires_root);
  const checkedSafeBytes = checkedSafeItems.reduce((sum, item) => sum + item.bytes, 0);
  const checkedRootBytes = checkedRootItems.reduce((sum, item) => sum + item.bytes, 0);
  // RUN SELECTED only sends executable non-root ids; root and manual report
  // items stay copy-only (each row command has its own COPY button).
  const selectedItems = checkedItems.filter(
    (item) => !item.requires_root && EXECUTABLE_CLEANUP_IDS.has(item.id),
  );
  const selectedIds = selectedItems.map((item) => item.id);
  const selectedBytes = selectedItems.reduce((sum, item) => sum + item.bytes, 0);
  const checkedManualNonRoot = checkedItems.filter(
    (item) => !item.requires_root && !EXECUTABLE_CLEANUP_IDS.has(item.id),
  );
  const journalTotal = journalSlices.reduce((sum, slice) => sum + slice.value, 0);
  const journalShare = (bytes: number | null | undefined): number =>
    journalTotal > 0 && typeof bytes === "number" ? (bytes / journalTotal) * 100 : 0;

  const runData = runRes?.result.data ?? null;
  const runResults = (runData?.results ?? runData?.applied ?? []).map(resultRow);
  const applied = runResults.filter((row) => row.status === "applied" && row.ok !== false);
  const refused = runResults.filter((row) => row.status === "refused");
  const failed = runResults.filter((row) => row.status === "skipped" || row.ok === false);
  const freedBytes = applied.reduce((sum, row) => sum + (row.freed_bytes ?? 0), 0);
  const runTone: "mint" | "amber" | "danger" =
    !runRes?.ok || runRes?.result.error || failed.length > 0
      ? "danger"
      : refused.length > 0
        ? "amber"
        : "mint";
  const runOk = runTone === "mint";
  const suggestions = (journals?.suggestions ?? []) as JournalSuggestionExt[];
  const resultFor = (id: string): CleanupResultRow | null => {
    for (let i = runResults.length - 1; i >= 0; i -= 1) {
      if (runResults[i].id === id) return runResults[i];
    }
    return null;
  };
  const renderSuggestion = (suggestion: JournalSuggestionExt) => {
    const cleanupId = suggestion.cleanup_id ?? null;
    const canRun =
      cleanupId != null &&
      !suggestion.requires_root &&
      (suggestion.executable ?? (EXECUTABLE_CLEANUP_IDS.has(cleanupId) && !suggestion.requires_root));
    return (
      <JournalSuggestionRow
        key={suggestion.id}
        suggestion={suggestion}
        rowResult={cleanupId ? resultFor(cleanupId) : null}
        canRun={canRun}
        runBusy={runBusy}
        confirming={cleanupId != null && suggestionConfirm === cleanupId}
        onAskRun={() => {
          if (cleanupId) setSuggestionConfirm(cleanupId);
        }}
        onConfirmRun={() => {
          if (!cleanupId) return;
          setSuggestionConfirm(null);
          void runCleanup([cleanupId]);
        }}
        onCancelRun={() => setSuggestionConfirm(null)}
      />
    );
  };

  return (
    <Panel
      title="HYGIENE"
      glyph="05"
      accent="mint"
      loading={storage.loading && !data}
      error={storage.error}
      right={
        <span className="flex items-center gap-1.5 uppercase tracking-[0.14em]">
          <button
            type="button"
            onClick={() => void runQuickScan()}
            disabled={quickBusy}
            title="run the quick scan now (archctl storage) — the same fast probe that auto-refreshes every 60 s"
            className={cn(
              BTN,
              "px-1.5 py-[3px] text-[9.5px]",
              quickBusy ? BTN_GHOST : BTN_MINT,
            )}
          >
            {quickBusy ? <span className="blink">QUICK SCAN…</span> : "QUICK SCAN"}
          </button>
          <button
            type="button"
            onClick={() => void runDeepScan()}
            disabled={deepBusy}
            title="run archctl storage --deep (du + find, slow; snapshot cached 5 min) — only on explicit request; never auto-runs"
            className={cn(
              BTN,
              "px-1.5 py-[3px] text-[9.5px]",
              deepBusy ? BTN_GHOST : BTN_CYAN,
            )}
          >
            {deepBusy ? <span className="blink">DEEP SCAN…</span> : "DEEP SCAN"}
          </button>
        </span>
      }
      className="min-h-[72vh]"
    >
      {data ? (
        <div className="space-y-3">
          <NotesStrip label="SCAN NOTES" notes={warnings} />
          {quickErr ? <PanelNote tone="danger">quick scan failed: {quickErr}</PanelNote> : null}
          {deepErr ? <PanelNote tone="danger">deep scan failed: {deepErr}</PanelNote> : null}

          {/* Summary strip */}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat label="filesystems" value={data.disks.length} hint="mounted disks" tone="mint" />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="cache total"
                value={humanBytes(cacheTotal)}
                hint={`${cacheEntries.length} cache locations`}
                tone="amber"
              />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="scanned"
                value={relTime(data.scanned_at, now)}
                hint={shortTime(data.scanned_at)}
                title={data.scanned_at}
              />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="scan depth"
                value={data.deep ? "DEEP" : "QUICK"}
                hint={data.deep ? "du + find · manual" : "shallow · auto 60 s"}
                tone={data.deep ? "mint" : "amber"}
              />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="plan safe"
                value={plan ? humanBytes(plan.total_safe_bytes) : DASH}
                hint={plan ? "safe · no root" : "run plan cleanup"}
                tone={plan ? "mint" : undefined}
              />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="plan root"
                value={plan ? humanBytes(plan.total_root_bytes) : DASH}
                hint={plan ? "requires root" : "run plan cleanup"}
                tone={plan ? "danger" : undefined}
              />
            </div>
          </div>

          {/* Disks + caches + cleanup plan */}
          <div className="grid gap-3 xl:grid-cols-12">
            <section className="space-y-3 xl:col-span-5">
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <SectionTitle
                  tone="mint"
                  right={<span className="uppercase tracking-[0.14em]">{data.disks.length} mounts</span>}
                >
                  disks
                </SectionTitle>
                {data.disks.length === 0 ? (
                  <div className="py-3 text-center text-[10px] text-muted-foreground/60">no disks reported</div>
                ) : (
                  <div className="space-y-2.5">
                    {data.disks.map((disk) => (
                      <div key={disk.mount}>
                        <div className="mb-1 flex items-baseline gap-2">
                          <span className="text-[11px] font-medium text-fg">{disk.mount}</span>
                          {disk.fstype ? <Tag className="text-[9px]">{disk.fstype}</Tag> : null}
                          <span
                            className={cn(
                              "ml-auto text-[11px] font-medium tabular-nums",
                              diskTone(disk.percent) === "danger"
                                ? "text-danger"
                                : diskTone(disk.percent) === "amber"
                                  ? "text-amber"
                                  : "text-mint",
                            )}
                          >
                            {disk.percent}%
                          </span>
                        </div>
                        <Bar percent={disk.percent} tone={diskTone(disk.percent)} title={`${disk.mount} ${disk.percent}%`} />
                        <div className="mt-1 flex flex-wrap items-baseline gap-x-3 text-[9.5px] tabular-nums text-muted-foreground">
                          <span>
                            used {humanBytes(disk.used)} / {humanBytes(disk.total)}
                          </span>
                          <span className="ml-auto">free {humanBytes(disk.free)}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <SectionTitle
                  tone="amber"
                  right={<span className="uppercase tracking-[0.14em]">total {humanBytes(cacheTotal)}</span>}
                >
                  caches · sorted desc
                </SectionTitle>
                {cacheEntries.length === 0 ? (
                  <div className="py-3 text-center text-[10px] text-muted-foreground/60">no cache data</div>
                ) : (
                  <div className="space-y-2">
                    {cacheEntries.map((entry) => (
                      <div key={entry.key}>
                        <div className="mb-1 flex items-baseline justify-between gap-2">
                          <span className="text-[10px] uppercase tracking-[0.12em] text-fg/85">{entry.label}</span>
                          <span className="text-[10.5px] tabular-nums text-fg">{humanBytes(entry.bytes)}</span>
                        </div>
                        <Bar
                          percent={maxCache > 0 ? (entry.bytes / maxCache) * 100 : 0}
                          tone={entry.bytes >= 1024 ** 3 ? "amber" : "cyan"}
                          title={`${entry.label} ${humanBytes(entry.bytes)}`}
                        />
                      </div>
                    ))}
                  </div>
                )}
              </div>

            </section>

            <section className="xl:col-span-7">
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <SectionTitle
                  tone="mint"
                  right={<span className="uppercase tracking-[0.14em]">dry-run · nothing deleted until confirm</span>}
                >
                  cleanup plan
                </SectionTitle>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void fetchPlan()}
                    disabled={planBusy || runBusy || runConfirm}
                    className={cn(BTN, plan ? BTN_MINT : BTN_CYAN)}
                  >
                    {planBusy ? <span className="blink">planning…</span> : plan ? "REFRESH PLAN" : "PLAN CLEANUP"}
                  </button>
                  <span className="text-[9.5px] leading-snug text-muted-foreground/80">
                    on demand · POST cleanup.plan · reads sizes only, never modifies files
                  </span>
                </div>

                {planErr ? (
                  <div className="mt-2">
                    <PanelNote tone="danger">cleanup.plan failed: {planErr}</PanelNote>
                  </div>
                ) : null}
                {planWarnings.length > 0 ? (
                  <div className="mt-2">
                    <NotesStrip label="PLAN NOTES" notes={planWarnings} />
                  </div>
                ) : null}
                {planError ? (
                  <div className="mt-1.5">
                    <PanelNote tone="danger">
                      {planError.type} · {planError.message}
                    </PanelNote>
                  </div>
                ) : null}

                {!plan ? (
                  <div className="mt-3 flex min-h-36 flex-col items-center justify-center gap-1 rounded-[2px] border border-dashed border-edge px-3 py-4 text-center">
                    <div className="text-[10px] uppercase tracking-[0.22em] text-muted-foreground/80">
                      {planBusy ? "computing cleanup plan…" : "no plan loaded"}
                    </div>
                    <div className="text-[10px] tracking-[0.06em] text-muted-foreground/50">
                      press PLAN CLEANUP for the safe / root / report breakdown
                    </div>
                  </div>
                ) : (
                  <div className="mt-2">
                    <div className="mb-2 grid grid-cols-3 gap-2">
                      <div className="rounded-[2px] border border-mint/25 bg-mint-soft px-2 py-1.5">
                        <SumLine label="safe total" value={humanBytes(plan.total_safe_bytes)} tone="mint" />
                      </div>
                      <div className="rounded-[2px] border border-danger/25 bg-danger-soft px-2 py-1.5">
                        <SumLine label="root total" value={humanBytes(plan.total_root_bytes)} tone="danger" />
                      </div>
                      <div className="rounded-[2px] border border-edge bg-bg px-2 py-1.5">
                        <div className="flex items-baseline justify-between gap-2 text-[10.5px]">
                          <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                            selected {checkedItems.length}/{allItems.length}
                          </span>
                          <span className="tabular-nums text-fg">{checkedItems.length}</span>
                        </div>
                        <div className="mt-0.5 flex flex-wrap gap-x-2 text-[9.5px] tabular-nums">
                          <span className="text-mint">{humanBytes(checkedSafeBytes)} safe</span>
                          <span className={checkedRootBytes > 0 ? "text-danger" : "text-muted-foreground"}>
                            {humanBytes(checkedRootBytes)} root
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="no-scrollbar overflow-x-auto rounded-[2px] border border-edge">
                      <table className="w-full border-collapse">
                        <thead className="bg-panel-2">
                          <tr className="border-b border-edge/70">
                            <th className={cn(TH, "w-7 text-center")} aria-label="Include" />
                            <th className={TH}>item</th>
                            <th className={TH}>size</th>
                            <th className={TH}>tags</th>
                            <th className={TH}>command</th>
                          </tr>
                        </thead>
                        <tbody>
                          {plan.items.map((item) => (
                            <tr
                              key={item.id}
                              className={cn(
                                "border-b border-edge/40 align-top last:border-b-0 hover:bg-fg/[0.03]",
                                !item.safe && "bg-bg",
                              )}
                            >
                              <td className={cn(TD, "text-center")}>
                                <input
                                  type="checkbox"
                                  checked={Boolean(checked[item.id])}
                                  onChange={() => toggleItem(item)}
                                  disabled={runBusy || runConfirm}
                                  aria-label={`Include ${item.id} in selection`}
                                  title={
                                    item.requires_root
                                      ? "select for manual review — RUN SELECTED never executes root items; copy the row command and run it yourself"
                                      : EXECUTABLE_CLEANUP_IDS.has(item.id)
                                        ? "select for RUN SELECTED (executable non-root item)"
                                        : "select for manual review — RUN SELECTED never sends manual-only items"
                                  }
                                  className={cn(
                                    "mt-[2px] size-3 disabled:opacity-40",
                                    item.safe ? "accent-mint" : "accent-cyan",
                                  )}
                                />
                              </td>
                              <td className={cn(TD, "min-w-44")}>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-medium text-fg">{item.label}</span>
                                  <span className="font-mono text-[9.5px] text-muted-foreground/70">{item.id}</span>
                                </div>
                                <div
                                  className="mt-0.5 break-all font-mono text-[9.5px] text-muted-foreground"
                                  title={item.path}
                                >
                                  {item.path || DASH}
                                </div>
                              </td>
                              <td className={cn(TD, "whitespace-nowrap tabular-nums text-fg")}>
                                {humanBytes(item.bytes)}
                              </td>
                              <td className={cn(TD, "whitespace-nowrap")}>
                                <div className="flex flex-wrap gap-1">
                                  {item.safe ? <Tag tone="mint">safe</Tag> : null}
                                  {item.requires_root ? <Tag tone="danger">root</Tag> : null}
                                  {!item.safe && !item.requires_root ? <Tag>report</Tag> : null}
                                  {EXECUTABLE_CLEANUP_IDS.has(item.id) && !item.safe ? (
                                    <Tag tone="mint" title="cleanup.run --yes --id can execute this non-root item">
                                      runnable
                                    </Tag>
                                  ) : null}
                                  {!EXECUTABLE_CLEANUP_IDS.has(item.id) ? (
                                    <Tag title="manual only — copy the command and run it yourself">manual</Tag>
                                  ) : null}
                                </div>
                              </td>
                              <td className={cn(TD, "min-w-52")}>
                                <div className="flex items-start gap-1.5">
                                  <code className="min-w-0 flex-1 break-all font-mono text-[10px] leading-snug text-fg/75">
                                    {item.command || DASH}
                                  </code>
                                  {item.command && !EXECUTABLE_CLEANUP_IDS.has(item.id) ? (
                                    <CopyButton text={item.command} />
                                  ) : null}
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    <div className="mt-2 rounded-[2px] border border-edge bg-bg px-2.5 py-2">
                      <div className="flex flex-wrap items-center gap-2">
                        {!runConfirm ? (
                          <button
                            type="button"
                            onClick={() => {
                              setRunConfirm(true);
                              setRunRes(null);
                              setRunErr(null);
                            }}
                            disabled={runBusy || selectedIds.length === 0}
                            title={
                              selectedIds.length === 0
                                ? "select at least one executable non-root item (root/manual items are copy-only)"
                                : `run ${selectedIds.length} executable non-root id(s) (two-step confirm; root/manual items are never sent)`
                            }
                            className={cn(BTN, BTN_MINT)}
                          >
                            RUN SELECTED{selectedIds.length > 0 ? ` (${selectedIds.length})` : ""}
                          </button>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() => void runCleanup(selectedIds)}
                              disabled={runBusy}
                              className={cn(BTN, BTN_DANGER)}
                            >
                              {runBusy ? (
                                <span className="blink">running selected…</span>
                              ) : (
                                `CONFIRM RUN (${selectedIds.length})`
                              )}
                            </button>
                            <button
                              type="button"
                              onClick={() => setRunConfirm(false)}
                              disabled={runBusy}
                              className={cn(BTN, BTN_GHOST)}
                            >
                              CANCEL
                            </button>
                          </>
                        )}
                        <span className="min-w-0 flex-1 text-[9.5px] leading-snug text-muted-foreground/80">
                          cleanup.run --yes --id … only runs selected executable non-root ids
                          {checkedRootItems.length > 0
                            ? ` · ${checkedRootItems.length} selected root item(s) stay manual (copy row command)`
                            : ""}
                          {checkedManualNonRoot.length > 0
                            ? ` · ${checkedManualNonRoot.length} manual-only selected (not sent)`
                            : ""}
                          {" "}· explicit confirm required
                        </span>
                      </div>
                      {runConfirm ? (
                        <div className="mt-2">
                          <PanelNote tone="danger">
                            destructive action · CONFIRM RUN applies {selectedIds.length} executable non-root
                            id(s) ({humanBytes(selectedBytes)}) · selected root items
                            ({humanBytes(checkedRootBytes)}) and manual-only items are NOT sent — use the row
                            COPY button for root · cannot be undone
                          </PanelNote>
                        </div>
                      ) : null}
                    </div>

                    {checkedManualNonRoot.length > 0 ? (
                      <div className="mt-2 rounded-[2px] border border-amber/35 bg-amber-soft px-2.5 py-2 text-[10px] leading-snug text-amber">
                        <div className="flex flex-wrap items-baseline gap-1.5">
                          <span className="text-[9.5px] uppercase tracking-[0.16em]">
                            manual-only · run these in a terminal
                          </span>
                          <span className="text-[9.5px] text-muted-foreground">
                            RUN SELECTED never executes them ({checkedManualNonRoot.length} selected)
                          </span>
                        </div>
                        <ul className="mt-1.5 space-y-1.5">
                          {checkedManualNonRoot.map((item) => (
                            <li key={item.id} className="flex items-start gap-1.5">
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-medium text-fg">{item.label}</span>
                                  <span className="font-mono text-[9.5px] text-muted-foreground/80">
                                    {item.id}
                                  </span>
                                </div>
                                <code className="mt-0.5 block break-all font-mono text-[9.5px] text-fg/80">
                                  {item.command}
                                </code>
                              </div>
                              <CopyButton text={item.command} label="COPY CMD" />
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}

                    <div className="mt-2 space-y-1.5">
                      {runErr ? <PanelNote tone="danger">cleanup.run failed: {runErr}</PanelNote> : null}
                      {runRes ? (
                        <div
                          className={cn(
                            "rounded-[2px] border px-2.5 py-2 text-[10.5px] leading-snug",
                            runTone === "danger"
                              ? "border-danger/35 bg-danger-soft"
                              : runTone === "amber"
                                ? "border-amber/35 bg-amber-soft"
                                : "border-mint/35 bg-mint-soft",
                          )}
                        >
                          <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
                            <span className="text-[9.5px] uppercase tracking-[0.18em] text-muted-foreground">
                              cleanup run result
                            </span>
                            <Tag tone={runTone}>{runOk ? "ok" : runTone === "amber" ? "partial" : "failed"}</Tag>
                            <Tag tone={runRes.ok ? "mint" : "danger"}>envelope {runRes.ok ? "ok" : "failed"}</Tag>
                            <Tag>{runData?.dry_run ? "dry-run" : "live"}</Tag>
                            <Tag>{runRes.result.duration_ms}ms</Tag>
                          </div>
                          <div className="break-all font-mono text-[10px] text-muted-foreground">
                            {runRes.result.command || DASH}
                          </div>
                          {runResults.length === 0 ? (
                            <div className="mt-1 text-[10px] text-muted-foreground">no items reported</div>
                          ) : (
                            <ul className="mt-1.5 space-y-1">
                              {runResults.map((row) => {
                                const isApplied = row.status === "applied" && row.ok !== false;
                                const isRefused = row.status === "refused";
                                const needsRoot = isRefused && /requires root/i.test(row.error ?? "");
                                return (
                                  <li
                                    key={row.id}
                                    className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 border-b border-edge/30 pb-1 last:border-b-0 last:pb-0"
                                  >
                                    <Tag tone={isApplied ? "mint" : isRefused ? "amber" : "danger"}>
                                      {isApplied
                                        ? `APPLIED ${humanBytes(row.freed_bytes)}`
                                        : isRefused
                                          ? "REFUSED"
                                          : "SKIPPED"}
                                    </Tag>
                                    {needsRoot ? <Tag tone="danger">needs root</Tag> : null}
                                    <span className="font-mono text-[10.5px] text-fg">{row.id}</span>
                                    {row.label && row.label !== row.id ? (
                                      <span className="text-muted-foreground">{row.label}</span>
                                    ) : null}
                                    {isApplied &&
                                    typeof row.bytes_before === "number" &&
                                    typeof row.bytes_after === "number" ? (
                                      <span className="tabular-nums text-muted-foreground">
                                        {humanBytes(row.bytes_before)} → {humanBytes(row.bytes_after)}
                                      </span>
                                    ) : null}
                                    {isApplied ? (
                                      <span className="font-medium tabular-nums text-mint">
                                        freed {humanBytes(row.freed_bytes)}
                                      </span>
                                    ) : null}
                                    {row.error ? (
                                      <span className="min-w-0 break-words text-[10px] text-danger">
                                        {row.error}
                                      </span>
                                    ) : row.detail ? (
                                      <span className="min-w-0 break-words text-[10px] text-muted-foreground">
                                        {row.detail}
                                      </span>
                                    ) : null}
                                    {!isApplied && row.command ? (
                                      <CopyButton text={row.command} label="COPY CMD" />
                                    ) : null}
                                  </li>
                                );
                              })}
                            </ul>
                          )}
                          <div className="mt-1.5 flex flex-wrap items-baseline gap-x-3 text-[10px]">
                            <span className="uppercase tracking-[0.14em] text-muted-foreground">
                              bytes freed (sum of applied)
                            </span>
                            <span className="font-medium tabular-nums text-mint">{humanBytes(freedBytes)}</span>
                            {runData?.plan ? (
                              <span className="text-muted-foreground">
                                remaining safe {humanBytes(runData.plan.total_safe_bytes)} · root{" "}
                                {humanBytes(runData.plan.total_root_bytes)}
                              </span>
                            ) : null}
                          </div>
                          {runRes.result.warnings.map((warning) => (
                            <div key={warning} className="mt-1 text-[10px] text-amber">
                              ! {warning}
                            </div>
                          ))}
                          {runRes.result.error ? (
                            <div className="mt-1 text-[10px] text-danger">
                              {runRes.result.error.type} · {runRes.result.error.message}
                            </div>
                          ) : null}
                        </div>
                      ) : null}
                    </div>
                  </div>
                )}
              </div>
            </section>
          </div>

          {/* Journals & logs */}
          <section>
            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <SectionTitle tone="amber">journals</SectionTitle>
              {!journals ? (
                <div className="py-3 text-center text-[10px] text-muted-foreground/60">
                  journal data unavailable
                </div>
              ) : (
                <>
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
                    <div className="flex shrink-0 justify-center">
                      {journalSlices.length > 0 ? (
                        <DonutChart
                          data={journalSlices}
                          label="total"
                          size={132}
                          thickness={0.32}
                          legend={false}
                          interactive={false}
                          showShare={false}
                          format={(value) => humanBytes(value)}
                          className="justify-center"
                        />
                      ) : (
                        <div className="flex size-[132px] items-center justify-center px-3 text-center text-[10px] text-muted-foreground/60">
                          journal sizes unavailable
                        </div>
                      )}
                    </div>
                    <div className="min-w-0 flex-1 space-y-2">
                      <JournalScopeRow
                        label="system journal"
                        scope={journals.system}
                        color="--chart-1"
                        tone="cyan"
                        share={journalShare(journals.system?.bytes)}
                        now={now}
                      />
                      <JournalScopeRow
                        label="user journal"
                        scope={journals.user}
                        color="--chart-3"
                        tone="amber"
                        share={journalShare(journals.user?.bytes)}
                        now={now}
                      />
                      <div className="border-b border-edge/30 pb-1.5 last:border-b-0 last:pb-0">
                        <div className="flex items-baseline gap-2">
                          <span
                            className="flex min-w-0 items-center gap-1.5 text-[10px] uppercase tracking-[0.12em] text-fg/85"
                            title="regular-file bytes under /var/log excluding the journal subtree"
                          >
                            <span
                              aria-hidden
                              className="size-2 shrink-0 rounded-[1px]"
                              style={{ background: "var(--chart-4)" }}
                            />
                            <span className="truncate">/var/log (other)</span>
                          </span>
                          <span
                            className="ml-auto shrink-0 text-[10.5px] tabular-nums text-fg"
                            title="regular-file bytes under /var/log excluding the journal subtree"
                          >
                            {humanBytes(logs?.available ? logs.total_bytes : null)}
                          </span>
                        </div>
                        <Bar
                          percent={logs?.available ? journalShare(logs.total_bytes) : 0}
                          tone="mint"
                          className="mt-1"
                          title="regular-file bytes under /var/log excluding the journal subtree"
                        />
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 text-[9.5px] tabular-nums text-muted-foreground">
                          <span>{logs?.file_count != null ? `${logs.file_count} files` : "files n/a"}</span>
                          {logs?.unreadable.length ? (
                            <Tag tone="amber" title={logs.unreadable.join("\n")}>
                              {logs.unreadable.length} unreadable
                            </Tag>
                          ) : null}
                        </div>
                      </div>
                    </div>
                  </div>
                  {suggestions.length > 0 ? (
                    <div className="mt-2.5 border-t border-edge/40 pt-2">
                      <div className="mb-1.5 text-[9px] uppercase tracking-[0.16em] text-muted-foreground/70">
                        cleanup
                      </div>
                      <div className="space-y-1.5">
                        {suggestions.map((suggestion) => renderSuggestion(suggestion))}
                      </div>
                    </div>
                  ) : null}
                </>
              )}
            </div>
          </section>

          {/* Top dirs / big files */}
          <section className="grid gap-3 xl:grid-cols-12">
            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2 xl:col-span-4">
              <SectionTitle
                tone="cyan"
                right={
                  <span className="uppercase tracking-[0.14em]">
                    {logs?.available
                      ? `${logs.file_count ?? 0} files · ${humanBytes(logs.total_bytes)}`
                      : "unavailable"}
                  </span>
                }
              >
                largest log files
              </SectionTitle>
              {!logs || !logs.available ? (
                <div className="py-3 text-center text-[10px] text-muted-foreground/60">
                  /var/log scan unavailable
                </div>
              ) : (
                <>
                  <div className="mb-1.5 flex flex-wrap items-center gap-1">
                    <Tag title="rotated or compressed names: .gz .xz .zst .bz2 .lz4 .z .old .N ~">
                      archives {logs.archives.count ?? DASH} · {humanBytes(logs.archives.bytes)}
                    </Tag>
                    {logs.unreadable.length > 0 ? (
                      <Tag tone="amber" title={logs.unreadable.join("\n")}>
                        {logs.unreadable.length} unreadable
                      </Tag>
                    ) : null}
                    {logs.truncated ? <Tag tone="danger">truncated</Tag> : null}
                  </div>
                  {logs.files.length === 0 ? (
                    <div className="py-3 text-center text-[10px] text-muted-foreground/60">
                      no readable log files
                    </div>
                  ) : (
                    <div className="no-scrollbar max-h-72 overflow-auto rounded-[2px] border border-edge">
                      <table className="w-full table-fixed border-collapse">
                        <thead className="sticky top-0 bg-panel-2">
                          <tr className="border-b border-edge/70">
                            <th className={TH}>file</th>
                            <th className={cn(TH, "w-16 text-right")}>size</th>
                            <th className={cn(TH, "w-14 text-right")}>age</th>
                          </tr>
                        </thead>
                        <tbody>
                          {logs.files.map((file) => (
                            <tr key={file.path} className="border-b border-edge/40 last:border-b-0">
                              <td className={TD}>
                                <span
                                  className="block truncate font-mono text-[10px] text-fg/80"
                                  title={file.path}
                                >
                                  {relativeLogPath(logs.dir, file.path)}
                                </span>
                              </td>
                              <td className={cn(TD, "whitespace-nowrap text-right tabular-nums text-fg")}>
                                {humanBytes(file.bytes)}
                              </td>
                              <td
                                className={cn(TD, "whitespace-nowrap text-right tabular-nums text-muted-foreground")}
                                title={file.mtime ?? undefined}
                              >
                                {relTime(file.mtime, now)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                  <div className="mt-1 text-[9px] leading-snug text-muted-foreground/60">
                    apparent regular-file bytes under {logs.dir} · {logs.dir}/journal is counted above
                  </div>
                </>
              )}
            </div>

            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2 xl:col-span-4">
              <SectionTitle
                tone="cyan"
                right={<span className="uppercase tracking-[0.14em]">{(data.top_dirs ?? []).length} dirs</span>}
              >
                top dirs
              </SectionTitle>
              {data.top_dirs === null ? (
                <div className="py-3 text-center text-[10px] text-muted-foreground/60">
                  deep scan data unavailable
                </div>
              ) : data.top_dirs.length === 0 ? (
                <div className="py-3 text-center text-[10px] text-muted-foreground/60">no directories</div>
              ) : (
                <div className="space-y-1.5">
                  {data.top_dirs.map((dir) => (
                    <div key={dir.path}>
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="min-w-0 truncate text-[10px] text-fg/85" title={dir.path}>
                          {dir.path}
                        </span>
                        <span className="shrink-0 text-[10px] tabular-nums text-muted-foreground">
                          {humanBytes(dir.bytes)}
                        </span>
                      </div>
                      <Bar
                        percent={dir.percent != null ? dir.percent : maxDir > 0 ? (dir.bytes / maxDir) * 100 : 0}
                        tone="cyan"
                        className="mt-1"
                        title={`${dir.path} ${humanBytes(dir.bytes)}`}
                      />
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2 xl:col-span-4">
              <SectionTitle
                tone="pink"
                right={<span className="uppercase tracking-[0.14em]">{(data.big_files ?? []).length} files</span>}
              >
                big files
              </SectionTitle>
              {data.big_files === null ? (
                <div className="py-3 text-center text-[10px] text-muted-foreground/60">
                  deep scan data unavailable
                </div>
              ) : data.big_files.length === 0 ? (
                <div className="py-3 text-center text-[10px] text-muted-foreground/60">no files</div>
              ) : (
                <div className="no-scrollbar max-h-72 overflow-auto">
                  {data.big_files.map((file, index) => (
                    <div
                      key={`${file.path}-${index}`}
                      className="flex items-baseline gap-2 border-b border-edge/40 py-1 last:border-b-0"
                    >
                      <span className="shrink-0 text-[9px] tabular-nums text-muted-foreground/60">
                        {String(index + 1).padStart(2, "0")}
                      </span>
                      <span className="min-w-0 flex-1 truncate font-mono text-[10px] text-fg/80" title={file.path}>
                        {file.path}
                      </span>
                      <span className="shrink-0 text-[10px] tabular-nums text-pink">{humanBytes(file.bytes)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </div>
      ) : storage.loading ? null : (
        <div className="flex min-h-[52vh] items-center justify-center text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
          no storage data
        </div>
      )}
    </Panel>
  );
}
