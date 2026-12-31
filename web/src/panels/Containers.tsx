// CONTAINERS — local docker/podman engines and containers with guarded lifecycle
// controls: pause/unpause/start/stop/restart. No remove/recreate; "reset" means
// restart. Controls are compact icon-only buttons laid out in one row that follow
// the engine-reported state (restart only while running); stop and restart are
// two-step confirmed. No optimistic state changes: each action posts to the
// allowlisted server action, then re-fetches the list.

import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

import { Stat, Tag } from "@/components/Bits";
import { Panel } from "@/components/Panel";
import { apiPost, useApi } from "@/lib/api";
import { DASH, clip, relTime, shortTime } from "@/lib/format";
import type {
  ActionResult,
  ContainerControlData,
  ContainerControlOp,
  ContainersData,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const TH =
  "whitespace-nowrap px-2 py-1 text-left text-[9.5px] font-medium uppercase tracking-[0.14em] text-muted-foreground";
const TD = "px-2 py-[5px] align-top text-[10.5px] leading-snug";
const CONTROL_BTN =
  "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-[2px] border text-[13px] font-medium leading-none transition-colors disabled:cursor-not-allowed disabled:opacity-40";
// Fira Code carries ▶ ■ ✓ × but not ⏸ (U+23F8) or ↻ (U+21BB); the fallbacks keep
// every lifecycle symbol a crisp text glyph at the button's font size.
const SYMBOL_FONT =
  '"Fira Code", "FiraCode Nerd Font", "DejaVu Sans", "Adwaita Mono", "Noto Sans Symbols 2", sans-serif';
const CONTROL_TONE = {
  cyan: "border-cyan/40 bg-cyan/10 text-cyan hover:bg-cyan/20",
  mint: "border-mint/30 bg-mint/5 text-mint hover:bg-mint/15",
  amber: "border-amber/30 bg-amber/10 text-amber hover:bg-amber/20",
  danger: "border-danger/35 bg-danger/10 text-danger hover:bg-danger/20",
  neutral: "border-edge bg-panel-2 text-muted-foreground hover:text-fg",
} as const;

type ContainerRow = ContainersData["containers"][number];
type RowAction = {
  op: ContainerControlOp;
  /** Verb for the accessible name and tooltip (start, unpause, pause, stop, restart). */
  verb: string;
  /** Decorative symbol on the button; the button's aria-label carries the name. */
  glyph: string;
  tone: keyof typeof CONTROL_TONE;
  confirm?: boolean;
};

/** Non-running states where `start` is the only sensible lifecycle op. */
const STARTABLE_STATES: readonly string[] = ["stopped", "exited", "created", "dead", "configured"];

/**
 * Contextual lifecycle buttons derived from the engine-reported state only.
 * running → pause, restart, stop · paused → unpause, stop ·
 * stopped/exited/created/dead/configured → start · anything else → none.
 * Restart and pause never appear for a container that is not running.
 */
function rowActions(state: string): RowAction[] {
  const normalized = state.trim().toLowerCase();
  if (normalized === "running") {
    return [
      { op: "pause", verb: "pause", glyph: "⏸", tone: "amber" },
      { op: "restart", verb: "restart", glyph: "↻", tone: "cyan", confirm: true },
      { op: "stop", verb: "stop", glyph: "■", tone: "danger", confirm: true },
    ];
  }
  if (normalized === "paused") {
    return [
      { op: "unpause", verb: "unpause", glyph: "▶", tone: "mint" },
      { op: "stop", verb: "stop", glyph: "■", tone: "danger", confirm: true },
    ];
  }
  if (STARTABLE_STATES.includes(normalized)) {
    return [{ op: "start", verb: "start", glyph: "▶", tone: "mint" }];
  }
  return [];
}

/** Symbol-only button content; the accessible name lives on the button's aria-label. */
function ControlGlyph({ glyph }: { glyph: string }) {
  return (
    <span aria-hidden className="block leading-none" style={{ fontFamily: SYMBOL_FONT }}>
      {glyph}
    </span>
  );
}

function rowKey(item: ContainerRow): string {
  return `${item.engine}:${item.id || item.name}`;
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

function stateRank(state: string): number {
  if (state === "running") return 0;
  if (state === "exited") return 1;
  return 2;
}

function stateTone(state: string): "mint" | "amber" | undefined {
  if (state === "running") return "mint";
  if (state === "exited") return undefined;
  return "amber";
}

function shortImage(image: string): string {
  if (!image) return DASH;
  return image.replace(/@sha256:[0-9a-f]+/i, "");
}

export default function Containers() {
  const now = useNowTick(15000);
  const containers = useApi<ContainersData>("/api/containers", { refreshMs: 10000 });
  const data = containers.data;

  const [filter, setFilter] = useState("");
  const [engine, setEngine] = useState<string>("all");
  const [pending, setPending] = useState<Record<string, ContainerControlOp>>({});
  const [confirm, setConfirm] = useState<{ key: string; op: "stop" | "restart" } | null>(null);
  const [notice, setNotice] = useState<{
    tone: "amber" | "danger" | "mint";
    text: string;
  } | null>(null);

  // Two-step confirm auto-cancels if left hanging; blur cancels it sooner.
  useEffect(() => {
    if (!confirm) return;
    const timer = window.setTimeout(() => setConfirm(null), 5000);
    return () => window.clearTimeout(timer);
  }, [confirm]);

  const all = data?.containers ?? [];
  const engines = data?.engines ?? [];

  const engineNames = useMemo(() => {
    const names: string[] = [];
    for (const item of [...engines.map((entry) => entry.name), ...all.map((entry) => entry.engine)]) {
      if (!names.includes(item)) names.push(item);
    }
    return names;
  }, [engines, all]);

  const engineCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const item of all) counts[item.engine] = (counts[item.engine] ?? 0) + 1;
    return counts;
  }, [all]);

  const runningCount = all.filter((item) => item.state === "running").length;
  const exitedCount = all.filter((item) => item.state === "exited").length;
  const otherCount = all.length - runningCount - exitedCount;
  const enginesRunning = engines.filter((entry) => entry.running).length;

  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return all
      .filter((item) => engine === "all" || item.engine === engine)
      .filter((item) => {
        if (!needle) return true;
        return [item.name, item.image, item.id, item.status, item.state, item.ports, item.engine].some((value) =>
          value.toLowerCase().includes(needle),
        );
      })
      .sort(
        (a, b) =>
          stateRank(a.state) - stateRank(b.state) ||
          a.engine.localeCompare(b.engine) ||
          a.name.localeCompare(b.name),
      );
  }, [all, engine, filter]);

  const filtersActive = filter.trim().length > 0 || engine !== "all";

  const runAction = async (item: ContainerRow, op: ContainerControlOp): Promise<void> => {
    const key = rowKey(item);
    if (pending[key]) return;
    const label = item.name || clip(item.id, 12);
    const ident = item.id || item.name;
    if (!ident) {
      setNotice({ tone: "danger", text: `${item.engine} ${op} failed: container has no id or name` });
      return;
    }
    setPending((prev) => ({ ...prev, [key]: op }));
    setNotice(null);
    try {
      const res = await apiPost<ActionResult<ContainerControlData>>("/api/action", {
        action: "containers.control",
        engine: item.engine,
        container: ident,
        op,
      });
      const result = res?.result;
      const resultData = result?.data ?? null;
      const ok = Boolean(res?.ok && result?.ok && resultData?.ok);
      if (ok && resultData) {
        const before = resultData.container?.state_before;
        const after = resultData.state_after;
        const stateText = after ? ` · ${before || "?"} → ${after}` : "";
        setNotice({ tone: "mint", text: `${item.engine} ${op} ${label}: ok${stateText}` });
      } else {
        const detail =
          resultData?.error ||
          result?.error?.message ||
          result?.error?.type ||
          (res?.ok && result?.ok ? "no result payload" : "action rejected");
        setNotice({ tone: "danger", text: `${item.engine} ${op} ${label} failed: ${detail}` });
      }
      containers.refresh();
    } catch (err) {
      setNotice({
        tone: "danger",
        text: `${item.engine} ${op} ${label} failed: ${err instanceof Error ? err.message : String(err)}`,
      });
      containers.refresh();
    } finally {
      setPending((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }
  };

  const renderRowControls = (item: ContainerRow) => {
    const key = rowKey(item);
    const pendingOp = pending[key];
    const busy = Boolean(pendingOp);
    const rowConfirm = confirm?.key === key ? confirm : null;
    const identLabel = item.name || item.id || "container";
    const actions = rowActions(item.state);
    if (actions.length === 0) {
      return (
        <span
          className="text-[10px] text-muted-foreground/60"
          title={`no lifecycle controls while state is ${item.state || "unknown"}`}
        >
          {DASH}
        </span>
      );
    }
    const confirmAction = rowConfirm
      ? actions.find((action) => action.op === rowConfirm.op)
      : undefined;
    return (
      <div className="flex items-center gap-1">
        {actions.map((action) => {
          const confirming = confirmAction?.op === action.op;
          // While one action waits for its second click the sibling buttons step
          // aside (hidden, not unmounted) so the row stays one narrow line.
          const hidden = Boolean(confirmAction) && !confirming;
          const isPending = pendingOp === action.op;
          const nameSpan = `${action.verb} ${identLabel} on ${item.engine}`;
          const titleText = confirming
            ? `confirm ${nameSpan} — click again to run`
            : action.confirm === true
              ? `${nameSpan} — click twice to confirm`
              : nameSpan;
          return (
            <button
              key={action.op}
              type="button"
              aria-label={confirming ? `confirm ${nameSpan}` : nameSpan}
              aria-busy={isPending ? true : undefined}
              title={titleText}
              disabled={busy}
              onBlur={() => {
                if (confirming) setConfirm(null);
              }}
              onClick={() => {
                if (
                  action.confirm === true &&
                  !confirming &&
                  (action.op === "stop" || action.op === "restart")
                ) {
                  setNotice(null);
                  setConfirm({ key, op: action.op });
                  return;
                }
                setConfirm(null);
                void runAction(item, action.op);
              }}
              className={cn(
                CONTROL_BTN,
                CONTROL_TONE[action.tone],
                hidden && "hidden",
                confirming && "ring-1 ring-inset ring-current",
                isPending && "animate-pulse",
              )}
            >
              {isPending ? "…" : <ControlGlyph glyph={confirming ? "✓" : action.glyph} />}
            </button>
          );
        })}
        <button
          key="cancel"
          type="button"
          aria-label={`cancel ${confirmAction?.verb ?? "pending"} ${identLabel} on ${item.engine}`}
          title={`cancel ${confirmAction?.verb ?? "pending"} ${identLabel} on ${item.engine}`}
          disabled={busy}
          onClick={() => setConfirm(null)}
          className={cn(CONTROL_BTN, CONTROL_TONE.neutral, !confirmAction && "hidden")}
        >
          <ControlGlyph glyph="×" />
        </button>
      </div>
    );
  };

  return (
    <Panel
      title="CONTAINERS"
      glyph="08"
      accent="cyan"
      loading={containers.loading && !data}
      error={containers.error}
      right={
        data ? (
          <span className="flex items-center gap-1.5 uppercase tracking-[0.14em]">
            <Tag tone="mint">run {runningCount}</Tag>
            <Tag>exit {exitedCount}</Tag>
            <span className="hidden text-[9.5px] text-muted-foreground/70 sm:inline">10s</span>
          </span>
        ) : (
          <span className="uppercase tracking-[0.14em]">10s</span>
        )
      }
      className="min-h-[72vh]"
    >
      {data ? (
        <div className="space-y-3">
          {(data.warnings ?? []).length > 0 ? (
            <div className="space-y-1">
              {(data.warnings ?? []).map((warning) => (
                <PanelNote key={warning}>{warning}</PanelNote>
              ))}
            </div>
          ) : null}

          {notice ? <PanelNote tone={notice.tone}>{notice.text}</PanelNote> : null}

          {/* Engines */}
          <section>
            <div className="mb-1.5 flex items-center gap-2">
              <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">engines</span>
              <span aria-hidden className="h-px flex-1 bg-edge" />
              <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
                {enginesRunning}/{engines.length} running
              </span>
            </div>
            {engines.length === 0 ? (
              <div className="rounded-[2px] border border-dashed border-edge px-3 py-2 text-[10px] text-muted-foreground/70">
                no container engines reported
              </div>
            ) : (
              <div className="flex flex-wrap gap-2">
                {engines.map((entry) => (
                  <div
                    key={entry.name}
                    className="flex min-w-44 items-center gap-2 rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2"
                  >
                    <span
                      aria-hidden
                      className={cn(
                        "inline-block size-1.5 shrink-0 rounded-full",
                        entry.running ? "bg-mint shadow-[0_0_4px_#7dffcf]" : "bg-danger/70",
                      )}
                    />
                    <span className="text-[11.5px] font-medium text-fg">{entry.name}</span>
                    <span className="text-[10px] tabular-nums text-muted-foreground">
                      {entry.version ? `v${entry.version}` : DASH}
                    </span>
                    <span className="ml-auto flex items-center gap-1.5">
                      <span className="text-[9.5px] tabular-nums text-muted-foreground/70">
                        {engineCounts[entry.name] ?? 0} ct
                      </span>
                      <Tag tone={entry.running ? "mint" : "danger"}>{entry.running ? "running" : "down"}</Tag>
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Summary strip */}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-5">
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat label="containers" value={all.length} hint="all engines" />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="running"
                value={runningCount}
                hint="state == running"
                tone={runningCount > 0 ? "mint" : undefined}
              />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat label="exited" value={exitedCount} hint="stopped containers" />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat label="other" value={otherCount} hint="paused / restarting / …" tone={otherCount > 0 ? "amber" : undefined} />
            </div>
            <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
              <Stat
                label="engines running"
                value={`${enginesRunning}/${engines.length}`}
                hint="docker · podman"
                tone={enginesRunning > 0 ? "cyan" : undefined}
              />
            </div>
          </div>

          {/* Table */}
          <section className="rounded-[2px] border border-edge bg-panel-2">
            <div className="flex flex-wrap items-center gap-2 border-b border-edge px-2.5 py-2">
              <div className="flex min-w-48 flex-1 items-center gap-1.5 rounded-[2px] border border-edge bg-bg px-2 focus-within:border-cyan/50">
                <span aria-hidden className="text-[10px] text-cyan">
                  /
                </span>
                <input
                  aria-label="Filter containers"
                  value={filter}
                  spellCheck={false}
                  autoComplete="off"
                  onChange={(event) => setFilter(event.target.value)}
                  placeholder="filter name / image / id / status / ports / engine"
                  className="h-7 w-full bg-transparent text-[11px] text-fg outline-none placeholder:text-muted-foreground/50"
                />
                {filter ? (
                  <button
                    type="button"
                    aria-label="Clear container filter"
                    onClick={() => setFilter("")}
                    className="text-[10px] text-muted-foreground hover:text-fg"
                  >
                    ×
                  </button>
                ) : null}
              </div>
              <div className="flex shrink-0 flex-wrap overflow-hidden rounded-[2px] border border-edge">
                <button
                  type="button"
                  aria-pressed={engine === "all"}
                  onClick={() => setEngine("all")}
                  className={cn(
                    "px-2 py-1 text-[10px] uppercase leading-none tracking-[0.14em] transition-colors",
                    engine === "all" ? "bg-cyan/15 text-cyan" : "text-muted-foreground hover:text-fg",
                  )}
                >
                  all {all.length}
                </button>
                {engineNames.map((name) => (
                  <button
                    key={name}
                    type="button"
                    aria-pressed={engine === name}
                    onClick={() => setEngine(name)}
                    className={cn(
                      "border-l border-edge px-2 py-1 text-[10px] uppercase leading-none tracking-[0.14em] transition-colors",
                      engine === name ? "bg-cyan/15 text-cyan" : "text-muted-foreground hover:text-fg",
                    )}
                  >
                    {name} {engineCounts[name] ?? 0}
                  </button>
                ))}
              </div>
              <span className="text-[9.5px] tabular-nums uppercase tracking-[0.14em] text-muted-foreground">
                {rows.length}/{all.length}
              </span>
              {filtersActive ? (
                <button
                  type="button"
                  onClick={() => {
                    setFilter("");
                    setEngine("all");
                  }}
                  className="text-[9.5px] uppercase tracking-[0.14em] text-amber hover:text-fg"
                >
                  clear
                </button>
              ) : null}
            </div>

            <div className="no-scrollbar max-h-[460px] overflow-auto">
              <table className="w-full table-fixed border-collapse">
                <thead className="sticky top-0 z-10 bg-panel-2">
                  <tr className="border-b border-edge/70">
                    <th className={cn(TH, "w-[18%]")}>name</th>
                    <th className={cn(TH, "w-[78px]")}>engine</th>
                    <th className={TH}>image</th>
                    <th className={cn(TH, "w-[92px]")}>state</th>
                    <th className={cn(TH, "w-[88px]")}>controls</th>
                    <th className={cn(TH, "w-[96px]")}>status</th>
                    <th className={TH}>ports</th>
                    <th className={cn(TH, "w-[72px]")}>created</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.length === 0 ? (
                    <tr>
                      <td
                        colSpan={8}
                        className="px-2 py-5 text-center text-[10px] uppercase tracking-[0.18em] text-muted-foreground/70"
                      >
                        {all.length === 0
                          ? "no containers reported"
                          : "no containers match the current filter"}
                      </td>
                    </tr>
                  ) : (
                    rows.map((item) => (
                      <tr
                        key={`${item.engine}-${item.id}`}
                        className="border-b border-edge/40 last:border-b-0 hover:bg-fg/[0.03]"
                      >
                        <td className={TD}>
                          <div className="truncate font-medium text-fg" title={item.name || undefined}>
                            {item.name || DASH}
                          </div>
                          <div
                            className="truncate font-mono text-[9px] text-muted-foreground/60"
                            title={item.id}
                          >
                            {clip(item.id, 12)}
                          </div>
                        </td>
                        <td className={cn(TD, "whitespace-nowrap")}>
                          <Tag tone="cyan">{item.engine}</Tag>
                        </td>
                        <td className={TD}>
                          <span
                            className="block truncate font-mono text-[10px] text-fg/80"
                            title={item.image}
                          >
                            {shortImage(item.image)}
                          </span>
                        </td>
                        <td className={cn(TD, "whitespace-nowrap")}>
                          <Tag
                            tone={stateTone(item.state)}
                            title={item.state || undefined}
                            className="max-w-full"
                          >
                            <span className="min-w-0 truncate">{item.state || DASH}</span>
                          </Tag>
                        </td>
                        <td className={cn(TD, "w-[88px] whitespace-nowrap")}>{renderRowControls(item)}</td>
                        <td className={cn(TD, "whitespace-nowrap text-muted-foreground")}>
                          <span className="block truncate" title={item.status}>
                            {item.status || DASH}
                          </span>
                        </td>
                        <td className={TD}>
                          <span
                            className="block truncate font-mono text-[10px] text-fg/75"
                            title={item.ports}
                          >
                            {item.ports || DASH}
                          </span>
                        </td>
                        <td className={cn(TD, "whitespace-nowrap tabular-nums text-muted-foreground")}>
                          <span title={`${shortTime(item.created)} · ${item.created}`}>
                            {relTime(item.created, now)}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/60">
            <span>restart = “reset”</span>
            <span>sorted running → exited → other</span>
            <span>10s poll</span>
          </div>
        </div>
      ) : containers.loading ? null : (
        <div className="flex min-h-[52vh] items-center justify-center text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
          no containers data
        </div>
      )}
    </Panel>
  );
}
