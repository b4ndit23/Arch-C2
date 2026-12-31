import { useEffect, useMemo, useState, type ReactNode } from "react";

import {
  Bar,
  KV,
  SectionTitle,
  SeverityBadge,
  Stat,
  Tag,
  TONE_TEXT,
  type Tone,
} from "@/components/Bits";
import { Panel } from "@/components/Panel";
import { AreaChart } from "@/components/dithercn/area-chart";
import { Gauge } from "@/components/dithercn/gauge";
import { StatCard } from "@/components/dithercn/stat-card";
import { apiPost, useApi, useStream } from "@/lib/api";
import { DASH, humanBytes, pct, relTime, shortTime, uptime } from "@/lib/format";
import type {
  ActionResult,
  BluetoothRepairData,
  Finding,
  MetricsSample,
  OverviewResponse,
  ServicesData,
  Severity,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const REFRESH_MS = 5000;
const SERVICES_REFRESH_MS = 30000;
const CHART_SAMPLES = 60;
const MAX_FINDINGS = 5;
const MAX_FAILED_UNITS = 8;

const SEVERITY_ORDER: Record<Severity, number> = { crit: 0, warn: 1, info: 2, ok: 3 };

/** Tone → app palette CSS variables (index.css --chart-1..5 / --destructive / --muted-foreground). */
const GAUGE_COLOR: Record<Tone, string> = {
  amber: "--chart-3",
  cyan: "--chart-1",
  danger: "--destructive",
  mint: "--chart-4",
  muted: "--muted-foreground",
  pink: "--chart-2",
  violet: "--chart-5",
};

/** Compact terminal sizing for the dithercn StatCard (rounded SaaS card → dense tile). */
const LOAD_CARD =
  "rounded-[2px] border-edge bg-panel-2 [&>div]:gap-0.5 [&>div]:p-2 [&>div>span:first-child]:text-[9px] [&>div>span:first-child]:uppercase [&>div>span:first-child]:tracking-[0.14em] [&>div>span:first-child]:text-muted-foreground [&>div>span:nth-child(2)]:text-[16px] [&>div>span:nth-child(2)]:font-medium [&>div>span:nth-child(2)]:leading-none";

/** Small uppercase label used by the summary-card fact cells. */
const FACT_LABEL = "text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground";

interface ChartPoint {
  t: string;
  cpu: number;
  mem: number;
}

const REPAIR_BTN =
  "inline-flex shrink-0 items-center rounded-[2px] border px-1.5 py-0.5 text-[9px] uppercase tracking-[0.14em] transition-colors disabled:cursor-not-allowed disabled:opacity-40";

/** Two-step guided repair for an audio device paired LE-only (finding bluetooth.audio_bearer). */
function BluetoothRepairButton({
  addr,
  name,
  onDone,
}: {
  addr: string;
  name: string;
  onDone: () => void;
}) {
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ text: string; tone: Tone } | null>(null);

  useEffect(() => {
    if (!armed) return;
    const timer = window.setTimeout(() => setArmed(false), 30000);
    return () => window.clearTimeout(timer);
  }, [armed]);

  const run = async () => {
    setBusy(true);
    setNote(null);
    try {
      const res = await apiPost<ActionResult<BluetoothRepairData>>("/api/action", {
        action: "bluetooth.repair",
        addr,
        confirm: true,
      });
      const data = res?.result?.data ?? null;
      const ok = Boolean(res?.ok && res.result?.ok && data?.ok);
      setNote(
        ok
          ? { text: "classic bond restored", tone: "mint" }
          : { text: data?.error || res?.result?.error?.message || "repair failed", tone: "danger" },
      );
      if (ok) onDone();
    } catch (err) {
      setNote({ text: err instanceof Error ? err.message : String(err), tone: "danger" });
    } finally {
      setBusy(false);
      setArmed(false);
    }
  };

  return (
    <span className="ml-auto inline-flex items-center gap-1.5">
      {note ? (
        <span className={cn("text-[9.5px]", TONE_TEXT[note.tone])}>{note.text}</span>
      ) : null}
      {armed ? (
        <>
          <span className="text-[9.5px] text-amber">put {name} in pairing mode, then</span>
          <button
            type="button"
            disabled={busy}
            aria-busy={busy ? true : undefined}
            title="Run the classic re-pair now"
            onClick={() => void run()}
            className={cn(REPAIR_BTN, "border-mint/40 bg-mint/10 text-mint hover:bg-mint/20", busy && "animate-pulse")}
          >
            {busy ? "…" : "CONFIRM"}
          </button>
          <button
            type="button"
            disabled={busy}
            title="Cancel"
            onClick={() => setArmed(false)}
            className={cn(REPAIR_BTN, "border-edge bg-panel-2 text-muted-foreground hover:text-fg")}
          >
            ×
          </button>
        </>
      ) : (
        <button
          type="button"
          title={`Re-bond ${name} over classic Bluetooth — put it in pairing mode first`}
          onClick={() => {
            setNote(null);
            setArmed(true);
          }}
          className={cn(REPAIR_BTN, "border-cyan/40 bg-cyan/10 text-cyan hover:bg-cyan/20")}
        >
          REPAIR
        </button>
      )}
    </span>
  );
}

function scoreTone(score: number): Tone {
  if (!Number.isFinite(score)) return "muted";
  if (score >= 80) return "mint";
  if (score >= 60) return "amber";
  return "danger";
}

function levelTone(percent: number, warn: number, crit: number): Tone {
  if (!Number.isFinite(percent)) return "muted";
  if (percent >= crit) return "danger";
  if (percent >= warn) return "amber";
  return "cyan";
}

function tempTone(temp: number | null | undefined): Tone {
  if (temp === null || temp === undefined || !Number.isFinite(temp)) return "muted";
  if (temp >= 85) return "danger";
  if (temp >= 75) return "amber";
  return "mint";
}

function loadColor(value: number, cores: number): string {
  if (!Number.isFinite(value) || cores <= 0) return GAUGE_COLOR.cyan;
  if (value >= cores) return GAUGE_COLOR.danger;
  if (value >= cores * 0.7) return GAUGE_COLOR.amber;
  return GAUGE_COLOR.cyan;
}

/** Plain status word for a load value (same thresholds as loadColor). */
function loadStatus(value: number, cores: number): { label: string; tone: Tone } {
  if (!Number.isFinite(value) || cores <= 0) return { label: DASH, tone: "muted" };
  if (value >= cores) return { label: "SATURATED", tone: "danger" };
  if (value >= cores * 0.7) return { label: "BUSY", tone: "amber" };
  if (value >= cores * 0.25) return { label: "OK", tone: "cyan" };
  return { label: "IDLE", tone: "mint" };
}

/** Load as a percentage of total core capacity (100% = every core busy). */
function loadPercent(value: number, cores: number): number {
  if (!Number.isFinite(value) || !Number.isFinite(cores) || cores <= 0) return NaN;
  return (value / cores) * 100;
}

/** Short trend hint: 1-minute load compared with the 15-minute average. */
function loadTrend(
  one: number,
  fifteen: number,
): { arrow: string; text: string; tone: Tone; title: string } {
  if (!Number.isFinite(one) || !Number.isFinite(fifteen)) {
    return {
      arrow: "→",
      text: "steady vs 15M",
      tone: "muted",
      title: "1-minute load compared with the 15-minute average",
    };
  }
  if (fifteen <= 0) {
    return one > 0
      ? {
          arrow: "▲",
          text: "rising vs 15M",
          tone: "amber",
          title: "1-minute load is above the 15-minute average",
        }
      : {
          arrow: "→",
          text: "steady vs 15M",
          tone: "muted",
          title: "1-minute load matches the 15-minute average",
        };
  }
  const change = (one - fifteen) / fifteen;
  const magnitude = pct(Math.abs(change) * 100, 0);
  if (change >= 0.05) {
    return {
      arrow: "▲",
      text: "rising vs 15M",
      tone: "amber",
      title: `1-minute load is ${magnitude} above the 15-minute average`,
    };
  }
  if (change <= -0.05) {
    return {
      arrow: "▼",
      text: "falling vs 15M",
      tone: "mint",
      title: `1-minute load is ${magnitude} below the 15-minute average`,
    };
  }
  return {
    arrow: "→",
    text: "steady vs 15M",
    tone: "muted",
    title: "1-minute load is within 5% of the 15-minute average",
  };
}

function serviceStateTone(state: string): Tone {
  const value = state.toLowerCase();
  if (value === "active" || value === "reloaded") return "mint";
  if (value === "failed") return "danger";
  if (value === "activating" || value === "deactivating" || value === "reloading") return "amber";
  return "muted";
}

function clockOf(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso.length > 19 ? iso.slice(11, 19) : iso;
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9),
  );
}

function Tile({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("border border-edge/60 bg-bg p-2.5", className)}>{children}</div>
  );
}

function Missing({ children }: { children: ReactNode }) {
  return (
    <div className="border border-dashed border-edge/70 px-2 py-3 text-center text-[10px] uppercase tracking-[0.2em] text-muted-foreground/70">
      {children}
    </div>
  );
}

function CoreBody({
  data,
  sample,
  samples,
  connected,
  onRefresh,
}: {
  data: OverviewResponse;
  sample: MetricsSample | null;
  samples: MetricsSample[];
  connected: boolean;
  onRefresh: () => void;
}) {
  const { status, health } = data;
  const host = status.host;
  const counts = health.counts;
  const score = health.score;
  const scoreLevel = scoreTone(score);
  const clean = counts.crit + counts.warn === 0;

  const findings = useMemo(() => sortFindings(health.findings), [health.findings]);
  const topFindings = findings.slice(0, MAX_FINDINGS);

  const cpuPercent = sample?.cpu.percent ?? status.cpu.percent;
  const perCore =
    sample && sample.cpu.per_core.length > 0 ? sample.cpu.per_core : status.cpu.per_core;
  const cores = status.load.cores > 0 ? status.load.cores : perCore.length;
  const memory = sample?.memory ?? status.memory;
  const swap = sample?.swap ?? status.swap;
  const load = sample?.load ?? status.load;
  const disks = sample && sample.disks.length > 0 ? sample.disks : status.disks;
  const temp = sample?.temp_c ?? status.cpu.temp_c;
  const services = status.services;
  const specs = status.specs ?? null;
  const users = status.users ?? null;
  const audio = status.audio ?? null;
  const bluetooth = status.bluetooth ?? null;

  const servicesApi = useApi<ServicesData>("/api/services", {
    refreshMs: SERVICES_REFRESH_MS,
  });
  const failedUnits = services.failed_units ?? [];
  const shownFailedUnits = failedUnits.slice(0, MAX_FAILED_UNITS);
  const boot = servicesApi.data?.boot ?? null;
  const bootUnits = boot?.units ?? [];
  const bootActive = bootUnits.filter((unit) => unit.state === "active").length;

  const chartData = useMemo<ChartPoint[]>(
    () =>
      samples.slice(-CHART_SAMPLES).map((entry) => ({
        t: clockOf(entry.ts),
        cpu: entry.cpu.percent,
        mem: entry.memory.percent,
      })),
    [samples],
  );

  const cpuTone = levelTone(cpuPercent, 75, 90);
  const memTone = levelTone(memory.percent, 75, 90);
  const swapTone = levelTone(swap.percent, 75, 90);
  const tempLevel = tempTone(temp);
  const loadWindows = [
    { label: "1M", value: load.one },
    { label: "5M", value: load.five },
    { label: "15M", value: load.fifteen },
  ] as const;
  const loadNow = loadStatus(load.one, cores);
  const loadTrendHint = loadTrend(load.one, load.fifteen);

  const specBoard = specs?.board ?? null;
  const gpuText = specs && specs.gpus.length > 0 ? specs.gpus.join(" · ") : DASH;
  const boardText = specBoard
    ? [specBoard.vendor, specBoard.product].filter(Boolean).join(" ") || DASH
    : DASH;
  const boardSub =
    specBoard?.board && specBoard.board !== specBoard.product ? specBoard.board : null;
  const biosText = specBoard
    ? [specBoard.bios_version, specBoard.bios_date].filter(Boolean).join(" · ") || DASH
    : DASH;
  const audioSink = audio?.default_sink ?? null;
  const audioSource = audio?.default_source ?? null;
  const sinkTone: Tone = audioSink
    ? audioSink.mute
      ? "muted"
      : levelTone(audioSink.volume_percent ?? 0, 80, 95)
    : "muted";
  const sourceTone: Tone = audioSource
    ? audioSource.mute
      ? "muted"
      : levelTone(audioSource.volume_percent ?? 0, 80, 95)
    : "muted";

  return (
    <div className="flex flex-col gap-3.5">
      {/* ── Summary card: health score, findings, uptime, host facts ───────── */}
      <Tile className="flex flex-wrap items-center gap-x-5 gap-y-4">
        <Gauge
          value={score}
          label="HEALTH SCORE"
          min={0}
          max={100}
          variant="dial"
          size={148}
          unit="/100"
          format={{ maximumFractionDigits: 0 }}
          showRange={false}
          color={GAUGE_COLOR[scoreLevel]}
          className="shrink-0"
        />
        <div className="flex w-[136px] shrink-0 flex-col gap-1.5 self-center lg:border-l lg:border-edge/50 lg:pl-5">
          <span className={FACT_LABEL}>findings</span>
          <SeverityBadge severity="crit" count={counts.crit} className="w-full justify-between" />
          <SeverityBadge severity="warn" count={counts.warn} className="w-full justify-between" />
          <SeverityBadge severity="info" count={counts.info} className="w-full justify-between" />
        </div>

        <dl className="grid min-w-[280px] flex-1 grid-cols-2 gap-x-5 gap-y-3 sm:grid-cols-3 lg:border-l lg:border-edge/50 lg:pl-5 2xl:grid-cols-6">
          <div className="min-w-0">
            <dt className={FACT_LABEL}>uptime</dt>
            <dd className="mt-1 text-[26px] font-medium leading-none tracking-tight tabular-nums text-fg">
              {uptime(host.uptime_s)}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className={FACT_LABEL}>host</dt>
            <dd className="mt-1 flex h-[26px] min-w-0 items-center">
              <Tag tone="cyan" title={host.hostname} className="max-w-full">
                <span className="min-w-0 truncate">{host.hostname}</span>
              </Tag>
            </dd>
          </div>
          <div className="min-w-0">
            <dt className={FACT_LABEL}>os</dt>
            <dd className="mt-1 flex h-[26px] min-w-0 items-center">
              <span
                className="truncate text-[11.5px] text-fg/90"
                title={`${host.os} ${host.arch}`}
              >
                {host.os} {host.arch}
              </span>
            </dd>
          </div>
          <div className="min-w-0">
            <dt className={FACT_LABEL}>kernel</dt>
            <dd className="mt-1 flex h-[26px] min-w-0 items-center">
              <span className="truncate font-mono text-[11px] text-fg/90" title={host.kernel}>
                {host.kernel}
              </span>
            </dd>
          </div>
          <div className="min-w-0">
            <dt className={FACT_LABEL}>user</dt>
            <dd className="mt-1 flex h-[26px] min-w-0 items-center">
              <Tag title={host.user} className="max-w-full">
                <span className="min-w-0 truncate">{host.user}</span>
              </Tag>
            </dd>
          </div>
          <div className="min-w-0">
            <dt className={FACT_LABEL}>tz</dt>
            <dd className="mt-1 flex h-[26px] min-w-0 items-center">
              <Tag title={host.timezone} className="max-w-full">
                <span className="min-w-0 truncate">{host.timezone}</span>
              </Tag>
            </dd>
          </div>
        </dl>
      </Tile>

      {/* ── Core facts: specs, users, audio, bluetooth ─────────────────────── */}
      <div className="grid gap-3 lg:grid-cols-12">
        <Tile className="flex flex-col lg:col-span-7">
          <SectionTitle
            tone="violet"
            className="mb-2"
            right={<span className="uppercase tracking-[0.12em]">{host.hostname}</span>}
          >
            SYSTEM SPECS
          </SectionTitle>
          {!specs ? (
            <Missing>system specs unavailable</Missing>
          ) : (
            <div className="flex min-w-0 flex-col">
              <KV label="CPU" value={specs.cpu_model ?? DASH} title={specs.cpu_model ?? undefined} />
              <KV
                label="CORES"
                value={
                  specs.physical_cores !== null && specs.logical_threads !== null
                    ? `${specs.physical_cores}c / ${specs.logical_threads}t`
                    : DASH
                }
                title="physical cores / logical threads"
              />
              <KV label="GPU" value={gpuText} title={gpuText} />
              <KV label="RAM" value={humanBytes(memory.total)} title={humanBytes(memory.total)} />
              <KV label="SWAP" value={humanBytes(swap.total)} title={humanBytes(swap.total)} />
              <KV
                label="BOARD"
                value={boardSub ? `${boardText} · ${boardSub}` : boardText}
                title={boardSub ? `${boardText} · board ${boardSub}` : boardText}
              />
              <KV
                label="BIOS"
                value={biosText}
                title={
                  specBoard
                    ? `BIOS ${specBoard.bios_version ?? DASH} · ${specBoard.bios_date ?? DASH}`
                    : undefined
                }
              />
              <KV
                label="DISKS"
                value={
                  specs.disk_count !== null
                    ? `${specs.disk_count} drive${specs.disk_count === 1 ? "" : "s"} · ${humanBytes(specs.disk_total)}`
                    : DASH
                }
              />
            </div>
          )}
        </Tile>

        <Tile className="flex flex-col lg:col-span-5">
          <SectionTitle
            tone="cyan"
            className="mb-2"
            right={
              users ? (
                <Tag tone={users.is_admin ? "amber" : "muted"}>
                  {users.admin_group.toUpperCase()} {users.is_admin ? "ADMIN" : "NO"}
                </Tag>
              ) : undefined
            }
          >
            USERS
          </SectionTitle>
          {!users ? (
            <Missing>users unavailable</Missing>
          ) : (
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <Tag tone="cyan">CURRENT {users.current || DASH}</Tag>
                <Tag tone={users.is_admin ? "amber" : "muted"}>
                  {users.is_admin ? "WHEEL MEMBER" : "NOT IN WHEEL"}
                </Tag>
              </div>

              <div className="border-t border-edge/50 pt-1.5">
                <div className="mb-1 flex items-baseline justify-between gap-2">
                  <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                    SESSIONS
                  </span>
                  <span className="text-[10px] tabular-nums text-muted-foreground">
                    {users.sessions.length}
                  </span>
                </div>
                {users.sessions.length === 0 ? (
                  <div className="text-[10px] uppercase tracking-[0.14em] text-muted-foreground/70">
                    no active sessions
                  </div>
                ) : (
                  <div className="flex flex-col gap-0.5">
                    {users.sessions.map((session) => (
                      <div
                        key={`${session.user}:${session.tty}:${session.login_at}`}
                        className="flex items-baseline justify-between gap-2 text-[10.5px]"
                      >
                        <span className="min-w-0 truncate text-fg/90">
                          {session.user}{" "}
                          <span className="text-muted-foreground">@{session.tty}</span>
                        </span>
                        <span className="shrink-0 text-[10px] tabular-nums text-muted-foreground">
                          {shortTime(session.login_at)}
                          {session.remote ? ` · ${session.remote}` : ""}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="border-t border-edge/50 pt-1.5">
                <div className="mb-1 flex items-baseline justify-between gap-2">
                  <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                    LOGIN-SHELL ACCOUNTS
                  </span>
                  <span className="text-[10px] tabular-nums text-muted-foreground">
                    {users.account_count}
                    {users.accounts_truncated ? ` · showing ${users.accounts.length}` : ""}
                  </span>
                </div>
                {users.accounts.length === 0 ? (
                  <div className="text-[10px] uppercase tracking-[0.14em] text-muted-foreground/70">
                    no login-shell accounts
                  </div>
                ) : (
                  <div className="flex flex-wrap gap-1">
                    {users.accounts.map((account) => (
                      <Tag
                        key={account.name}
                        tone={account.admin ? "amber" : undefined}
                        title={`${account.home} · ${account.shell}`}
                        className="normal-case tracking-[0.04em]"
                      >
                        {account.name}
                        <span className="text-[9.5px] tracking-[0.02em] text-muted-foreground/80">
                          {account.shell.split("/").pop() || account.shell}
                        </span>
                      </Tag>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </Tile>

        <Tile className="flex flex-col lg:col-span-7">
          <SectionTitle
            tone="pink"
            className="mb-2"
            right={
              audio ? (
                <span className="flex items-center gap-1">
                  <Tag tone={audio.pipewire ? "mint" : "muted"}>
                    {audio.pipewire ? "PIPEWIRE" : "PULSE"}
                  </Tag>
                  {audio.wireplumber ? <Tag tone="mint">WIREPLUMBER</Tag> : null}
                </span>
              ) : undefined
            }
          >
            AUDIO
          </SectionTitle>
          {!audio || !audio.available ? (
            <Missing>audio server unavailable</Missing>
          ) : (
            <>
              <div className="grid gap-x-4 gap-y-2 sm:grid-cols-2">
                <div className="min-w-0">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                      OUTPUT
                    </span>
                    <div className="flex items-center gap-1">
                      {audioSink?.mute ? <Tag tone="amber">MUTE</Tag> : null}
                      <span className={cn("text-[11.5px] font-medium tabular-nums", TONE_TEXT[sinkTone])}>
                        {audioSink && audioSink.volume_percent !== null
                          ? pct(audioSink.volume_percent)
                          : DASH}
                      </span>
                    </div>
                  </div>
                  <div
                    className="mt-0.5 truncate text-[11px] text-fg/90"
                    title={audioSink?.description ?? undefined}
                  >
                    {audioSink?.description ?? DASH}
                  </div>
                  <div
                    className="truncate text-[9.5px] text-muted-foreground/80"
                    title={audioSink?.name ?? undefined}
                  >
                    {audioSink?.name ?? (audio.sink_count === 0 ? "no sink" : DASH)}
                  </div>
                  <Bar
                    percent={audioSink?.volume_percent ?? 0}
                    tone={sinkTone}
                    className="mt-1"
                    title={`default sink volume ${audioSink?.volume_percent ?? 0}%`}
                  />
                </div>

                <div className="min-w-0 sm:border-l sm:border-edge/50 sm:pl-4">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                      MIC / INPUT
                    </span>
                    <div className="flex items-center gap-1">
                      {audioSource?.mute ? <Tag tone="amber">MUTE</Tag> : null}
                      <span className={cn("text-[11.5px] font-medium tabular-nums", TONE_TEXT[sourceTone])}>
                        {audioSource && audioSource.volume_percent !== null
                          ? pct(audioSource.volume_percent)
                          : DASH}
                      </span>
                    </div>
                  </div>
                  <div
                    className="mt-0.5 truncate text-[11px] text-fg/90"
                    title={audioSource?.description ?? undefined}
                  >
                    {audioSource?.description ?? DASH}
                  </div>
                  <div
                    className="truncate text-[9.5px] text-muted-foreground/80"
                    title={audioSource?.name ?? undefined}
                  >
                    {audioSource?.name ?? (audio.source_count === 0 ? "no source" : DASH)}
                  </div>
                  <Bar
                    percent={audioSource?.volume_percent ?? 0}
                    tone={sourceTone}
                    className="mt-1"
                    title={`default source volume ${audioSource?.volume_percent ?? 0}%`}
                  />
                </div>
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-edge/50 pt-1.5 text-[10px] text-muted-foreground">
                <span className="uppercase tracking-[0.14em]">SERVER</span>
                <span className="min-w-0 truncate text-fg/85">
                  {audio.server_name ?? DASH}
                  {audio.server_version ? ` · ${audio.server_version}` : ""}
                </span>
                <span className="ml-auto tabular-nums">
                  {audio.sink_count} sink{audio.sink_count === 1 ? "" : "s"} · {audio.source_count}{" "}
                  source{audio.source_count === 1 ? "" : "s"}
                </span>
              </div>
            </>
          )}
        </Tile>

        <Tile className="flex flex-col lg:col-span-5">
          <SectionTitle
            tone="mint"
            className="mb-2"
            right={
              bluetooth ? (
                <span className="flex items-center gap-1">
                  <Tag tone={bluetooth.powered ? "mint" : "muted"}>
                    {bluetooth.powered ? "POWERED" : "OFF"}
                  </Tag>
                  {bluetooth.discoverable !== null ? (
                    <Tag tone={bluetooth.discoverable ? "amber" : "muted"}>
                      {bluetooth.discoverable ? "DISCOVERABLE" : "HIDDEN"}
                    </Tag>
                  ) : null}
                </span>
              ) : undefined
            }
          >
            BLUETOOTH
          </SectionTitle>
          {!bluetooth ? (
            <Missing>bluetooth unavailable</Missing>
          ) : (
            <div className="flex flex-col gap-2">
              <div className="grid grid-cols-2 gap-2">
                <Stat
                  label="PAIRED"
                  value={bluetooth.paired_count}
                  hint="known devices"
                  tone={bluetooth.paired_count > 0 ? undefined : "muted"}
                />
                <Stat
                  label="CONNECTED"
                  value={bluetooth.connected_count}
                  hint="active links"
                  tone={bluetooth.connected_count > 0 ? "mint" : "muted"}
                />
              </div>
              <div className="border-t border-edge/50 pt-1.5">
                <div className="mb-1 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                  CONNECTED DEVICES
                </div>
                {bluetooth.connected.length === 0 ? (
                  <div className="text-[10px] uppercase tracking-[0.14em] text-muted-foreground/70">
                    {bluetooth.powered ? "no connected devices" : "bluetooth is off"}
                  </div>
                ) : (
                  <div className="flex flex-wrap gap-1">
                    {bluetooth.connected.map((name) => (
                      <Tag key={name} tone="cyan">
                        {name}
                      </Tag>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </Tile>
      </div>

      {/* ── Live telemetry: CPU + stream chart, memory/swap/temp, load ── */}
      <div className="grid gap-3 xl:grid-cols-12">
        <Tile className="flex flex-col xl:col-span-8">
          <SectionTitle
            tone="cyan"
            className="mb-2"
            right={
              <Tag tone={connected ? "mint" : "amber"}>
                {connected ? "SSE LIVE" : "SSE SYNC"}
              </Tag>
            }
          >
            LIVE CPU
          </SectionTitle>

          <div className="min-w-0">
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
              <span
                className={cn(
                  "text-[36px] font-semibold leading-none tracking-tight tabular-nums",
                  TONE_TEXT[cpuTone],
                )}
              >
                {pct(cpuPercent, 1)}
              </span>
              <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                current
              </span>
            </div>
            <div className="mt-1 truncate text-[10px] text-muted-foreground" title={status.cpu.model}>
              {status.cpu.model}
            </div>
          </div>

          <div className="mt-2.5 grid grid-cols-2 gap-x-3 gap-y-1.5 sm:grid-cols-4">
            {perCore.length === 0 ? (
              <div className="col-span-full text-[10px] uppercase tracking-[0.18em] text-muted-foreground/70">
                no per-core data
              </div>
            ) : (
              perCore.map((value, index) => {
                const tone = levelTone(value, 75, 90);
                return (
                  <div key={index} className="min-w-0">
                    <div className="mb-1 flex items-baseline justify-between gap-2 text-[9.5px]">
                      <span className="uppercase tracking-[0.14em] text-muted-foreground">
                        C{index}
                      </span>
                      <span className={cn("tabular-nums", TONE_TEXT[tone])}>{pct(value, 1)}</span>
                    </div>
                    <Bar percent={value} tone={tone} />
                  </div>
                );
              })
            )}
          </div>

          <div className="mt-3 min-w-0">
            <div className="mb-1 flex items-baseline justify-between gap-2 text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground">
              <span>
                CPU % / MEMORY % · rolling {chartData.length} sample
                {chartData.length === 1 ? "" : "s"}
              </span>
              <span className="text-muted-foreground/60">window {CHART_SAMPLES}</span>
            </div>
            {chartData.length === 0 ? (
              <div className="flex h-[170px] items-center justify-center border border-dashed border-edge/70 text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
                awaiting stream samples…
              </div>
            ) : (
              <AreaChart<ChartPoint>
                data={chartData}
                x="t"
                series={[
                  { label: "CPU %", value: "cpu", color: "--chart-1" },
                  { label: "MEM %", value: "mem", color: "--chart-2" },
                ]}
                height={170}
                axes
                tooltip
                legend
                animate={false}
                format={(value: number) => `${Math.round(value)}%`}
                className="w-full"
              />
            )}
          </div>
        </Tile>

        <div className="flex flex-col gap-3 xl:col-span-4">
          {/* Memory / swap / temperature */}
          <Tile className="flex flex-col gap-2.5">
            <div>
              <SectionTitle
                tone="pink"
                className="mb-1.5"
                right={<span className="tabular-nums text-fg/80">{pct(memory.percent, 1)}</span>}
              >
                MEMORY
              </SectionTitle>
              <Bar percent={memory.percent} tone={memTone} />
              <div className="mt-1 text-[10px] tabular-nums text-fg/80">
                {humanBytes(memory.used)} <span className="text-muted-foreground">/</span>{" "}
                {humanBytes(memory.total)}
              </div>
            </div>
            <div>
              <SectionTitle
                tone="violet"
                className="mb-1.5"
                right={<span className="tabular-nums text-fg/80">{pct(swap.percent, 1)}</span>}
              >
                SWAP
              </SectionTitle>
              <Bar percent={swap.percent} tone={swapTone} />
              <div className="mt-1 text-[10px] tabular-nums text-fg/80">
                {humanBytes(swap.used)} <span className="text-muted-foreground">/</span>{" "}
                {humanBytes(swap.total)}
              </div>
            </div>
            <div className="flex items-baseline justify-between gap-3 border-t border-edge/50 pt-2">
              <span className="text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                TEMP
              </span>
              <span
                className={cn(
                  "text-[15px] font-medium leading-none tabular-nums",
                  TONE_TEXT[tempLevel],
                )}
              >
                {temp === null || temp === undefined ? DASH : `${temp.toFixed(1)}°C`}
              </span>
            </div>
          </Tile>

          {/* Load averages */}
          <Tile className="flex flex-col">
            <SectionTitle
              tone="amber"
              className="mb-2"
              right={
                <span className="uppercase tracking-[0.12em]">
                  <span className="tabular-nums text-fg/85">{cores}</span> cores
                </span>
              }
            >
              LOAD AVERAGE
            </SectionTitle>
            <div className="grid grid-cols-3 gap-2">
              {loadWindows.map((entry) => {
                const status = loadStatus(entry.value, cores);
                const percent = loadPercent(entry.value, cores);
                return (
                  <div key={entry.label} className="flex min-w-0 flex-col gap-1">
                    <StatCard
                      label={entry.label}
                      value={entry.value}
                      color={loadColor(entry.value, cores)}
                      className={LOAD_CARD}
                    />
                    <div
                      className="px-0.5 text-[9.5px] leading-none tabular-nums"
                      title={`${entry.label} load ${entry.value.toFixed(2)} = ${pct(percent, 0)} of ${cores} cores (${status.label})`}
                    >
                      <span className={cn("font-medium", TONE_TEXT[status.tone])}>
                        {pct(percent, 0)}
                      </span>
                      <span className="text-muted-foreground"> of {cores} cores</span>
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-edge/50 pt-2">
              <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                1M
              </span>
              <Tag tone={loadNow.tone}>{loadNow.label}</Tag>
              <span
                className={cn(
                  "text-[9.5px] uppercase tracking-[0.12em] tabular-nums",
                  TONE_TEXT[loadTrendHint.tone],
                )}
                title={loadTrendHint.title}
              >
                {loadTrendHint.arrow} {loadTrendHint.text}
              </span>
            </div>
            <p
              className="mt-1.5 text-[9.5px] leading-snug text-muted-foreground"
              title={`Load average = average number of runnable + uninterruptible (blocked) tasks over 1, 5 and 15 minutes. 100% = all ${cores} cores busy; above 100% = tasks waiting for CPU.`}
            >
              avg runnable + blocked tasks · 100% = all {cores} cores busy
            </p>
          </Tile>
        </div>
      </div>

      {/* ── Disks + failed units ───────────────────────────────────────────── */}
      <div className="grid gap-3 lg:grid-cols-12">
        <Tile className="flex flex-col lg:col-span-7">
          <SectionTitle
            tone="amber"
            className="mb-2"
            right={
              <span className="tabular-nums">
                {disks.length} mount{disks.length === 1 ? "" : "s"}
              </span>
            }
          >
            DISKS
          </SectionTitle>
          {disks.length === 0 ? (
            <div className="px-2 py-5 text-center text-[10px] uppercase tracking-[0.2em] text-muted-foreground/70">
              no disks reported
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              {disks.map((disk) => {
                const fs = disk.fstype ?? disk.fs ?? null;
                const tone = levelTone(disk.percent, 80, 90);
                return (
                  <div key={`${disk.mount}:${fs ?? ""}`} className="min-w-0">
                    <div className="flex items-baseline justify-between gap-2">
                      <div className="flex min-w-0 items-baseline gap-1.5">
                        <span className="truncate text-[11.5px] text-fg">{disk.mount}</span>
                        {fs ? (
                          <span className="shrink-0 text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground">
                            {fs}
                          </span>
                        ) : null}
                      </div>
                      <span className="shrink-0 text-[10px] tabular-nums text-muted-foreground">
                        <span className={cn("text-fg/85", TONE_TEXT[tone])}>
                          {pct(disk.percent)}
                        </span>
                        {" · "}
                        {humanBytes(disk.used)} / {humanBytes(disk.total)}
                      </span>
                    </div>
                    <Bar percent={disk.percent} tone={tone} className="mt-1" />
                  </div>
                );
              })}
            </div>
          )}
        </Tile>

        <Tile className="flex flex-col lg:col-span-5">
          <SectionTitle tone="violet" className="mb-1.5">
            FAILED UNITS
          </SectionTitle>
          <p className="text-[10.5px] leading-snug text-muted-foreground">
            systemd services that failed to start{" "}
            <span className="whitespace-nowrap">
              (<code className="font-mono text-fg/80">systemctl --failed</code>)
            </span>
          </p>
          <div className="mt-2.5 grid grid-cols-2 gap-2">
            <div className="min-w-0 border border-edge/60 bg-panel-2 px-2.5 py-2">
              <Stat
                label="SYSTEM UNITS"
                value={services.failed_system}
                tone={services.failed_system > 0 ? "danger" : "muted"}
              />
            </div>
            <div className="min-w-0 border border-edge/60 bg-panel-2 px-2.5 py-2">
              <Stat
                label="USER UNITS"
                value={services.failed_user}
                tone={services.failed_user > 0 ? "danger" : "muted"}
              />
            </div>
          </div>
          {services.failed_system + services.failed_user === 0 && failedUnits.length === 0 ? (
            <div className="mt-2 flex items-center gap-1.5 border border-mint/40 bg-mint-soft px-2.5 py-1.5 text-[10px] uppercase tracking-[0.14em] text-mint">
              <span aria-hidden>●</span>
              <span>no failed units</span>
            </div>
          ) : null}
          {failedUnits.length > 0 ? (
            <div className="mt-2 border-t border-edge/50 pt-1.5">
              <div className="mb-1 flex items-baseline justify-between gap-2">
                <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                  FAILED UNIT DETAILS
                </span>
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {failedUnits.length > MAX_FAILED_UNITS
                    ? `showing ${MAX_FAILED_UNITS} of ${failedUnits.length}`
                    : failedUnits.length}
                </span>
              </div>
              <div className="flex flex-col gap-1">
                {shownFailedUnits.map((unit) => (
                  <div
                    key={`${unit.scope}:${unit.unit}`}
                    className="min-w-0 border border-edge/60 bg-panel-2 px-2 py-1"
                  >
                    <div className="flex items-center gap-1.5">
                      <Tag tone={unit.scope === "system" ? "danger" : "amber"}>
                        {unit.scope}
                      </Tag>
                      <span
                        className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-fg"
                        title={unit.unit}
                      >
                        {unit.unit}
                      </span>
                      {unit.sub ? (
                        <span className="shrink-0 text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
                          {unit.sub}
                        </span>
                      ) : null}
                    </div>
                    {unit.description ? (
                      <div
                        className="mt-0.5 truncate text-[10px] text-muted-foreground"
                        title={unit.description}
                      >
                        {unit.description}
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            </div>
          ) : services.failed_system + services.failed_user > 0 ? (
            <div className="mt-2 text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground/70">
              unit details unavailable
            </div>
          ) : null}
        </Tile>
      </div>

      {/* ── Boot services (enabled units + current cgroup memory) ─────────── */}
      <Tile className="flex flex-col">
        <SectionTitle
          tone="cyan"
          className="mb-1.5"
          right={
            boot ? (
              <span className="flex flex-wrap items-center justify-end gap-1.5">
                <span className="tabular-nums">{boot.count} enabled</span>
                <Tag tone={boot.total_memory_bytes > 0 ? "amber" : "muted"}>
                  {humanBytes(boot.total_memory_bytes)} charged
                </Tag>
              </span>
            ) : undefined
          }
        >
          BOOT SERVICES
        </SectionTitle>
        <p className="text-[10.5px] leading-snug text-muted-foreground">
          Every enabled system + user unit (<code className="font-mono text-fg/80">list-unit-files --state=enabled</code>).
          Enabled units start with the boot sequence, but enabled ≠ running: oneshot or
          condition-skipped units can stay inactive. Template units (e.g. getty@) are listed as
          template; their instances carry state and memory. Memory is each unit&apos;s current cgroup charge
          (<code className="font-mono text-fg/80">MemoryCurrent</code>); inactive units and
          unaccounted cgroups show {DASH}. Total sums currently charged enabled units.
        </p>
        {servicesApi.loading && !servicesApi.data ? (
          <div className="mt-2">
            <Missing>loading boot services…</Missing>
          </div>
        ) : servicesApi.error && !servicesApi.data ? (
          <div
            role="alert"
            className="mt-2 flex items-start gap-1.5 border border-danger/40 bg-danger-soft px-2.5 py-1.5 text-[10.5px] leading-snug text-danger"
          >
            <span aria-hidden className="font-semibold">
              !
            </span>
            <span className="min-w-0 break-words">{servicesApi.error}</span>
          </div>
        ) : !boot ? (
          <div className="mt-2">
            <Missing>boot services unavailable</Missing>
          </div>
        ) : bootUnits.length === 0 ? (
          <div className="mt-2">
            <Missing>no enabled units reported</Missing>
          </div>
        ) : (
          <>
            <div className="mt-2.5 grid grid-cols-3 gap-2">
              <div className="min-w-0 border border-edge/60 bg-panel-2 px-2.5 py-2">
                <Stat label="ENABLED UNITS" value={boot.count} hint="system + user" />
              </div>
              <div className="min-w-0 border border-edge/60 bg-panel-2 px-2.5 py-2">
                <Stat
                  label="MEMORY CHARGE"
                  value={humanBytes(boot.total_memory_bytes)}
                  hint="sum of current charges"
                  tone={boot.total_memory_bytes > 0 ? "amber" : "muted"}
                />
              </div>
              <div className="min-w-0 border border-edge/60 bg-panel-2 px-2.5 py-2">
                <Stat
                  label="ACTIVE NOW"
                  value={bootActive}
                  hint={`${boot.count - bootActive} inactive enabled`}
                  tone={bootActive > 0 ? "mint" : "muted"}
                />
              </div>
            </div>
            <div className="mt-2.5 border border-edge/60 bg-bg">
              <div className="grid grid-cols-[minmax(0,1fr)_auto_78px] items-center gap-2 border-b border-edge/50 bg-panel-2 px-2 py-1 text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
                <span>UNIT / DESCRIPTION</span>
                <span>STATE / SCOPE</span>
                <span className="text-right">MEMORY</span>
              </div>
              <div className="max-h-[340px] divide-y divide-edge/40 overflow-auto">
                {bootUnits.map((unit) => (
                  <div
                    key={`${unit.scope}:${unit.unit}`}
                    className="grid grid-cols-[minmax(0,1fr)_auto_78px] items-center gap-2 px-2 py-1"
                  >
                    <div className="min-w-0">
                      <div
                        className="truncate font-mono text-[10.5px] text-fg"
                        title={unit.unit}
                      >
                        {unit.unit}
                      </div>
                      {unit.description ? (
                        <div
                          className="truncate text-[9.5px] text-muted-foreground"
                          title={unit.description}
                        >
                          {unit.description}
                        </div>
                      ) : null}
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <Tag tone={serviceStateTone(unit.state)}>{unit.state || "unknown"}</Tag>
                      <Tag tone={unit.scope === "system" ? "cyan" : "violet"}>{unit.scope}</Tag>
                    </div>
                    <span
                      className="shrink-0 text-right text-[10.5px] tabular-nums text-fg/85"
                      title={
                        unit.memory_bytes === null
                          ? "no current cgroup memory charge"
                          : humanBytes(unit.memory_bytes)
                      }
                    >
                      {humanBytes(unit.memory_bytes)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
            {servicesApi.error ? (
              <div role="alert" className="mt-1.5 text-[10px] text-amber">
                refresh failed: {servicesApi.error}
              </div>
            ) : null}
          </>
        )}
        {servicesApi.data?.warnings && servicesApi.data.warnings.length > 0 ? (
          <div
            className="mt-1.5 text-[9.5px] leading-snug text-amber/90"
            title={servicesApi.data.warnings.join("\n")}
          >
            ! {servicesApi.data.warnings.slice(0, 2).join(" · ")}
            {servicesApi.data.warnings.length > 2
              ? ` · +${servicesApi.data.warnings.length - 2} more`
              : ""}
          </div>
        ) : null}
      </Tile>

      {/* ── Findings ───────────────────────────────────────────────────────── */}
      <section aria-label="Findings">
        <SectionTitle
          tone={clean ? "mint" : "danger"}
          right={
            <span className="flex flex-wrap items-center justify-end gap-1">
              <SeverityBadge severity="crit" count={counts.crit} />
              <SeverityBadge severity="warn" count={counts.warn} />
              <SeverityBadge severity="info" count={counts.info} />
            </span>
          }
        >
          FINDINGS
        </SectionTitle>

        {clean ? (
          <div className="mb-2 flex items-center gap-2 border border-mint/40 bg-mint-soft px-2.5 py-1.5 text-[10.5px] uppercase tracking-[0.16em] text-mint">
            <span aria-hidden>●</span>
            <span>NO CRITICAL OR WARNING FINDINGS</span>
            <span className="ml-auto tabular-nums text-mint/70">{counts.info} INFO</span>
          </div>
        ) : null}

        {topFindings.length === 0 ? (
          <div className="border border-edge/60 bg-bg px-2.5 py-3 text-center text-[10px] uppercase tracking-[0.2em] text-muted-foreground/70">
            no findings reported
          </div>
        ) : (
          <div className="divide-y divide-edge/50 border border-edge/60 bg-bg">
            {topFindings.map((finding) => (
              <div key={finding.id} className="flex flex-col gap-1 px-2.5 py-1.5">
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                  <SeverityBadge severity={finding.severity} />
                  <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                    {finding.id}
                  </span>
                  <span className="min-w-0 flex-1 text-[11.5px] text-fg" title={finding.detail}>
                    {finding.title}
                  </span>
                </div>
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 pl-0.5">
                  <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                    FIX
                  </span>
                  <code
                    className="min-w-0 break-words font-mono text-[10.5px] text-mint/90"
                    title={finding.fix}
                  >
                    {finding.fix || DASH}
                  </code>
                  {finding.id === "bluetooth.audio_bearer" &&
                  typeof finding.evidence?.addr === "string" ? (
                    <BluetoothRepairButton
                      addr={finding.evidence.addr}
                      name={
                        typeof finding.evidence.name === "string"
                          ? finding.evidence.name
                          : finding.evidence.addr
                      }
                      onDone={onRefresh}
                    />
                  ) : null}
                </div>
              </div>
            ))}
          </div>
        )}

        {findings.length > MAX_FINDINGS ? (
          <div className="mt-1 text-right text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
            showing {MAX_FINDINGS} of {findings.length} findings
          </div>
        ) : null}
      </section>
    </div>
  );
}

export default function Core() {
  const overview = useApi<OverviewResponse>("/api/overview", { refreshMs: REFRESH_MS });
  const stream = useStream();
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const generatedAt = overview.data?.generated_at ?? null;

  return (
    <Panel
      title="CORE"
      glyph="01"
      accent="cyan"
      className="min-h-[60vh]"
      loading={overview.loading && overview.data === null}
      error={overview.error}
      right={
        <span className="uppercase tracking-[0.16em]" title={generatedAt ?? undefined}>
          generated{" "}
          <span className="tabular-nums text-fg/80">{relTime(generatedAt, now)}</span>
        </span>
      }
    >
      {overview.data ? (
        <CoreBody
          data={overview.data}
          sample={stream.sample}
          samples={stream.samples}
          connected={stream.connected}
          onRefresh={overview.refresh}
        />
      ) : null}
    </Panel>
  );
}
