// ROUTINES — routine definitions with explicit RUN NOW, saved reports with a
// selected-report findings view, and the hermes-cron schedule table.

import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

import { SectionTitle, SeverityBadge, Tag } from "@/components/Bits";
import { Panel } from "@/components/Panel";
import { DitherSwitch } from "@/components/dithercn/dither-switch";
import { apiPost, useApi } from "@/lib/api";
import { DASH, relTime, shortTime } from "@/lib/format";
import type {
  ActionResult,
  CronJob,
  CronToggleData,
  Finding,
  RoutineReport,
  RoutinesResponse,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const TH =
  "whitespace-nowrap px-2 py-1 text-left text-[9.5px] font-medium uppercase tracking-[0.14em] text-muted-foreground";
const TD = "px-2 py-[5px] align-top text-[10.5px] leading-snug";

const BTN =
  "inline-flex items-center gap-1.5 rounded-[2px] border px-2 py-1 text-[10px] uppercase leading-none tracking-[0.16em] transition-colors disabled:cursor-not-allowed disabled:opacity-40";
const BTN_VIOLET = "border-violet/40 bg-violet/10 text-violet hover:bg-violet/20";

/** Shape returned in result.data by `archctl routine run <id>`. */
interface RoutineRunData {
  routine?: string;
  ok?: boolean;
  report_path?: string;
  score?: number | null;
  counts?: { crit: number; warn: number; info: number; ok: number };
  findings?: Finding[];
  saved_at?: string;
}

function useNowTick(ms: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), ms);
    return () => window.clearInterval(timer);
  }, [ms]);
  return now;
}

function timestampValue(iso: string): number {
  const value = new Date(iso).getTime();
  return Number.isFinite(value) ? value : 0;
}

function scoreClass(score: number | null | undefined): string {
  if (score === null || score === undefined) return "text-fg";
  if (score >= 80) return "text-mint";
  if (score >= 60) return "text-amber";
  return "text-danger";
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

function CountChips({ counts }: { counts: { crit: number; warn: number; info: number; ok: number } }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <SeverityBadge severity="crit" count={counts.crit} />
      <SeverityBadge severity="warn" count={counts.warn} />
      <SeverityBadge severity="info" count={counts.info} />
      <SeverityBadge severity="ok" count={counts.ok} />
    </span>
  );
}

function FindingLines({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return <div className="text-[10px] text-muted-foreground/60">no findings in this report</div>;
  }
  return (
    <div className="space-y-1.5">
      {findings.map((finding, index) => (
        <div
          key={`${finding.id}-${index}`}
          className="rounded-[2px] border border-edge/60 bg-bg px-2 py-1.5"
        >
          <div className="flex items-start gap-1.5">
            <SeverityBadge severity={finding.severity} className="mt-[1px] shrink-0" />
            <span className="min-w-0 flex-1">
              <span className="block text-[10.5px] leading-snug text-fg/90">{finding.title}</span>
              <span className="mt-0.5 block font-mono text-[9px] text-muted-foreground/65">
                {finding.id}
              </span>
            </span>
          </div>
          {finding.fix ? (
            <code className="mt-1 block break-all font-mono text-[9.5px] leading-snug text-mint/75">
              {finding.fix}
            </code>
          ) : null}
        </div>
      ))}
    </div>
  );
}

export default function Routines() {
  const now = useNowTick(15000);
  const routines = useApi<RoutinesResponse>("/api/routines", { refreshMs: 10000 });
  const data = routines.data;

  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [runBusyId, setRunBusyId] = useState<string | null>(null);
  const [runRes, setRunRes] = useState<{ id: string; res: ActionResult<RoutineRunData> } | null>(null);
  const [runErr, setRunErr] = useState<{ id: string; message: string } | null>(null);
  const [cronBusyIds, setCronBusyIds] = useState<string[]>([]);
  const [cronNotice, setCronNotice] = useState<{
    tone: "mint" | "danger";
    message: string;
  } | null>(null);

  const reports = useMemo(() => {
    const list = (data?.reports ?? []).slice();
    return list.sort((a, b) => timestampValue(b.saved_at) - timestampValue(a.saved_at));
  }, [data]);

  const selectedReport: RoutineReport | null =
    reports.find((report) => report.path === selectedPath) ?? reports[0] ?? null;

  const runRoutine = async (id: string): Promise<void> => {
    setRunBusyId(id);
    setRunErr(null);
    setRunRes(null);
    try {
      const res = await apiPost<ActionResult<RoutineRunData>>("/api/action", {
        action: "routine.run",
        id,
      });
      setRunRes({ id, res });
      routines.refresh();
    } catch (err) {
      setRunErr({ id, message: err instanceof Error ? err.message : String(err) });
    } finally {
      setRunBusyId(null);
    }
  };

  const toggleCron = async (job: CronJob, paused: boolean): Promise<void> => {
    const id = job.id;
    const label = job.name || id;
    if (!id || cronBusyIds.includes(id)) return;
    setCronBusyIds((ids) => [...ids, id]);
    setCronNotice(null);
    try {
      const res = await apiPost<ActionResult<CronToggleData>>("/api/action", {
        action: "cron.toggle",
        id,
        paused,
      });
      const data = res.result.data;
      const ok = Boolean(res.ok && res.result.ok && data?.ok !== false);
      if (!ok) {
        const detail = res.result.error?.message || res.result.error?.type || "toggle failed";
        setCronNotice({ tone: "danger", message: `cron.toggle ${label} failed: ${detail}` });
      } else {
        const changed = data?.changed !== false;
        const stateLabel = data?.paused ? "paused" : "resumed";
        setCronNotice({
          tone: "mint",
          message: changed ? `${label} ${stateLabel}` : `${label} already ${stateLabel}`,
        });
      }
      routines.refresh();
    } catch (err) {
      setCronNotice({
        tone: "danger",
        message: `cron.toggle ${label} failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setCronBusyIds((ids) => ids.filter((value) => value !== id));
    }
  };

  const cron = data?.cron ?? null;
  const cronJobs = cron?.jobs ?? [];
  const runData = runRes?.res.result.data ?? null;
  const runOk = Boolean(runRes?.res.ok && runData?.ok !== false);

  return (
    <Panel
      title="ROUTINES"
      glyph="07"
      accent="violet"
      loading={routines.loading && !data}
      error={routines.error}
      right={
        data ? (
          <span className="flex items-center gap-1.5 uppercase tracking-[0.14em]">
            <span>
              {data.routines.length} routines · {reports.length} reports
            </span>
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

          {/* Routine definitions */}
          <section>
            <SectionTitle
              tone="violet"
              right={<span className="uppercase tracking-[0.14em]">POST routine.run · explicit click only</span>}
            >
              routines
            </SectionTitle>
            <div className="grid gap-2 lg:grid-cols-3">
              {data.routines.map((routine) => (
                <div
                  key={routine.id}
                  className="flex min-w-0 flex-col rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2"
                >
                  <div className="flex items-center gap-2">
                    <span className="min-w-0 truncate text-[12px] font-medium text-fg">{routine.name}</span>
                    <Tag tone="violet" className="ml-auto shrink-0">
                      {routine.id}
                    </Tag>
                  </div>
                  <p className="mt-1 text-[10.5px] leading-snug text-muted-foreground">{routine.description}</p>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1">
                    <Tag title="cron schedule">cron {routine.schedule}</Tag>
                    <Tag>keep {routine.keep}</Tag>
                    {routine.save_report ? <Tag tone="cyan">saves report</Tag> : <Tag>no report</Tag>}
                  </div>
                  <code
                    className="mt-1.5 block break-all font-mono text-[10px] leading-snug text-fg/70"
                    title={routine.command.join(" ")}
                  >
                    {routine.command.join(" ") || DASH}
                  </code>
                  <button
                    type="button"
                    onClick={() => void runRoutine(routine.id)}
                    disabled={runBusyId !== null}
                    title={`run ${routine.id} now`}
                    className={cn(BTN, BTN_VIOLET, "mt-2 self-start")}
                  >
                    {runBusyId === routine.id ? <span className="blink">running…</span> : "RUN NOW"}
                  </button>
                </div>
              ))}
            </div>

            {runErr ? (
              <div className="mt-2">
                <PanelNote tone="danger">
                  routine.run {runErr.id} failed: {runErr.message}
                </PanelNote>
              </div>
            ) : null}

            {runRes ? (
              <div
                className={cn(
                  "mt-2 rounded-[2px] border px-2.5 py-2 text-[10.5px] leading-snug",
                  runOk ? "border-mint/35 bg-mint-soft" : "border-danger/35 bg-danger-soft",
                )}
              >
                <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
                  <span className="text-[9.5px] uppercase tracking-[0.18em] text-muted-foreground">
                    run result · {runRes.id}
                  </span>
                  <Tag tone={runOk ? "mint" : "danger"}>{runOk ? "ok" : "failed"}</Tag>
                  <Tag tone={runRes.res.ok ? "mint" : "danger"}>
                    envelope {runRes.res.ok ? "ok" : "failed"}
                  </Tag>
                  {runData ? (
                    <Tag tone={runData.ok === false ? "danger" : "mint"}>
                      routine {runData.ok === false ? "not ok" : "ok"}
                    </Tag>
                  ) : null}
                  {runData?.score !== undefined ? <Tag>score {runData.score ?? DASH}</Tag> : null}
                  <Tag>{runRes.res.result.duration_ms}ms</Tag>
                  {runData?.saved_at ? (
                    <span className="ml-auto text-[9.5px] tabular-nums text-muted-foreground" title={runData.saved_at}>
                      saved {relTime(runData.saved_at, now)} · {shortTime(runData.saved_at)}
                    </span>
                  ) : null}
                </div>
                <div className="break-all font-mono text-[10px] text-muted-foreground">
                  {runRes.res.result.command || DASH}
                </div>
                {runData?.counts ? (
                  <div className="mt-1.5">
                    <CountChips counts={runData.counts} />
                  </div>
                ) : null}
                {runData?.report_path ? (
                  <div className="mt-1 break-all font-mono text-[9.5px] text-muted-foreground/70">
                    report · {runData.report_path}
                  </div>
                ) : null}
                {runData?.findings ? (
                  <div className="no-scrollbar mt-2 max-h-56 overflow-auto">
                    <FindingLines findings={runData.findings} />
                  </div>
                ) : null}
                {runRes.res.result.warnings.map((warning) => (
                  <div key={warning} className="mt-1 text-[10px] text-amber">
                    ! {warning}
                  </div>
                ))}
                {runRes.res.result.error ? (
                  <div className="mt-1 text-[10px] text-danger">
                    {runRes.res.result.error.type} · {runRes.res.result.error.message}
                  </div>
                ) : null}
              </div>
            ) : null}
          </section>

          {/* Reports + selected findings */}
          <section className="grid gap-3 xl:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2">
              <div className="flex items-center gap-2 border-b border-edge px-2.5 py-1.5">
                <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                  reports · newest first
                </span>
                <span className="h-px flex-1 bg-edge" />
                <span className="text-[10px] tabular-nums text-muted-foreground">{reports.length}</span>
              </div>
              {reports.length === 0 ? (
                <div className="flex min-h-32 flex-col items-center justify-center gap-1 px-3 py-4 text-center">
                  <div className="text-[10px] uppercase tracking-[0.22em] text-muted-foreground/80">
                    no saved reports
                  </div>
                  <div className="text-[10px] text-muted-foreground/50">
                    run a routine with save_report enabled
                  </div>
                </div>
              ) : (
                <div className="no-scrollbar max-h-[360px] overflow-auto">
                  {reports.map((report) => {
                    const active = selectedReport?.path === report.path;
                    return (
                      <button
                        key={report.path}
                        type="button"
                        onClick={() => setSelectedPath(report.path)}
                        aria-pressed={active}
                        className={cn(
                          "block w-full border-b border-edge/50 px-2.5 py-2 text-left transition-colors last:border-b-0 hover:bg-fg/[0.03] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-violet/60",
                          active && "border-l-2 border-l-violet bg-violet/10 pl-2",
                        )}
                      >
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Tag tone="violet">{report.routine}</Tag>
                          <span className="font-mono text-[9.5px] text-muted-foreground">{report.id}</span>
                          <Tag tone={report.ok ? "mint" : "danger"}>{report.ok ? "ok" : "failed"}</Tag>
                          <span
                            className="ml-auto text-[9.5px] tabular-nums text-muted-foreground"
                            title={report.saved_at}
                          >
                            {relTime(report.saved_at, now)}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5">
                          <span className="text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
                            score
                          </span>
                          <span className={cn("text-[13px] font-medium leading-none tabular-nums", scoreClass(report.score))}>
                            {report.score ?? DASH}
                          </span>
                          {report.counts ? <CountChips counts={report.counts} /> : null}
                        </div>
                        <p className="mt-1 text-[10.5px] leading-snug text-fg/80">{report.summary || DASH}</p>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="min-w-0 rounded-[2px] border border-edge bg-panel-2">
              <div className="flex flex-wrap items-center gap-2 border-b border-edge px-2.5 py-1.5">
                <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                  report findings
                </span>
                <span className="h-px min-w-3 flex-1 bg-edge" />
                {selectedReport ? (
                  <span className="flex items-center gap-1.5">
                    <Tag tone="violet">{selectedReport.routine}</Tag>
                    <span className="font-mono text-[9.5px] text-muted-foreground">{selectedReport.id}</span>
                    <Tag tone={selectedReport.ok ? "mint" : "danger"}>
                      {selectedReport.ok ? "ok" : "failed"}
                    </Tag>
                  </span>
                ) : null}
              </div>
              {!selectedReport ? (
                <div className="flex min-h-32 items-center justify-center px-3 py-4 text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
                  no report selected
                </div>
              ) : (
                <div className="space-y-2 px-2.5 py-2">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px]">
                    <span className="uppercase tracking-[0.14em] text-muted-foreground">score</span>
                    <span className={cn("text-[16px] font-medium leading-none tabular-nums", scoreClass(selectedReport.score))}>
                      {selectedReport.score ?? DASH}
                    </span>
                    {selectedReport.counts ? <CountChips counts={selectedReport.counts} /> : null}
                    <span
                      className="ml-auto text-[9.5px] tabular-nums text-muted-foreground"
                      title={selectedReport.saved_at}
                    >
                      {relTime(selectedReport.saved_at, now)} · {shortTime(selectedReport.saved_at)}
                    </span>
                  </div>
                  <p className="text-[10.5px] leading-snug text-fg/80">{selectedReport.summary || DASH}</p>
                  <div className="break-all font-mono text-[9.5px] text-muted-foreground/65">
                    {selectedReport.path}
                  </div>
                  <div className="no-scrollbar max-h-[320px] overflow-auto">
                    <FindingLines findings={selectedReport.findings ?? []} />
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* Cron jobs */}
          <section>
            <SectionTitle
              tone="cyan"
              right={
                <span className="uppercase tracking-[0.14em]">
                  source {cron?.source || "hermes-cron"} · {cronJobs.length} jobs
                </span>
              }
            >
              cron jobs
            </SectionTitle>
            {!cron || !cron.available ? (
              <div className="space-y-1">
                <PanelNote>cron.available = false · hermes-cron schedule is not readable from this host</PanelNote>
                {(cron?.warnings ?? []).map((warning) => (
                  <div key={warning} className="text-[10px] text-amber">
                    ! {warning}
                  </div>
                ))}
              </div>
            ) : (
              <>
                {(cron.warnings ?? []).length > 0 ? (
                  <div className="mb-2 space-y-1">
                    {cron.warnings.map((warning) => (
                      <PanelNote key={warning}>{warning}</PanelNote>
                    ))}
                  </div>
                ) : null}
                <div className="no-scrollbar overflow-x-auto rounded-[2px] border border-edge">
                  <table className="w-full border-collapse">
                    <thead className="bg-panel-2">
                      <tr className="border-b border-edge/70">
                        <th className={TH}>job</th>
                        <th className={TH}>schedule</th>
                        <th className={TH}>next run</th>
                        <th className={TH}>last run</th>
                        <th className={TH}>state</th>
                        <th className={TH}>script</th>
                        <th className={TH}>control</th>
                      </tr>
                    </thead>
                    <tbody>
                      {cronJobs.length === 0 ? (
                        <tr>
                          <td
                            colSpan={7}
                            className="px-2 py-4 text-center text-[10px] uppercase tracking-[0.18em] text-muted-foreground/70"
                          >
                            no cron jobs
                          </td>
                        </tr>
                      ) : (
                        cronJobs.map((job) => {
                          const isPaused = job.enabled === false || job.state === "paused";
                          const active = !isPaused;
                          const busy = cronBusyIds.includes(job.id);
                          const label = job.name || job.id;
                          return (
                          <tr
                            key={`${job.profile ?? ""}:${job.id}`}
                            className={cn(
                              "border-b border-edge/40 last:border-b-0 hover:bg-fg/[0.03]",
                              isPaused && "opacity-60"
                            )}
                          >
                            <td className={cn(TD, "min-w-40")}>
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-medium text-fg">{job.name}</span>
                                {job.profile ? (
                                  <Tag
                                    tone={job.profile === "default" ? undefined : "violet"}
                                    title={`Hermes cron store: ${job.profile}`}
                                  >
                                    {job.profile}
                                  </Tag>
                                ) : null}
                              </div>
                              <div className="font-mono text-[9px] text-muted-foreground/60">{job.id}</div>
                            </td>
                            <td className={cn(TD, "whitespace-nowrap font-mono text-amber")}>{job.schedule || DASH}</td>
                            <td className={cn(TD, "whitespace-nowrap tabular-nums")}>
                              <div title={job.next_run ?? undefined}>{relTime(job.next_run, now)}</div>
                              {job.next_run ? (
                                <div className="text-[9px] text-muted-foreground/60">{shortTime(job.next_run)}</div>
                              ) : null}
                            </td>
                            <td className={cn(TD, "whitespace-nowrap tabular-nums")}>
                              <div title={job.last_run ?? undefined}>{relTime(job.last_run, now)}</div>
                              {job.last_run ? (
                                <div className="text-[9px] text-muted-foreground/60">{shortTime(job.last_run)}</div>
                              ) : (
                                <div className="text-[9px] text-muted-foreground/50">never</div>
                              )}
                            </td>
                            <td className={cn(TD, "whitespace-nowrap")}>
                              <Tag tone={job.state === "scheduled" ? "cyan" : isPaused ? "amber" : undefined}>
                                {isPaused ? "paused" : job.state ?? DASH}
                              </Tag>
                            </td>
                            <td className={cn(TD, "whitespace-nowrap font-mono text-muted-foreground")}>
                              {job.script || DASH}
                            </td>
                            <td className={cn(TD, "whitespace-nowrap")}>
                              {job.togglable === false ? (
                                <Tag title="pod cron store — toggle it from inside the container">read-only</Tag>
                              ) : job.enabled === undefined && job.state === undefined ? (
                                DASH
                              ) : (
                                <div className="flex items-center gap-1.5">
                                  <DitherSwitch
                                    size="sm"
                                    color={active ? "--chart-4" : "grey"}
                                    checked={active}
                                    disabled={busy || !job.id}
                                    onCheckedChange={(next) => void toggleCron(job, !next)}
                                    aria-label={`${active ? "pause" : "resume"} ${label}`}
                                    title={active ? "pause job (hermes cron pause)" : "resume job (hermes cron resume)"}
                                  />
                                  <Tag tone={busy ? "amber" : active ? "mint" : undefined}>
                                    {busy ? "working" : active ? "on" : "paused"}
                                  </Tag>
                                </div>
                              )}
                            </td>
                          </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
                {cronNotice ? (
                  <div className="mt-2">
                    <PanelNote tone={cronNotice.tone}>{cronNotice.message}</PanelNote>
                  </div>
                ) : null}
              </>
            )}
          </section>
        </div>
      ) : routines.loading ? null : (
        <div className="flex min-h-[52vh] items-center justify-center text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
          no routines data
        </div>
      )}
    </Panel>
  );
}
