// PACKAGES — read-only package search + detail, with the update/orphan/foreign
// overview strip polled from /api/packages/overview.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";

import { Bar, KV, SectionTitle, Stat, Tag, type Tone } from "@/components/Bits";
import { PackageGraph } from "@/components/PackageGraph";
import { Panel } from "@/components/Panel";
import { useApi } from "@/lib/api";
import { DASH, humanBytes, relTime, shortTime } from "@/lib/format";
import type {
  AuditData,
  AuditFinding,
  AuditIssue,
  InstalledPackage,
  PackagesOverview,
  PackagesSearchResponse,
  PkgInfoData,
  PkgResult,
} from "@/lib/types";
import { cn } from "@/lib/utils";

type Source = "official" | "aur";

const SOURCES: readonly { id: Source; label: string }[] = [
  { id: "official", label: "OFFICIAL" },
  { id: "aur", label: "AUR" },
];

const EMPTY_INSTALLED: InstalledPackage[] = [];
const INSTALLED_PAGE = 80;

const officialPackageUrl = (name: string) =>
  `https://archlinux.org/packages/?name=${encodeURIComponent(name)}`;
const aurPackageUrl = (name: string) =>
  `https://aur.archlinux.org/packages/${encodeURIComponent(name)}`;

function repoTone(repo: string): Tone | undefined {
  if (repo === "aur") return "pink";
  if (repo === "blackarch") return "violet";
  if (repo === "unknown") return "muted";
  return "cyan";
}

function auditSeverityTone(severity: string): Tone {
  const s = severity.toLowerCase();
  if (s === "critical" || s === "high") return "danger";
  if (s === "medium") return "amber";
  if (s === "low") return "cyan";
  return "muted";
}

function ExtLink({
  href,
  children,
  title,
  className,
}: {
  href: string;
  children: ReactNode;
  title?: string;
  className?: string;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer noopener"
      title={title}
      onClick={(event) => event.stopPropagation()}
      className={cn(
        "shrink-0 whitespace-nowrap text-[9.5px] uppercase tracking-[0.1em] text-cyan/90 underline-offset-2 hover:text-cyan hover:underline",
        className,
      )}
    >
      {children}
    </a>
  );
}

function useDebounced(value: string, ms: number): string {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), ms);
    return () => window.clearTimeout(timer);
  }, [value, ms]);
  return debounced;
}

function useNow(ms: number): number {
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

function RemoteResultRow({
  pkg,
  active,
  onSelect,
}: {
  pkg: PkgResult;
  active: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onSelect}
      title={pkg.description || pkg.name}
      className={cn(
        "group flex w-full items-center gap-2 border-b border-edge/50 px-2 py-1 text-left transition-colors duration-100 last:border-b-0 hover:bg-fg/[0.04] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-amber/60",
        active && "bg-amber/10",
      )}
    >
      <span
        aria-hidden
        className={cn("text-[9px]", active ? "text-amber" : "text-muted-foreground/50")}
      >
        {active ? "▸" : "·"}
      </span>
      <span className={cn("min-w-0 flex-1 truncate text-[11px] font-medium", active ? "text-amber" : "text-fg")}>
        {pkg.name}
      </span>
      <span className="shrink-0 text-[9.5px] tabular-nums text-muted-foreground">{pkg.version}</span>
      <Tag className="shrink-0 text-[9px]">{pkg.repo ?? DASH}</Tag>
    </button>
  );
}

function RemoteResultsStrip({
  query,
  source,
  data,
  loading,
  error,
  selected,
  onSelect,
}: {
  query: string;
  source: Source;
  data: PackagesSearchResponse | null;
  loading: boolean;
  error: string | null;
  selected: string | null;
  onSelect: (name: string) => void;
}) {
  if (query.length === 0) return null;
  const results = data?.results ?? [];
  const notInstalled = results.filter((pkg) => !pkg.installed);
  const meta = data
    ? [data.source, ...(data.truncated ? ["truncated"] : [])].join(" · ")
    : null;
  const warnings = data?.warnings ?? [];

  return (
    <div className="border-b border-edge/70 bg-bg/40">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 px-2.5 py-1 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
        <span className="text-amber/90">not installed</span>
        <span className="tabular-nums">
          {data
            ? `${notInstalled.length} result${notInstalled.length === 1 ? "" : "s"}`
            : loading
              ? `searching ${source}…`
              : "—"}
        </span>
        {meta ? <span className="text-muted-foreground/70">{meta}</span> : null}
        {loading && data ? <span className="blink text-amber">syncing…</span> : null}
        {data && data.count !== notInstalled.length ? (
          <span className="ml-auto text-muted-foreground/50">{data.count} total</span>
        ) : null}
      </div>
      {error ? (
        <div className="border-t border-edge/60 px-2.5 py-1 text-[10px] leading-snug text-danger">
          search failed: {error}
        </div>
      ) : null}
      {warnings.length > 0 ? (
        <div className="border-t border-edge/60 px-2.5 py-1 text-[10px] leading-snug text-amber">
          {warnings.join(" · ")}
        </div>
      ) : null}
      {data && notInstalled.length === 0 && !loading ? (
        <div className="border-t border-edge/60 px-2.5 py-1 text-[10px] text-muted-foreground/70">
          no non-installed matches for “{query}” in {data.source}
        </div>
      ) : null}
      {notInstalled.length > 0 ? (
        <div className="no-scrollbar max-h-44 overflow-auto border-t border-edge/60">
          {notInstalled.map((pkg) => (
            <RemoteResultRow
              key={`${pkg.name}-${pkg.version}-${pkg.repo ?? ""}`}
              pkg={pkg}
              active={selected === pkg.name}
              onSelect={() => onSelect(pkg.name)}
            />
          ))}
        </div>
      ) : null}
    </div>
  );
}

function PackageDetail({
  data,
  loading,
  error,
  onRetry,
}: {
  data: PkgInfoData | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}) {
  if (error && !data) {
    return (
      <div className="space-y-2">
        <PanelNote tone="danger">package info failed: {error}</PanelNote>
        <button
          type="button"
          onClick={onRetry}
          className="rounded-[2px] border border-edge px-2 py-1 text-[10px] uppercase tracking-[0.16em] text-muted-foreground hover:border-amber/50 hover:text-amber"
        >
          retry
        </button>
      </div>
    );
  }
  if (!data) {
    return (
      <div className="flex h-full min-h-44 items-center justify-center text-[10px] uppercase tracking-[0.22em] text-muted-foreground">
        <span className="blink">{loading ? "reading package info…" : "no data"}</span>
      </div>
    );
  }

  const repo = data.sync?.["Repository"] ?? null;
  const installedVersion = data.local?.["Version"] ?? null;
  const syncVersion = data.sync?.["Version"] ?? null;
  const update = data.update_available === null ? DASH : data.update_available ? "YES" : "NO";
  const updateTone =
    data.update_available === true ? "amber" : data.update_available === false ? "mint" : undefined;
  const warnings = data.warnings ?? [];

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-edge/70 pb-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[14px] font-semibold leading-none tracking-[0.04em] text-fg">
              {data.name}
            </span>
            {data.installed ? <Tag tone="mint">installed</Tag> : <Tag>not installed</Tag>}
            {repo ? <Tag tone="cyan">{repo}</Tag> : null}
            {data.update_available === true ? <Tag tone="amber">update available</Tag> : null}
          </div>
          <p className="mt-1.5 text-[11px] leading-snug text-fg/80">{data.description || DASH}</p>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <ExtLink href={officialPackageUrl(data.name)} title="archlinux.org package page">
              archlinux.org ↗
            </ExtLink>
            {repo === "aur" || (!repo && data.installed && data.sync === null) ? (
              <ExtLink href={aurPackageUrl(data.name)} title="AUR package page">
                aur ↗
              </ExtLink>
            ) : null}
            <ExtLink
              href={`https://security.archlinux.org/package/${encodeURIComponent(data.name)}`}
              title="Arch Linux Security Tracker package page"
            >
              security tracker ↗
            </ExtLink>
          </div>
        </div>
        <span className="shrink-0 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
          read-only
        </span>
      </div>

      <div className="grid gap-x-5 sm:grid-cols-2">
        <div>
          <KV label="repo" value={repo ?? DASH} tone={repo ? "cyan" : undefined} />
          <KV label="installed version" value={installedVersion ?? DASH} />
          <KV label="sync version" value={syncVersion ?? DASH} />
          <KV label="update available" value={update} tone={updateTone} />
          <KV label="files" value={data.files_count === null ? DASH : data.files_count} />
        </div>
        <div>
          <KV label="size installed" value={humanBytes(data.size.installed_bytes)} />
          <KV label="size download" value={humanBytes(data.size.download_bytes)} />
          <KV label="required by" value={data.required_by.length} />
          <KV label="depends" value={data.depends.length} />
          <KV label="url" value={data.url ? data.url : DASH} />
        </div>
      </div>

      {warnings.length > 0 ? (
        <div className="space-y-1">
          {warnings.map((warning) => (
            <PanelNote key={warning}>{warning}</PanelNote>
          ))}
        </div>
      ) : null}

      <div className="grid gap-2 lg:grid-cols-2">
        <div className="rounded-[2px] border border-edge bg-bg px-2 py-1.5">
          <div className="mb-1 text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground">
            depends · {data.depends.length}
          </div>
          {data.depends.length === 0 ? (
            <div className="text-[10px] text-muted-foreground/60">none</div>
          ) : (
            <div className="no-scrollbar flex max-h-24 flex-wrap gap-1 overflow-auto">
              {data.depends.map((dep, index) => (
                <Tag key={`${dep}-${index}`} className="normal-case tracking-[0.04em]">
                  {dep}
                </Tag>
              ))}
            </div>
          )}
        </div>
        <div className="rounded-[2px] border border-edge bg-bg px-2 py-1.5">
          <div className="mb-1 text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground">
            required by · {data.required_by.length}
          </div>
          {data.required_by.length === 0 ? (
            <div className="text-[10px] text-muted-foreground/60">nothing requires this package</div>
          ) : (
            <div className="no-scrollbar flex max-h-24 flex-wrap gap-1 overflow-auto">
              {data.required_by.map((dep, index) => (
                <Tag key={`${dep}-${index}`} tone="cyan" className="normal-case tracking-[0.04em]">
                  {dep}
                </Tag>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function InstalledRow({
  pkg,
  totalBytes,
  active,
  onSelect,
}: {
  pkg: InstalledPackage;
  totalBytes: number;
  active: boolean;
  onSelect: () => void;
}) {
  const share = totalBytes > 0 ? (pkg.bytes / totalBytes) * 100 : 0;
  return (
    <div
      data-installed-pkg={pkg.name}
      className={cn(
        "flex items-start gap-2 border-b border-edge/60 px-2 py-1.5 transition-colors last:border-b-0 hover:bg-fg/[0.04]",
        active && "bg-amber/10",
      )}
    >
      <button
        type="button"
        onClick={onSelect}
        className="min-w-0 flex-1 text-left focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-amber/60"
      >
        <span className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
          <span className={cn("truncate text-[11.5px] font-medium", active ? "text-amber" : "text-fg")}>
            {pkg.name}
          </span>
          <span className="text-[10px] tabular-nums text-muted-foreground">{pkg.version}</span>
          <Tag tone={repoTone(pkg.repo)} className="text-[9px]">
            {pkg.repo}
          </Tag>
          {pkg.explicit ? (
            <Tag tone="mint" className="text-[9px]">
              explicit
            </Tag>
          ) : null}
        </span>
        <span className="mt-1 flex items-center gap-2">
          <span className="w-[64px] shrink-0 text-[10px] tabular-nums text-muted-foreground">
            {humanBytes(pkg.bytes)}
          </span>
          <Bar
            percent={share}
            tone={pkg.repo === "aur" ? "pink" : pkg.repo === "blackarch" ? "violet" : "amber"}
            className="min-w-0 flex-1"
            title={`${pkg.name} · ${share.toFixed(2)}% of installed bytes`}
          />
          <span className="w-9 shrink-0 text-right text-[9.5px] tabular-nums text-muted-foreground">
            {share.toFixed(1)}%
          </span>
        </span>
      </button>
      <span className="flex shrink-0 flex-col items-end gap-0.5 pt-0.5">
        <ExtLink href={officialPackageUrl(pkg.name)} title="archlinux.org package page">
          arch ↗
        </ExtLink>
        {pkg.repo === "aur" ? (
          <ExtLink href={aurPackageUrl(pkg.name)} title="AUR package page">
            aur ↗
          </ExtLink>
        ) : null}
      </span>
    </div>
  );
}

function AuditIssueLine({ issue }: { issue: AuditIssue }) {
  const cves = issue.cve.slice(0, 4).join(" ");
  const extra = issue.cve.length > 4 ? ` +${issue.cve.length - 4}` : "";
  return (
    <div
      className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5 text-[10px]"
      title={issue.cve.join(", ") || issue.type}
    >
      <Tag tone={auditSeverityTone(issue.severity)} className="text-[9px]">
        {issue.severity || "unknown"}
      </Tag>
      <ExtLink href={issue.url} title={issue.type || issue.id}>
        {issue.id} ↗
      </ExtLink>
      <span className="text-muted-foreground">fixed {issue.fixed ?? DASH}</span>
      {issue.status ? <span className="text-muted-foreground/70">{issue.status}</span> : null}
      {cves ? (
        <span className="truncate text-[9.5px] text-muted-foreground/80">
          {cves}
          {extra}
        </span>
      ) : null}
    </div>
  );
}

function AuditFindingRow({
  finding,
  onPickPackage,
}: {
  finding: AuditFinding;
  onPickPackage: (name: string) => void;
}) {
  return (
    <div className="rounded-[2px] border border-danger/25 bg-bg px-2 py-1.5">
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => onPickPackage(finding.package)}
          className="truncate text-[11.5px] font-medium text-fg hover:text-amber"
        >
          {finding.package}
        </button>
        <span className="text-[10px] tabular-nums text-muted-foreground">{finding.installed}</span>
        <span className="ml-auto flex items-center gap-2">
          <ExtLink href={finding.url} title="security tracker package page">
            tracker ↗
          </ExtLink>
          <ExtLink href={officialPackageUrl(finding.package)} title="archlinux.org package page">
            arch ↗
          </ExtLink>
        </span>
      </div>
      <div className="mt-1 space-y-0.5">
        {finding.issues.map((issue) => (
          <AuditIssueLine key={issue.id} issue={issue} />
        ))}
      </div>
    </div>
  );
}

function AuditIntel({
  audit,
  now,
  onPickPackage,
}: {
  audit: AuditData | null;
  now: number;
  onPickPackage: (name: string) => void;
}) {
  if (!audit) {
    return (
      <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-3 text-center text-[10px] text-muted-foreground/60">
        vulnerability audit unavailable
      </div>
    );
  }
  const { counts, feed } = audit;
  const clean = audit.available && counts.affected_packages === 0;
  return (
    <div className="space-y-2">
      {!audit.available ? (
        <PanelNote tone="danger">
          security tracker unavailable and no cached feed — nothing was checked. {audit.note}
        </PanelNote>
      ) : null}
      {feed.source === "stale-cache" ? (
        <PanelNote>
          tracker feed unreachable — showing stale cached feed fetched{" "}
          {feed.fetched_at ? relTime(feed.fetched_at, now) : "unknown"}
          {feed.cache_age_s != null ? ` (${Math.round(feed.cache_age_s / 60)} min old)` : ""}.
        </PanelNote>
      ) : null}

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-5">
        <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
          <Stat
            label="installed checked"
            value={counts.checked}
            hint={`${counts.matched} mentioned by tracker`}
          />
        </div>
        <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
          <Stat
            label="affected packages"
            value={audit.available ? counts.affected_packages : DASH}
            hint={
              audit.available
                ? `${counts.issues} issue finding${counts.issues === 1 ? "" : "s"}`
                : "tracker unavailable"
            }
            tone={counts.affected_packages > 0 ? "danger" : clean ? "mint" : undefined}
          />
        </div>
        <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
          <Stat
            label="unfixed advisories"
            value={counts.unfixed_packages}
            hint={`informational · ${counts.unfixed_issues} entries`}
            tone={counts.unfixed_packages > 0 ? "amber" : undefined}
          />
        </div>
        <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
          <Stat
            label="tracker entries"
            value={feed.entries}
            hint={
              feed.last_modified
                ? `last-modified ${shortTime(feed.last_modified)}`
                : feed.fetched_at
                  ? `fetched ${shortTime(feed.fetched_at)}`
                  : "no feed timestamp"
            }
          />
        </div>
        <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
          <Stat
            label="feed source"
            value={
              feed.source === "network"
                ? "live"
                : feed.source === "cache"
                  ? "cached"
                  : feed.source === "stale-cache"
                    ? "stale"
                    : "offline"
            }
            hint={feed.fetched_at ? `fetched ${relTime(feed.fetched_at, now)}` : DASH}
            tone={feed.source === "stale-cache" ? "amber" : undefined}
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground">
        <span title={audit.note}>official repos only — AUR / foreign packages are not covered</span>
        <span className="h-px min-w-2 flex-1 bg-edge" />
        <ExtLink href={audit.links.tracker} title="Arch Linux Security Tracker">
          security.archlinux.org ↗
        </ExtLink>
      </div>

      {clean ? (
        <div className="rounded-[2px] border border-mint/30 bg-mint-soft px-2.5 py-2 text-[10.5px] leading-snug text-mint">
          no installed package is older than its fixed version ({counts.checked} checked ·{" "}
          {counts.matched} mentioned by tracker)
        </div>
      ) : null}

      {audit.vulnerable.length > 0 ? (
        <div className="rounded-[2px] border border-danger/30 bg-danger-soft">
          <div className="flex items-center gap-2 border-b border-danger/25 px-2.5 py-1.5">
            <span className="text-[10px] uppercase tracking-[0.16em] text-danger">
              affected packages · installed &lt; fixed
            </span>
            <span className="ml-auto text-[10px] tabular-nums text-danger">
              {audit.vulnerable.length}
            </span>
          </div>
          <div className="no-scrollbar max-h-72 space-y-1.5 overflow-auto p-2">
            {audit.vulnerable.map((finding) => (
              <AuditFindingRow
                key={finding.package}
                finding={finding}
                onPickPackage={onPickPackage}
              />
            ))}
          </div>
        </div>
      ) : null}

      {audit.unfixed.length > 0 ? (
        <div className="rounded-[2px] border border-amber/25 bg-panel-2">
          <div className="flex items-center gap-2 border-b border-edge px-2.5 py-1.5">
            <span className="text-[10px] uppercase tracking-[0.16em] text-amber">
              unfixed advisories · informational
            </span>
            <span className="ml-auto text-[10px] tabular-nums text-muted-foreground">
              {audit.unfixed.length}
            </span>
          </div>
          <div className="px-2.5 py-1 text-[9.5px] leading-snug text-muted-foreground">
            tracker marks these packages vulnerable with no fixed version published yet; not counted as
            affected above.
          </div>
          <div className="no-scrollbar max-h-48 space-y-1 overflow-auto px-2.5 pb-2">
            {audit.unfixed.map((finding) => (
              <div
                key={finding.package}
                className="flex flex-wrap items-center gap-x-2 gap-y-0.5 border-b border-edge/40 py-1 text-[10.5px] last:border-b-0"
              >
                <button
                  type="button"
                  onClick={() => onPickPackage(finding.package)}
                  className="truncate font-medium text-fg hover:text-amber"
                >
                  {finding.package}
                </button>
                <span className="text-[9.5px] tabular-nums text-muted-foreground">
                  {finding.installed}
                </span>
                {finding.issues.map((issue) => (
                  <span key={`${finding.package}-${issue.id}`} className="inline-flex items-center gap-1">
                    <Tag tone={auditSeverityTone(issue.severity)} className="text-[9px]">
                      {issue.severity || "unknown"}
                    </Tag>
                    <ExtLink href={issue.url} title={`${issue.id} · ${issue.cve.join(", ")}`}>
                      {issue.id} ↗
                    </ExtLink>
                  </span>
                ))}
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default function Packages() {
  const now = useNow(15000);
  const overview = useApi<PackagesOverview>("/api/packages/overview", { refreshMs: 15000 });
  const [source, setSource] = useState<Source>("official");
  const [selected, setSelected] = useState<string | null>(null);
  const [installedQuery, setInstalledQuery] = useState("");
  const [installedLimit, setInstalledLimit] = useState(INSTALLED_PAGE);
  const [scrollRequest, setScrollRequest] = useState<{ name: string; nonce: number } | null>(null);
  const scrolledNonceRef = useRef(0);

  useEffect(() => {
    setInstalledLimit(INSTALLED_PAGE);
  }, [installedQuery]);

  const installedTrimmed = installedQuery.trim();
  const installedDebounced = useDebounced(installedTrimmed, 250);
  const installedRemoteQuery = installedDebounced.slice(0, 80);
  const installedSearchPath =
    installedRemoteQuery.length > 0
      ? `/api/packages/search?q=${encodeURIComponent(installedRemoteQuery)}&aur=${source === "aur" ? "1" : "0"}`
      : null;
  const installedSearch = useApi<PackagesSearchResponse>(installedSearchPath);
  const installedRemotePending =
    installedTrimmed.length > 0 && (installedRemoteQuery.length === 0 || installedSearch.loading);
  const info = useApi<PkgInfoData>(
    selected ? `/api/packages/info?name=${encodeURIComponent(selected)}` : null,
  );

  const selectFromRemote = useCallback((name: string) => {
    setSelected(name);
    setScrollRequest((previous) => ({ name, nonce: (previous?.nonce ?? 0) + 1 }));
  }, []);

  const data = overview.data;
  const updates = data?.updates ?? null;
  const officialCount = updates?.official.count ?? null;
  const aurCount = updates?.aur.count ?? null;

  const orphans = data?.orphans?.packages ?? [];
  const foreign = data?.foreign?.packages ?? [];
  const recent = data?.recent?.packages ?? [];

  const installed = data?.installed ?? null;
  const audit = data?.audit ?? null;
  const installedTotals = installed?.totals ?? null;
  const installedPackages = installed?.installed ?? EMPTY_INSTALLED;

  const filteredInstalled = useMemo(() => {
    const q = installedQuery.trim().toLowerCase();
    return installedPackages.filter((pkg) => {
      if (!q) return true;
      return (
        pkg.name.toLowerCase().includes(q) ||
        pkg.repo.toLowerCase().includes(q) ||
        pkg.cluster.toLowerCase().includes(q)
      );
    });
  }, [installedPackages, installedQuery]);

  // When a remote result that is actually installed gets picked, reveal and
  // scroll its row in the installed browser (expand the page window if needed).
  useEffect(() => {
    if (!scrollRequest || scrollRequest.nonce === scrolledNonceRef.current) return;
    if (scrollRequest.name !== selected) return;
    const index = filteredInstalled.findIndex((pkg) => pkg.name === scrollRequest.name);
    if (index < 0) {
      scrolledNonceRef.current = scrollRequest.nonce;
      return;
    }
    if (index >= installedLimit) {
      setInstalledLimit(index + 1);
      return;
    }
    const rows = document.querySelectorAll<HTMLElement>("[data-installed-pkg]");
    for (const row of rows) {
      if (row.dataset.installedPkg === scrollRequest.name) {
        row.scrollIntoView({ block: "nearest", behavior: "smooth" });
        break;
      }
    }
    scrolledNonceRef.current = scrollRequest.nonce;
  }, [filteredInstalled, installedLimit, scrollRequest, selected]);

  const overviewWarnings = data?.warnings ?? [];

  return (
    <Panel
      title="PACKAGES"
      glyph="03"
      accent="amber"
      loading={overview.loading && !data}
      error={overview.error}
      right={
        <span className="flex items-center gap-1.5 uppercase tracking-[0.14em]">
          <Tag tone={officialCount && officialCount > 0 ? "amber" : undefined}>
            upd {officialCount ?? DASH}
          </Tag>
          <Tag tone={aurCount && aurCount > 0 ? "pink" : undefined}>aur {aurCount ?? DASH}</Tag>
          <span className="hidden text-[9.5px] text-muted-foreground/70 sm:inline">15s</span>
        </span>
      }
      className="min-h-[72vh]"
    >
      {data || updates ? (
        <div className="space-y-3">
          {overviewWarnings.length > 0 ? (
            <div className="space-y-1">
              {overviewWarnings.map((warning) => (
                <PanelNote key={warning}>{warning}</PanelNote>
              ))}
            </div>
          ) : null}

          {/* Overview strip */}
          <section>
            <SectionTitle
              tone="amber"
              right={
                <span className="uppercase tracking-[0.14em]">
                  sync {updates?.checked_at ? relTime(updates.checked_at, now) : DASH}
                </span>
              }
            >
              overview
            </SectionTitle>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <Stat
                  label="updates official"
                  value={officialCount ?? DASH}
                  hint={updates ? "cached check" : "updates unavailable"}
                  tone={officialCount && officialCount > 0 ? "amber" : undefined}
                />
              </div>
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <Stat
                  label="updates aur"
                  value={aurCount ?? DASH}
                  hint={updates ? "cached check" : "updates unavailable"}
                  tone={aurCount && aurCount > 0 ? "pink" : undefined}
                />
              </div>
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <Stat
                  label="last sync"
                  value={updates ? relTime(updates.last_sync, now) : DASH}
                  hint={updates?.last_sync ? shortTime(updates.last_sync) : "never recorded"}
                />
              </div>
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <Stat
                  label="last upgrade"
                  value={updates ? relTime(updates.last_upgrade, now) : DASH}
                  hint={updates?.last_upgrade ? shortTime(updates.last_upgrade) : "never recorded"}
                />
              </div>
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <Stat
                  label="orphans"
                  value={data?.orphans ? data.orphans.count : DASH}
                  hint={data?.orphans ? "packages list --orphans" : "unavailable"}
                  tone={data?.orphans && data.orphans.count > 0 ? "amber" : undefined}
                />
              </div>
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <Stat
                  label="foreign"
                  value={data?.foreign ? data.foreign.count : DASH}
                  hint={data?.foreign ? "not in sync repos" : "unavailable"}
                  tone="cyan"
                />
              </div>
            </div>

            <div className="mt-2 grid gap-2 lg:grid-cols-3">
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <div className="mb-1.5 flex items-center gap-2">
                  <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                    orphans · names
                  </span>
                  <span className="h-px flex-1 bg-edge" />
                  <span className="text-[10px] tabular-nums text-muted-foreground">{orphans.length}</span>
                </div>
                {orphans.length === 0 ? (
                  <div className="text-[10px] text-muted-foreground/60">
                    {data?.orphans ? "no orphaned packages" : "unavailable"}
                  </div>
                ) : (
                  <div className="no-scrollbar max-h-24 space-y-1 overflow-auto">
                    {orphans.map((pkg) => (
                      <div
                        key={`${pkg.name}-${pkg.version}`}
                        className="flex items-baseline justify-between gap-2 text-[10.5px]"
                      >
                        <span className="truncate text-fg/90">{pkg.name}</span>
                        <span className="shrink-0 text-[9.5px] tabular-nums text-muted-foreground">
                          {pkg.version}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <div className="mb-1.5 flex items-center gap-2">
                  <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                    foreign · names
                  </span>
                  <span className="h-px flex-1 bg-edge" />
                  <span className="text-[10px] tabular-nums text-muted-foreground">{foreign.length}</span>
                </div>
                {foreign.length === 0 ? (
                  <div className="text-[10px] text-muted-foreground/60">
                    {data?.foreign ? "no foreign packages" : "unavailable"}
                  </div>
                ) : (
                  <div className="no-scrollbar flex max-h-24 flex-wrap content-start gap-1 overflow-auto">
                    {foreign.map((pkg) => (
                      <Tag
                        key={`${pkg.name}-${pkg.version}`}
                        title={`${pkg.name} ${pkg.version}`}
                        className="normal-case tracking-[0.04em]"
                      >
                        {pkg.name}
                      </Tag>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                <div className="mb-1.5 flex items-center gap-2">
                  <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                    recent installs
                  </span>
                  <span className="h-px flex-1 bg-edge" />
                  <span className="text-[10px] tabular-nums text-muted-foreground">{recent.length}</span>
                </div>
                {recent.length === 0 ? (
                  <div className="text-[10px] text-muted-foreground/60">
                    {data?.recent ? "no recent transactions" : "unavailable"}
                  </div>
                ) : (
                  <div className="no-scrollbar max-h-24 space-y-1 overflow-auto">
                    {recent.slice(0, 12).map((pkg, index) => {
                      const ts = "ts" in pkg ? pkg.ts : null;
                      const action = "action" in pkg ? pkg.action : null;
                      return (
                        <div
                          key={`${pkg.name}-${pkg.version}-${index}`}
                          className="flex items-baseline gap-1.5 text-[10.5px]"
                        >
                          <span className="shrink-0 text-[9.5px] tabular-nums text-muted-foreground/70">
                            {ts ? relTime(ts, now) : DASH}
                          </span>
                          {action ? <Tag className="shrink-0 text-[9px]">{action}</Tag> : null}
                          <span className="truncate text-fg/90">{pkg.name}</span>
                          <span className="shrink-0 text-[9.5px] tabular-nums text-muted-foreground">
                            {pkg.version}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* Installed footprint + clusters */}
          <section>
            <SectionTitle
              tone="amber"
              right={
                <span className="uppercase tracking-[0.14em]">
                  {installedTotals
                    ? `${installedTotals.cluster_count} clusters · ${humanBytes(installedTotals.total_bytes)}`
                    : "unavailable"}
                </span>
              }
            >
              installed footprint
            </SectionTitle>
            {!installed || !installedTotals ? (
              <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-3 text-center text-[10px] text-muted-foreground/60">
                installed package footprint unavailable
              </div>
            ) : (
              <div className="space-y-2">
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
                  <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                    <Stat
                      label="installed packages"
                      value={installedTotals.count}
                      hint={`${installedTotals.repos ? Object.keys(installedTotals.repos).length : 0} repos`}
                    />
                  </div>
                  <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                    <Stat
                      label="total size"
                      value={humanBytes(installedTotals.total_bytes)}
                      hint="sum of installed bytes"
                      tone="amber"
                    />
                  </div>
                  <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                    <Stat
                      label="explicit / dep"
                      value={`${installedTotals.explicit} / ${installedTotals.dependency}`}
                      hint={`${installedTotals.explicit} explicit · ${installedTotals.dependency} deps`}
                    />
                  </div>
                  <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                    <Stat
                      label="official"
                      value={installedTotals.official}
                      hint={`${installedTotals.third_party} third-party`}
                    />
                  </div>
                  <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                    <Stat
                      label="foreign / aur"
                      value={installedTotals.foreign}
                      hint="not covered by tracker"
                      tone={installedTotals.foreign > 0 ? "pink" : undefined}
                    />
                  </div>
                  <div className="rounded-[2px] border border-edge bg-panel-2 px-2.5 py-2">
                    <Stat
                      label="clusters"
                      value={installedTotals.cluster_count}
                      hint="name families + large singles"
                    />
                  </div>
                </div>

                <PackageGraph
                  selected={selected}
                  onSelect={setSelected}
                  onRemoteSelect={selectFromRemote}
                  source={source}
                />

                {selected ? (
                  <div className="min-h-[220px] rounded-[2px] border border-edge bg-panel-2 px-3 py-2.5">
                    <PackageDetail
                      data={info.data}
                      loading={info.loading}
                      error={info.error}
                      onRetry={info.refresh}
                    />
                  </div>
                ) : null}

                {/* Installed package browser */}
                <div className="flex min-w-0 flex-col rounded-[2px] border border-edge bg-panel-2">
                    <div className="flex flex-wrap items-center gap-2 border-b border-edge px-2.5 py-2">
                      <div className="flex min-w-40 flex-1 items-center gap-1.5 rounded-[2px] border border-edge bg-bg px-2 focus-within:border-amber/50">
                        <span aria-hidden className="text-[10px] text-amber">
                          ›
                        </span>
                        <input
                          aria-label="Filter installed packages or search official / AUR"
                          value={installedQuery}
                          maxLength={80}
                          onChange={(event) => setInstalledQuery(event.target.value)}
                          spellCheck={false}
                          autoComplete="off"
                          placeholder="filter installed · search official / AUR…"
                          className="h-7 w-full bg-transparent text-[11.5px] text-fg outline-none placeholder:text-muted-foreground/50"
                        />
                        {installedQuery ? (
                          <button
                            type="button"
                            aria-label="Clear installed filter"
                            onClick={() => setInstalledQuery("")}
                            className="text-[10px] text-muted-foreground hover:text-fg"
                          >
                            ×
                          </button>
                        ) : null}
                      </div>
                      <div
                        className="flex shrink-0 overflow-hidden rounded-[2px] border border-edge"
                        title="Source for non-installed package search"
                      >
                        {SOURCES.map((option, index) => (
                          <button
                            key={option.id}
                            type="button"
                            aria-pressed={source === option.id}
                            onClick={() => setSource(option.id)}
                            className={cn(
                              "px-2 py-1 text-[10px] uppercase leading-none tracking-[0.14em] transition-colors",
                              index > 0 && "border-l border-edge",
                              source === option.id
                                ? "bg-amber/15 text-amber"
                                : "text-muted-foreground hover:text-fg",
                            )}
                          >
                            {option.label}
                          </button>
                        ))}
                      </div>
                    </div>
                    <RemoteResultsStrip
                      query={installedTrimmed}
                      source={source}
                      data={installedSearch.data}
                      loading={installedRemotePending}
                      error={installedSearch.error}
                      selected={selected}
                      onSelect={selectFromRemote}
                    />
                    <div className="flex flex-wrap items-center gap-1.5 border-b border-edge/70 px-2.5 py-1 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                      <span>
                        {filteredInstalled.length} of {installedPackages.length} packages
                      </span>
                      <span className="ml-auto text-muted-foreground/60">sorted by size</span>
                    </div>
                    <div className="no-scrollbar min-h-0 max-h-[420px] flex-1 overflow-auto">
                      {filteredInstalled.length === 0 ? (
                        <div className="flex h-full min-h-32 flex-col items-center justify-center gap-1 text-center">
                          <div className="text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
                            no installed packages match
                          </div>
                          <button
                            type="button"
                            onClick={() => setInstalledQuery("")}
                            className="text-[10px] text-amber hover:underline"
                          >
                            reset filters
                          </button>
                        </div>
                      ) : (
                        <>
                          {filteredInstalled.slice(0, installedLimit).map((pkg) => (
                            <InstalledRow
                              key={pkg.name}
                              pkg={pkg}
                              totalBytes={installedTotals.total_bytes}
                              active={selected === pkg.name}
                              onSelect={() => setSelected(pkg.name)}
                            />
                          ))}
                          {filteredInstalled.length > installedLimit ? (
                            <div className="flex items-center justify-center border-t border-edge/60 px-2 py-1.5">
                              <button
                                type="button"
                                onClick={() => setInstalledLimit((n) => n + 200)}
                                className="rounded-[2px] border border-edge px-2 py-1 text-[10px] uppercase tracking-[0.14em] text-muted-foreground hover:border-amber/50 hover:text-amber"
                              >
                                show more · {filteredInstalled.length - installedLimit} remaining
                              </button>
                            </div>
                          ) : null}
                        </>
                      )}
                    </div>
                  </div>
              </div>
            )}
          </section>

          {/* Vulnerability intel */}
          <section>
            <SectionTitle
              tone={
                audit?.available && audit.counts.affected_packages > 0
                  ? "danger"
                  : audit?.available
                    ? "mint"
                    : "amber"
              }
              right={
                <span className="uppercase tracking-[0.14em]">
                  {audit ? `arch security tracker · ${audit.feed.source}` : "unavailable"}
                </span>
              }
            >
              vulnerability intel
            </SectionTitle>
            <AuditIntel audit={audit} now={now} onPickPackage={(name) => setSelected(name)} />
          </section>
        </div>
      ) : overview.loading ? null : (
        <div className="flex min-h-[52vh] items-center justify-center text-[10px] uppercase tracking-[0.22em] text-muted-foreground/70">
          no package overview
        </div>
      )}
    </Panel>
  );
}
