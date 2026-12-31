// ARCH·C2 shell — header chrome, numbered tabs, Noise Field backdrop, 8 panels.
// Keys: 1–8 jump to a tab, h/l or ←/→ cycle, r forces a refresh (server caches
// + CLI updates snapshot, then remounts the active panel).

import { useCallback, useEffect, useRef, useState } from "react";
import type { ComponentType } from "react";

import { TONE_BG, TONE_TEXT, type Tone } from "@/components/Bits";
import { NoiseField } from "@/components/dithercn/noise-field";
import { apiPost, useApi } from "@/lib/api";
import { clip, DASH, relTime, uptime } from "@/lib/format";
import type { OverviewResponse, Session } from "@/lib/types";
import { cn } from "@/lib/utils";
import Containers from "@/panels/Containers";
import Core from "@/panels/Core";
import Hygiene from "@/panels/Hygiene";
import Hyprland from "@/panels/Hyprland";
import Network from "@/panels/Network";
import Packages from "@/panels/Packages";
import Routines from "@/panels/Routines";
import Hardening from "@/panels/Hardening";

interface TabDef {
  id: string;
  label: string;
  accent: Tone;
  Panel: ComponentType;
}

const TABS: readonly TabDef[] = [
  { accent: "cyan", id: "core", label: "CORE", Panel: Core },
  { accent: "violet", id: "network", label: "NETWORK", Panel: Network },
  { accent: "amber", id: "packages", label: "PACKAGES", Panel: Packages },
  { accent: "pink", id: "hyprland", label: "HYPRLAND", Panel: Hyprland },
  { accent: "mint", id: "hygiene", label: "HYGIENE", Panel: Hygiene },
  { accent: "danger", id: "security", label: "HARDENING", Panel: Hardening },
  { accent: "violet", id: "routines", label: "ROUTINES", Panel: Routines },
  { accent: "cyan", id: "containers", label: "CONTAINERS", Panel: Containers },
];

const pad2 = (value: number) => String(value).padStart(2, "0");

function clockString(date: Date): string {
  return `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}

function dateString(date: Date): string {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;
}

type LinkState = "live" | "sync" | "stale" | "down";

const LINK_LOOK: Record<LinkState, { chip: string; dot: string; label: string }> = {
  down: {
    chip: "border-danger/45 bg-danger/10 text-danger",
    dot: "bg-danger",
    label: "LINK DOWN",
  },
  live: {
    chip: "border-mint/45 bg-mint/10 text-mint",
    dot: "bg-mint",
    label: "LIVE",
  },
  stale: {
    chip: "border-amber/45 bg-amber/10 text-amber",
    dot: "bg-amber",
    label: "STALE",
  },
  sync: {
    chip: "border-edge bg-panel-2 text-muted-foreground",
    dot: "bg-muted-foreground",
    label: "SYNC",
  },
};

function LinkBadge({ state, error }: { state: LinkState; error: string | null }) {
  const look = LINK_LOOK[state];
  const title =
    state === "down" || state === "stale"
      ? `API error: ${error ?? "unknown"}`
      : state === "live"
        ? "Polling /api/overview every 5 s"
        : "Waiting for /api/overview";
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-[2px] border px-1.5 py-[3px] text-[9.5px] font-medium uppercase leading-none tracking-[0.16em]",
        look.chip,
      )}
    >
      <span
        aria-hidden
        className={cn("size-[5px] rounded-full", look.dot, state === "live" && "animate-pulse")}
      />
      {look.label}
    </span>
  );
}

export default function App() {
  const [tab, setTab] = useState<string>(TABS[0].id);
  const [epoch, setEpoch] = useState(0);
  const [now, setNow] = useState(() => new Date());
  const [refreshing, setRefreshing] = useState(false);
  const refreshingRef = useRef(false);

  const overview = useApi<OverviewResponse>("/api/overview", { refreshMs: 5000 });
  const refreshOverview = overview.refresh;
  const session = useApi<Session>("/api/session");
  const hostLabel = session.data?.hostname || "LOCAL";

  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const refreshAll = useCallback(async () => {
    if (refreshingRef.current) return;
    refreshingRef.current = true;
    setRefreshing(true);
    try {
      // Drop server caches + force a new `archctl updates` snapshot before the
      // panel remounts, so R never re-reads the 600 s CLI cache.
      await apiPost("/api/action", { action: "refresh" });
    } catch {
      // A failed refresh action still remounts the panel to refetch.
    } finally {
      refreshingRef.current = false;
      setRefreshing(false);
      setEpoch((value) => value + 1);
      refreshOverview();
    }
  }, [refreshOverview]);

  const stepTab = useCallback((direction: 1 | -1) => {
    setTab((current) => {
      const index = TABS.findIndex((item) => item.id === current);
      const next = (index + direction + TABS.length) % TABS.length;
      return TABS[next].id;
    });
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target) {
        const tag = target.tagName;
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable) {
          return;
        }
      }
      if (event.key.length === 1 && event.key >= "1" && event.key <= "8") {
        const next = TABS[Number(event.key) - 1];
        if (next) {
          event.preventDefault();
          setTab(next.id);
        }
        return;
      }
      switch (event.key) {
        case "ArrowLeft":
        case "h":
        case "H":
          event.preventDefault();
          stepTab(-1);
          break;
        case "ArrowRight":
        case "l":
        case "L":
          event.preventDefault();
          stepTab(1);
          break;
        case "r":
        case "R":
          event.preventDefault();
          void refreshAll();
          break;
        default:
          break;
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [refreshAll, stepTab]);

  const active = TABS.find((item) => item.id === tab) ?? TABS[0];
  const ActivePanel = active.Panel;

  const status = overview.data?.status;
  const healthScore = overview.data?.health?.score ?? status?.health?.score ?? null;
  const vpnActive = status?.net?.vpn_active ?? null;
  const upSeconds = status?.host?.uptime_s ?? null;
  const generatedAt = overview.data?.generated_at ?? null;

  const linkState: LinkState =
    overview.error && overview.data
      ? "stale"
      : overview.error
        ? "down"
        : overview.data
          ? "live"
          : "sync";
  const healthTone: Tone =
    healthScore === null ? "muted" : healthScore >= 80 ? "mint" : healthScore >= 60 ? "amber" : "danger";

  return (
    <div className="relative isolate flex h-full flex-col overflow-hidden">
      {/* Full-bleed Noise Field backdrop, fixed behind the shell. */}
      <div aria-hidden className="pointer-events-none fixed inset-0 -z-10 overflow-hidden bg-bg">
        <NoiseField
          color="blue"
          highlight="ink"
          variant="smoke"
          scale={1.3}
          warp={1.6}
          detail={2}
          contrast={1.1}
          coverage={0.22}
          intensity={0.95}
          bands={16}
          angle={240}
          flow={0.75}
          mask="none"
          maskSize={0.2}
          matrix="bayer8"
          cell={2}
          invert={false}
          animate={true}
          className="absolute inset-0 h-full w-full"
        />
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,transparent_0%,rgba(8,9,10,0.5)_58%,rgba(8,9,10,0.92)_100%)]" />
        <div className="scanlines absolute inset-0 opacity-40" />
      </div>

      <header className="relative z-20 shrink-0 border-b border-edge bg-bg/80 backdrop-blur-md">
        <div className="flex h-11 items-center gap-3 px-3 md:px-4">
          {/* Brand: ARCH·C2 // <hostname> */}
          <div className="flex min-w-0 shrink-0 items-baseline gap-2">
            <span className="glow-cyan whitespace-nowrap text-[13px] font-semibold leading-none tracking-[0.14em] text-fg">
              ARCH<span className="text-cyan">·</span>C2
            </span>
            <span aria-hidden className="text-[13px] leading-none text-cyan/70">
              //
            </span>
            <span className="whitespace-nowrap text-[12px] leading-none tracking-[0.08em] text-muted-foreground">
              {hostLabel}
            </span>
          </div>
          <span aria-hidden className="hidden h-5 w-px bg-edge lg:block" />
          <span className="hidden truncate text-[10px] uppercase leading-none tracking-[0.24em] text-muted-foreground/80 xl:block">
            local command deck
          </span>

          {/* Live badges from /api/overview + local clock */}
          <div className="ml-auto flex items-center gap-1.5 text-[10px] md:gap-2">
            {refreshing ? (
              <span
                role="status"
                className="inline-flex items-center gap-1.5 rounded-[2px] border border-cyan/45 bg-cyan/10 px-1.5 py-[3px] text-[9.5px] font-medium uppercase leading-none tracking-[0.16em] text-cyan"
              >
                <span aria-hidden className="size-[5px] animate-pulse rounded-full bg-cyan" />
                REFRESHING
              </span>
            ) : null}
            <LinkBadge error={overview.error} state={linkState} />
            {linkState === "down" && overview.error ? (
              <span className="hidden max-w-56 truncate text-[10px] text-danger/80 xl:inline">
                {clip(overview.error, 48)}
              </span>
            ) : null}
            <span aria-hidden className="hidden h-5 w-px bg-edge sm:block" />
            <span
              className="hidden items-center gap-1.5 sm:flex"
              title="Health score from /api/overview"
            >
              <span className="text-muted-foreground">HLTH</span>
              <span className={cn("font-medium tabular-nums", TONE_TEXT[healthTone])}>
                {healthScore ?? DASH}
              </span>
            </span>
            <span
              className="hidden items-center gap-1.5 md:flex"
              title={vpnActive === null ? "VPN state unavailable" : vpnActive ? "VPN active" : "VPN inactive"}
            >
              <span className="text-muted-foreground">VPN</span>
              <span
                className={cn(
                  "font-medium",
                  vpnActive === null
                    ? "text-muted-foreground"
                    : vpnActive
                      ? "text-mint"
                      : "text-amber",
                )}
              >
                {vpnActive === null ? DASH : vpnActive ? "ON" : "OFF"}
              </span>
            </span>
            <span className="hidden items-center gap-1.5 lg:flex" title="Host uptime">
              <span className="text-muted-foreground">UP</span>
              <span className="tabular-nums text-fg/90">{uptime(upSeconds)}</span>
            </span>
            <span aria-hidden className="h-5 w-px bg-edge" />
            <div className="flex items-baseline gap-2 tabular-nums">
              <span className="hidden text-[10px] text-muted-foreground md:inline">{dateString(now)}</span>
              <span className="glow-cyan text-[12px] font-medium leading-none tracking-[0.08em] text-fg">
                {clockString(now)}
              </span>
            </div>
          </div>
        </div>

        {/* Numbered tabs */}
        <div
          aria-label="Panels"
          role="tablist"
          className="no-scrollbar flex items-stretch overflow-x-auto border-t border-edge/70"
        >
          {TABS.map((item, index) => {
            const isActive = item.id === active.id;
            return (
              <button
                key={item.id}
                id={`tab-${item.id}`}
                type="button"
                role="tab"
                aria-selected={isActive}
                aria-controls="panel-view"
                onClick={() => setTab(item.id)}
                className={cn(
                  "group relative flex shrink-0 items-center gap-1.5 px-3 py-2 text-[10.5px] uppercase leading-none tracking-[0.18em] transition-colors duration-150 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan/60 md:px-3.5",
                  isActive
                    ? "text-fg"
                    : "text-muted-foreground hover:bg-fg/[0.03] hover:text-fg/80",
                )}
              >
                <span
                  className={cn(
                    "text-[9.5px] tabular-nums",
                    isActive ? TONE_TEXT[item.accent] : "text-muted-foreground/60",
                  )}
                >
                  {index + 1}
                </span>
                <span>{item.label}</span>
                {isActive ? (
                  <span
                    aria-hidden
                    className={cn(
                      "absolute inset-x-2 bottom-0 h-[2px] bg-current",
                      TONE_TEXT[item.accent],
                    )}
                    style={{ boxShadow: "0 0 10px currentColor" }}
                  />
                ) : null}
              </button>
            );
          })}
          <span
            className="ml-auto hidden shrink-0 items-center gap-1.5 px-3 text-[9.5px] uppercase leading-none tracking-[0.18em] text-muted-foreground/80 lg:flex"
            title={generatedAt ? `Overview generated ${generatedAt}` : undefined}
          >
            <span
              aria-hidden
              className={cn(
                "size-[5px] rounded-full",
                linkState === "live"
                  ? "bg-mint"
                  : linkState === "down"
                    ? "bg-danger"
                    : linkState === "stale"
                      ? "bg-amber"
                      : "bg-muted-foreground",
              )}
            />
            sync {generatedAt ? relTime(generatedAt, now.getTime()) : DASH}
          </span>
        </div>
      </header>

      {/* Active panel. Re-keyed on R so the panel's hooks refetch from scratch. */}
      <main
        id="panel-view"
        role="tabpanel"
        aria-labelledby={`tab-${active.id}`}
        className="relative z-10 min-h-0 flex-1 overflow-auto"
      >
        <div className="mx-auto w-full max-w-[1600px] px-3 py-4 md:px-5">
          <ActivePanel key={epoch} />
        </div>
      </main>

      <footer className="relative z-20 flex shrink-0 items-center justify-between gap-3 border-t border-edge bg-bg/85 px-3 py-1.5 text-[9.5px] uppercase leading-none tracking-[0.2em] text-muted-foreground backdrop-blur-md md:px-4">
        <span className="truncate">[1-8] SWITCH · R REFRESH · LOCAL ONLY · 127.0.0.1</span>
        <span className="hidden shrink-0 items-center gap-2 sm:flex">
          <span className="text-muted-foreground/60">ARCH·C2 // {hostLabel}</span>
          <span aria-hidden className="h-3 w-px bg-edge" />
          <span className="text-muted-foreground/60">NO CLOUD · NO TELEMETRY</span>
        </span>
      </footer>
    </div>
  );
}