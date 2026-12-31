import { useEffect, useMemo, useState } from "react";

import { SectionTitle, Tag, TONE_CHIP, TONE_TEXT, type Tone } from "@/components/Bits";
import { BrailleMap } from "@/components/BrailleMap";
import { Panel } from "@/components/Panel";
import { apiPost, useApi } from "@/lib/api";
import { DASH, humanBytes, humanRate, relTime } from "@/lib/format";
import type {
  ActionResult,
  ConnectionRow,
  GeoPoint,
  LeakDnsServer,
  LeakDnsVerdict,
  LeakVerdict,
  ListeningSocket,
  NetworkResponse,
  Peer,
  SecurityData,
  SpeedtestData,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const REFRESH_MS = 5000;
const ROW_CAP = 120;

type Direction = ConnectionRow["direction"];
type DirectionFilter = "all" | Direction;

const DIRECTION_TABS: ReadonlyArray<{ id: DirectionFilter; label: string }> = [
  { id: "all", label: "ALL" },
  { id: "out", label: "OUT" },
  { id: "in", label: "IN" },
  { id: "listen", label: "LISTEN" },
  { id: "local", label: "LOCAL" },
];

/** Direction colours match BrailleMap's KIND_COLORS. */
const DIR_TONE: Record<Direction, Tone> = {
  in: "cyan",
  out: "pink",
  listen: "amber",
  local: "mint",
};

const KIND_TONE: Record<Peer["kind"], Tone> = {
  in: "cyan",
  out: "pink",
  listen: "amber",
  local: "mint",
};

const KIND_DOT: Record<Peer["kind"], string> = {
  in: "bg-cyan",
  out: "bg-pink",
  listen: "bg-amber",
  local: "bg-mint",
};

const KIND_ORDER: readonly Peer["kind"][] = ["out", "in", "listen", "local"];

/** Bind scope of a listening socket — from the /api/security exposure probe. */
const SCOPE_NOTE: Record<string, string> = {
  loopback: "bound to this machine only (127.0.0.1 / ::1)",
  lan: "bound to a private network address — reachable on the local network",
  wildcard: "bound to every interface (0.0.0.0 or ::) — reachable from any network, filtered only by the firewall",
  public: "bound to a routable public address — reachable from the internet",
};
const SCOPE_TONE: Record<string, Tone | undefined> = {
  public: "danger",
  wildcard: "amber",
  lan: "amber",
  loopback: undefined,
};
const EXPOSURE_HINT =
  "A listening socket is exposed when it is bound to anything but loopback — other machines can reach it. Scope is the address it is bound to · critical flags remote-access or database ports (22, 445, 3306, 5432, …) on a non-loopback address.";

/** in/out share a group (sorted by remote); listen/local follow. */
const SORT_GROUP: Record<Direction, number> = { in: 0, out: 0, listen: 1, local: 2 };

/** VPN egress / DNS leak check labels — literal maps over status.leak. */
const DNS_LEAK_TONE: Record<LeakDnsVerdict, Tone> = {
  ok: "mint",
  leak: "danger",
  stub: "muted",
  unknown: "muted",
};
const DNS_LEAK_LABEL: Record<LeakDnsVerdict, string> = {
  ok: "DNS OK",
  leak: "DNS LEAK",
  stub: "DNS STUB",
  unknown: "DNS —",
};
const LEAK_VERDICT_TONE: Record<LeakVerdict, Tone> = {
  ok: "mint",
  leak: "danger",
  blocked: "amber",
  "vpn-off": "muted",
  unknown: "muted",
};
const LEAK_VERDICT_LABEL: Record<LeakVerdict, string> = {
  ok: "VPN OK",
  leak: "LEAK",
  blocked: "BLOCKED",
  "vpn-off": "VPN OFF",
  unknown: "LEAK ?",
};

function dnsServersTitle(servers: LeakDnsServer[]): string | undefined {
  if (servers.length === 0) return undefined;
  return servers.map((s) => `${s.server} → ${s.dev ?? "stub"} · ${s.kind}`).join(" · ");
}

const COPY_BTN =
  "inline-flex items-center gap-1 rounded-[2px] border px-1.5 py-[3px] text-[9px] uppercase leading-none tracking-[0.12em] transition-colors disabled:cursor-not-allowed disabled:opacity-40";
const COPY_BTN_GHOST = "border-edge text-muted-foreground hover:border-fg/30 hover:text-fg";
const COPY_BTN_DANGER = "border-danger/50 bg-danger/15 text-danger hover:bg-danger/25";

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
      className={cn(COPY_BTN, state === "err" ? COPY_BTN_DANGER : COPY_BTN_GHOST)}
    >
      {state === "ok" ? "COPIED" : state === "err" ? "NO CLIPBOARD" : label}
    </button>
  );
}

function geoLabel(geo: GeoPoint | null | undefined): string {
  if (!geo) return DASH;
  const city = typeof geo.city === "string" ? geo.city.trim() : "";
  const country = typeof geo.country === "string" ? geo.country.trim() : "";
  if (city && country) return `${city}, ${country}`.toUpperCase();
  if (city) return city.toUpperCase();
  if (country) return country.toUpperCase();
  return `${geo.lat.toFixed(2)}, ${geo.lon.toFixed(2)}`;
}

function fmtMbps(value: number | null): string {
  return typeof value === "number" && Number.isFinite(value) ? `${value.toFixed(1)} Mbps` : DASH;
}

function fmtLatency(value: number | null): string {
  return typeof value === "number" && Number.isFinite(value) ? `${value.toFixed(1)} ms` : DASH;
}

interface SpeedtestState {
  data: SpeedtestData | null;
  warnings: string[];
  error: string | null;
}

/** Mirrors the server's peer key derivation (server/index.ts handleNetwork). */
function geoPeerKey(geo: GeoPoint): string {
  const city = typeof geo.city === "string" ? geo.city.trim().toLowerCase() : "";
  const country = typeof geo.country === "string" ? geo.country.trim().toLowerCase() : "";
  if (city && country) return `geo:${city},${country}`;
  if (country) return `geo:${country}`;
  return `geo:${geo.lat.toFixed(2)},${geo.lon.toFixed(2)}`;
}

/**
 * A row belongs to a peer when its geo point produces the same group key the
 * server used for that peer (city+country, country, or lat/lon), with a label
 * comparison as a fallback.
 */
function rowMatchesPeer(row: ConnectionRow, peer: Peer): boolean {
  if (row.direction !== "in" && row.direction !== "out") return false;
  const geo = row.geo;
  if (!geo) return false;
  if (geoPeerKey(geo) === peer.key) return true;
  return geoLabel(geo) === peer.label.trim().toUpperCase();
}

function isIpv4(addr: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(addr);
}

function compareAddress(a: string, b: string): number {
  if (isIpv4(a) && isIpv4(b)) {
    const pa = a.split(".").map(Number);
    const pb = b.split(".").map(Number);
    for (let i = 0; i < 4; i += 1) {
      if (pa[i] !== pb[i]) return pa[i] - pb[i];
    }
    return 0;
  }
  return a.localeCompare(b);
}

function compareConnections(a: ConnectionRow, b: ConnectionRow): number {
  const group = SORT_GROUP[a.direction] - SORT_GROUP[b.direction];
  if (group !== 0) return group;
  if (SORT_GROUP[a.direction] === 0) {
    // in/out: by remote address, then remote port, then local side.
    const byRemote = compareAddress(a.remote_addr, b.remote_addr);
    if (byRemote !== 0) return byRemote;
    if (a.remote_port !== b.remote_port) return a.remote_port - b.remote_port;
    const byLocal = compareAddress(a.local_addr, b.local_addr);
    if (byLocal !== 0) return byLocal;
    if (a.local_port !== b.local_port) return a.local_port - b.local_port;
    return a.proto.localeCompare(b.proto);
  }
  // listen/local: by local port, then local address.
  if (a.local_port !== b.local_port) return a.local_port - b.local_port;
  const byLocal = compareAddress(a.local_addr, b.local_addr);
  if (byLocal !== 0) return byLocal;
  return a.proto.localeCompare(b.proto);
}

function matchesQuery(row: ConnectionRow, needle: string): boolean {
  const fields = [
    row.process ?? "",
    row.local_addr,
    row.remote_addr,
    `${row.local_addr}:${row.local_port}`,
    `${row.remote_addr}:${row.remote_port}`,
    String(row.local_port),
    String(row.remote_port),
  ];
  return fields.some((field) => field.toLowerCase().includes(needle));
}

function endpoint(addr: string, port: number): string {
  return `${addr.includes(":") ? `[${addr}]` : addr}:${port}`;
}

function emptyMessageFor(
  total: number,
  peerFiltered: boolean,
  direction: DirectionFilter,
  hasQuery: boolean,
): string {
  if (total === 0) return "no connections reported";
  if (peerFiltered && direction !== "all") return "no connections match this peer and direction";
  if (peerFiltered) return "no connections match this peer";
  if (direction !== "all" && !hasQuery) return `no ${direction} connections`;
  return "no connections match this filter";
}

function NetworkBody({ data }: { data: NetworkResponse }) {
  const { status, exit, peers, warnings } = data;
  const unmapped = data.unmapped_count;
  const counts = data.connections.counts;
  const connections = data.connections.connections;

  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [direction, setDirection] = useState<DirectionFilter>("all");
  const [query, setQuery] = useState("");
  const [speedtestBusy, setSpeedtestBusy] = useState(false);
  const [speedtest, setSpeedtest] = useState<SpeedtestState | null>(null);

  // Security overlay for the listening sockets: the exposure probe (scope /
  // critical) annotates the listen rows of the connections table below — no
  // second socket list. The payload comes from the same /api/security probe
  // the HARDENING panel shows.
  const securityApi = useApi<SecurityData>("/api/security", { refreshMs: 30000 });
  const exposure = securityApi.data?.exposure ?? null;
  const socketMeta = useMemo(() => {
    const meta = new Map<string, ListeningSocket>();
    for (const row of exposure?.listeners ?? []) {
      meta.set(`${row.proto}|${row.addr}|${row.port}`, row);
    }
    return meta;
  }, [exposure]);
  const socketMetaFor = (row: ConnectionRow): ListeningSocket | null =>
    row.direction === "listen"
      ? socketMeta.get(`${row.proto}|${row.local_addr}|${row.local_port}`) ?? null
      : null;
  const exposureCounts = exposure?.counts ?? null;

  // Drop a selection whose peer disappeared from the latest response.
  useEffect(() => {
    if (selectedKey === null) return;
    if (!peers.some((peer) => peer.key === selectedKey)) setSelectedKey(null);
  }, [peers, selectedKey]);

  const selectedPeer = useMemo(
    () => (selectedKey === null ? null : peers.find((peer) => peer.key === selectedKey) ?? null),
    [peers, selectedKey],
  );

  const selectPeer = (peer: Peer | null) => {
    setSelectedKey(peer ? peer.key : null);
    // Peers are grouped from in/out rows, so a peer filter and a listen/local
    // tab can never intersect: reset the direction so matches stay visible.
    if (peer) setDirection("all");
  };

  const selectDirection = (next: DirectionFilter) => {
    setDirection(next);
    if (next === "listen" || next === "local") setSelectedKey(null);
  };

  const runSpeedtest = async () => {
    if (speedtestBusy) return;
    setSpeedtestBusy(true);
    try {
      const response = await apiPost<ActionResult<SpeedtestData>>("/api/action", {
        action: "network.speedtest",
      });
      const envelope = response.result;
      if (response.ok && envelope?.ok) {
        setSpeedtest({
          data: envelope.data ?? null,
          warnings: envelope.warnings ?? [],
          error: null,
        });
      } else {
        setSpeedtest({
          data: envelope?.data ?? null,
          warnings: envelope?.warnings ?? [],
          error: envelope?.error?.message ?? "speed test failed",
        });
      }
    } catch (error) {
      setSpeedtest({
        data: null,
        warnings: [],
        error: error instanceof Error ? error.message : String(error),
      });
    } finally {
      setSpeedtestBusy(false);
    }
  };

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return connections
      .filter((row) => {
        if (selectedPeer && !rowMatchesPeer(row, selectedPeer)) return false;
        if (direction !== "all" && row.direction !== direction) return false;
        if (needle && !matchesQuery(row, needle)) return false;
        return true;
      })
      .sort(compareConnections);
  }, [connections, selectedPeer, direction, query]);

  const shown = filtered.slice(0, ROW_CAP);
  const capped = filtered.length > shown.length;
  const hasQuery = query.trim().length > 0;
  const emptyMessage = emptyMessageFor(
    connections.length,
    selectedPeer !== null,
    direction,
    hasQuery,
  );
  const tabCount = (id: DirectionFilter): number => (id === "all" ? counts.total : counts[id]);
  const peerMatchCount = selectedPeer
    ? connections.filter((row) => rowMatchesPeer(row, selectedPeer)).length
    : 0;
  const peerChip = selectedPeer ? (
    <button
      type="button"
      onClick={() => selectPeer(null)}
      title="Clear peer filter"
      className={cn(
        "inline-flex items-center gap-1 rounded-[2px] border px-1.5 py-[3px] text-[9.5px] uppercase leading-none tracking-[0.12em] transition-colors hover:bg-violet/20",
        TONE_CHIP.violet,
      )}
    >
      PEER {selectedPeer.label}
      <span aria-hidden>×</span>
    </button>
  ) : null;

  // Resolver posture labels — read straight from the payload, no derivation.
  const dnsPosture = status.dns_posture;
  const dotTone: Tone =
    dnsPosture.dns_over_tls === "yes"
      ? "mint"
      : dnsPosture.dns_over_tls === null
        ? "muted"
        : "amber";
  const dotLabel =
    dnsPosture.dns_over_tls === "yes"
      ? "DoT ON"
      : dnsPosture.dns_over_tls === "no"
        ? "DoT OFF"
        : dnsPosture.dns_over_tls === "opportunistic"
          ? "DoT OPPORTUNISTIC"
          : "DoT —";
  const dnssecTone: Tone =
    dnsPosture.dnssec === null
      ? "muted"
      : dnsPosture.dnssec.startsWith("yes")
        ? "mint"
        : "amber";
  const dnssecLabel =
    dnsPosture.dnssec === null ? "DNSSEC —" : `DNSSEC ${dnsPosture.dnssec.toUpperCase()}`;

  // Leak check labels + wireless interfaces carrying an active MAC policy.
  const leak = status.leak;
  const wirelessMacIfaces = status.interfaces.filter(
    (iface) => iface.type === "wireless" && iface.mac,
  );
  const hasNmUuid = wirelessMacIfaces.some((iface) => iface.nm_uuid !== null);

  return (
    <div className="flex flex-col gap-3">
      {warnings.length > 0 ? (
        <div
          role="status"
          className="flex flex-col gap-0.5 border border-amber/40 bg-amber-soft px-2.5 py-1.5 text-[10.5px] leading-snug text-amber"
        >
          {warnings.map((warning, index) => (
            <div key={`${index}:${warning}`} className="flex items-start gap-1.5">
              <span aria-hidden className="font-semibold">
                !
              </span>
              <span className="min-w-0 break-words">{warning}</span>
            </div>
          ))}
        </div>
      ) : null}

      {/* ── Network summary frame (moved here from panel 01 CORE) ─────────── */}
      <section aria-label="Network summary" className="border border-edge/60 bg-bg p-2.5">
        <SectionTitle
          tone="mint"
          className="mb-2"
          right={
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void runSpeedtest()}
                disabled={speedtestBusy}
                title="Measure download / upload / latency via speed.cloudflare.com"
                className={cn(
                  "inline-flex items-center gap-1 rounded-[2px] border px-1.5 py-[3px] text-[9.5px] uppercase leading-none tracking-[0.14em] transition-colors disabled:cursor-not-allowed disabled:opacity-40",
                  "border-mint/40 bg-mint/10 text-mint hover:bg-mint/20",
                )}
              >
                {speedtestBusy ? <span className="blink">TESTING…</span> : "SPEED TEST"}
              </button>
              <Tag tone={status.vpn.active ? "mint" : "amber"}>
                VPN {status.vpn.active ? "ACTIVE" : "OFF"}
              </Tag>
            </div>
          }
        >
          NETWORK
        </SectionTitle>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
          <div className="min-w-0 border border-edge/50 bg-panel-2 px-2 py-1.5">
            <div className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
              <span aria-hidden className="text-mint">
                ↓
              </span>{" "}
              RX
            </div>
            <div
              className="mt-0.5 truncate text-[13px] font-medium tabular-nums text-mint"
              title={humanRate(status.rx_bps)}
            >
              {humanRate(status.rx_bps)}
            </div>
          </div>
          <div className="min-w-0 border border-edge/50 bg-panel-2 px-2 py-1.5">
            <div className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
              <span aria-hidden className="text-pink">
                ↑
              </span>{" "}
              TX
            </div>
            <div
              className="mt-0.5 truncate text-[13px] font-medium tabular-nums text-pink"
              title={humanRate(status.tx_bps)}
            >
              {humanRate(status.tx_bps)}
            </div>
          </div>
          <div className="col-span-2 min-w-0 border border-edge/50 bg-panel-2 px-2 py-1.5 sm:col-span-1">
            <div className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">IFACE</div>
            <div className="mt-0.5 truncate text-[13px] font-medium text-fg" title={status.default_iface ?? undefined}>
              {status.default_iface ?? DASH}
            </div>
          </div>
        </div>
        {speedtest || speedtestBusy ? (
          <div className="mt-2 border border-edge/50 bg-panel-2 px-2 py-1.5">
            {speedtest?.data ? (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] leading-none">
                <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                  SPEED
                </span>
                <span className="tabular-nums text-mint">
                  <span className="text-muted-foreground">DL </span>
                  {fmtMbps(speedtest.data.download_mbps)}
                </span>
                <span className="tabular-nums text-pink">
                  <span className="text-muted-foreground">UL </span>
                  {fmtMbps(speedtest.data.upload_mbps)}
                </span>
                <span className="tabular-nums text-cyan">
                  <span className="text-muted-foreground">LAT </span>
                  {fmtLatency(speedtest.data.latency_ms)}
                </span>
                <span
                  className="ml-auto text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground/70"
                  title={speedtest.data.checked_at}
                >
                  {relTime(speedtest.data.checked_at)}
                </span>
              </div>
            ) : speedtestBusy ? (
              <div className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                testing…
              </div>
            ) : null}
            {speedtest && speedtest.warnings.length > 0 ? (
              <div className="mt-1 text-[9.5px] leading-snug text-amber">
                {speedtest.warnings.join(" · ")}
              </div>
            ) : null}
            {speedtest && speedtest.error ? (
              <div className="mt-1 text-[9.5px] leading-snug text-danger">{speedtest.error}</div>
            ) : null}
          </div>
        ) : null}
      </section>

      {/* ── Resolver posture: DNS servers · effective link · DoT · DNSSEC ─── */}
      <section aria-label="Resolver" className="border border-edge/60 bg-bg p-2.5">
        <SectionTitle tone="mint" className="mb-2">
          RESOLVER
        </SectionTitle>
        <div className="flex flex-wrap items-center gap-1.5">
          <span
            className="min-w-0 break-words font-mono text-[11px] text-fg/90"
            title={status.dns.length > 0 ? status.dns.join(" · ") : undefined}
          >
            {status.dns.length > 0 ? status.dns.join(" · ") : DASH}
          </span>
          {dnsPosture.available ? (
            <>
              <span className="text-[10px] text-muted-foreground">
                {dnsPosture.link ? (
                  <>
                    via{" "}
                    <span className="font-mono text-fg/80">{dnsPosture.link}</span>
                  </>
                ) : (
                  "global"
                )}
              </span>
              <Tag tone={dotTone}>{dotLabel}</Tag>
              <Tag tone={dnssecTone}>{dnssecLabel}</Tag>
            </>
          ) : (
            <span className="text-[10px] text-muted-foreground">resolvectl unavailable</span>
          )}
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
          <span className="text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground">
            EGRESS
          </span>
          <span className="font-mono text-[10px] text-fg/80">{leak.egress.dev ?? DASH}</span>
          {leak.egress.src !== null ? (
            <span className="font-mono text-[10px] text-muted-foreground">{leak.egress.src}</span>
          ) : null}
          <span className="text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground">
            DNS
          </span>
          <Tag
            tone={DNS_LEAK_TONE[leak.dns.kind]}
            title={dnsServersTitle(leak.dns.servers)}
            className="text-[9.5px]"
          >
            {DNS_LEAK_LABEL[leak.dns.kind]}
          </Tag>
          <Tag tone={LEAK_VERDICT_TONE[leak.verdict]} className="text-[9.5px]">
            {LEAK_VERDICT_LABEL[leak.verdict]}
          </Tag>
        </div>
      </section>

      {/* ── Interface inventory: state · type · MAC · randomized flag ─────── */}
      <section aria-label="Interfaces" className="border border-edge/60 bg-bg p-2.5">
        <SectionTitle
          tone="cyan"
          className="mb-2"
          right={<span className="tabular-nums">{status.interfaces.length}</span>}
        >
          INTERFACES
        </SectionTitle>
        {status.interfaces.length === 0 ? (
          <div className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
            no interfaces reported
          </div>
        ) : (
          <div className="grid gap-1 sm:grid-cols-2">
            {status.interfaces.map((iface) => (
              <div
                key={iface.name}
                title={iface.addresses.length > 0 ? iface.addresses.join(" · ") : undefined}
                className="flex min-w-0 items-center gap-2 border border-edge/50 bg-panel-2 px-2 py-1"
              >
                <span className="min-w-0 shrink truncate font-mono text-[11px] text-fg/90">
                  {iface.name}
                </span>
                <span className="shrink-0 whitespace-nowrap text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground">
                  {iface.type} · {iface.state}
                </span>
                <span className="ml-auto shrink-0 font-mono text-[10px] tabular-nums text-fg/80">
                  {iface.mac ?? DASH}
                </span>
                {iface.mac_randomized === true ? (
                  <Tag tone="amber" className="shrink-0">
                    RANDOM
                  </Tag>
                ) : null}
              </div>
            ))}
          </div>
        )}
        {wirelessMacIfaces.length > 0 ? (
          <div className="mt-2 flex flex-col gap-1">
            {wirelessMacIfaces.map((iface) => (
              <div
                key={iface.name}
                className="flex flex-wrap items-center gap-1.5 border border-edge/50 bg-panel-2 px-2 py-1"
              >
                <span className="font-mono text-[11px] text-fg/90">{iface.name}</span>
                {iface.mac_is_permanent === true ? (
                  <Tag tone="amber" className="shrink-0">
                    PERMANENT
                  </Tag>
                ) : iface.mac_is_permanent === false ? (
                  <Tag tone="mint" className="shrink-0">
                    CLONED
                  </Tag>
                ) : null}
                <span className="font-mono text-[10px] tabular-nums text-fg/80">{iface.mac}</span>
                <span className="text-[10px] text-muted-foreground">
                  policy: {iface.mac_policy ?? "default"}
                </span>
                <span className="text-[10px] text-muted-foreground">
                  permanent: {iface.mac_permanent ?? DASH}
                </span>
                {iface.nm_uuid !== null ? (
                  <span className="ml-auto flex shrink-0 items-center gap-1">
                    <CopyButton
                      text={`nmcli connection modify ${iface.nm_uuid} wifi.cloned-mac-address random && nmcli connection up uuid ${iface.nm_uuid}`}
                      label="COPY RANDOMIZE"
                    />
                    <CopyButton
                      text={`nmcli connection modify ${iface.nm_uuid} wifi.cloned-mac-address permanent && nmcli connection up uuid ${iface.nm_uuid}`}
                      label="COPY RESTORE"
                    />
                  </span>
                ) : null}
              </div>
            ))}
            {hasNmUuid ? (
              <div className="text-[10px] leading-snug text-muted-foreground">
                comandos para terminal del host · pide auth polkit · el Wi-Fi se corta unos segundos
              </div>
            ) : null}
          </div>
        ) : null}
      </section>

      {/* ── Status strip: counts, unmapped, VPN, wifi ─────────────────────── */}
      <div className="flex flex-wrap items-center gap-1.5 border border-edge/60 bg-bg px-2 py-1.5">
        <span className="mr-0.5 text-[9.5px] uppercase tracking-[0.16em] text-muted-foreground">
          SOCKETS
        </span>
        <Tag tone="violet">TOTAL {counts.total}</Tag>
        <Tag tone="pink">OUT {counts.out}</Tag>
        <Tag tone="cyan">IN {counts.in}</Tag>
        <Tag tone="amber">LISTEN {counts.listen}</Tag>
        <Tag tone="mint">LOCAL {counts.local}</Tag>
        <span aria-hidden className="mx-0.5 h-3 w-px bg-edge" />
        <Tag
          tone={unmapped > 0 ? "amber" : "muted"}
          title="Public remote addresses with no geo record"
        >
          UNMAPPED {unmapped}
        </Tag>
        <span aria-hidden className="mx-0.5 h-3 w-px bg-edge" />
        <Tag tone={status.vpn.active ? "mint" : "amber"}>
          VPN {status.vpn.active ? "ON" : "OFF"}
        </Tag>
        {status.vpn.iface ? (
          <span className="font-mono text-[10px] text-fg/80">{status.vpn.iface}</span>
        ) : null}
        <Tag tone={status.wifi.connected ? "cyan" : "muted"}>
          WIFI {status.wifi.connected ? "ON" : "OFF"}
        </Tag>
        {status.wifi.connected && status.wifi.ssid ? (
          <span className="font-mono text-[10px] text-fg/80">{status.wifi.ssid}</span>
        ) : null}
      </div>

      {/* ── Bramble map ────────────────────────────────────────────────────── */}
      <div className="border border-edge/60 bg-bg p-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2 px-1 pb-1.5 pt-0.5">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
            <span>EXIT</span>
            {exit ? (
              <>
                <span className="text-fg">{exit.label}</span>
                <span className="tabular-nums text-muted-foreground/70">
                  {exit.lat.toFixed(2)}, {exit.lon.toFixed(2)}
                </span>
              </>
            ) : (
              <span className="text-muted-foreground/70">—</span>
            )}
            <span aria-hidden className="text-muted-foreground/40">
              ·
            </span>
            <span className="tabular-nums">
              {peers.length} peer{peers.length === 1 ? "" : "s"}
            </span>
            <span aria-hidden className="text-muted-foreground/40">
              ·
            </span>
            <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
              {KIND_ORDER.map((kind) => (
                <span key={kind} className="inline-flex items-center gap-1">
                  <span aria-hidden className={cn("size-[5px] rounded-full", KIND_DOT[kind])} />
                  {kind}
                </span>
              ))}
            </span>
          </div>
          {peerChip ?? (
            <span className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
              click peer to filter
            </span>
          )}
        </div>

        <div className="w-full overflow-hidden border border-edge/40 bg-bg">
          <BrailleMap
            peers={peers}
            exit={exit}
            onSelectPeer={selectPeer}
            className="w-full"
          />
        </div>

        <div className="mt-1 flex flex-wrap items-center justify-between gap-2 px-1 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
          <span>
            {selectedPeer
              ? `peer filter ${selectedPeer.label} · ${peerMatchCount} matching connection${
                  peerMatchCount === 1 ? "" : "s"
                } · click ocean to clear`
              : peers.length > 0
                ? "select a peer on the map or in the list · click empty ocean to clear"
                : "no geolocated peers"}
          </span>
          <span>
            braille projection · {peers.length} arc{peers.length === 1 ? "" : "s"}
          </span>
        </div>
      </div>

      {/* ── Peers list + connections table ─────────────────────────────────── */}
      <div className="grid gap-3 xl:grid-cols-[300px_minmax(0,1fr)]">
        <aside className="flex min-w-0 flex-col border border-edge/60 bg-bg p-2.5">
          <SectionTitle
            tone="violet"
            className="mb-2"
            right={<span className="tabular-nums">{peers.length} geo</span>}
          >
            PEERS
          </SectionTitle>

          {peers.length === 0 ? (
            <div className="flex flex-1 items-center justify-center px-2 py-8 text-center text-[10px] uppercase tracking-[0.2em] text-muted-foreground/70">
              no geolocated peers
            </div>
          ) : (
            <div className="mb-2 flex max-h-[460px] flex-col gap-1 overflow-auto pr-1">
              {peers.map((peer) => {
                const active = selectedPeer?.key === peer.key;
                return (
                  <button
                    key={peer.key}
                    type="button"
                    aria-pressed={active}
                    onClick={() => selectPeer(active ? null : peer)}
                    title={`${peer.label} · ${peer.lat.toFixed(2)}, ${peer.lon.toFixed(2)}`}
                    className={cn(
                      "flex w-full shrink-0 flex-col gap-1 border px-2 py-1.5 text-left transition-colors",
                      active
                        ? "border-violet/60 bg-violet/10"
                        : "border-edge/60 bg-panel-2 hover:border-edge-bright hover:bg-fg/[0.03]",
                    )}
                  >
                    <span className="flex items-center gap-2">
                      <span
                        aria-hidden
                        className={cn("size-[6px] shrink-0 rounded-full", KIND_DOT[peer.kind])}
                      />
                      <span
                        className={cn(
                          "min-w-0 flex-1 truncate text-[11px] font-medium tracking-[0.02em]",
                          active ? "text-violet" : "text-fg/90",
                        )}
                      >
                        {peer.label}
                      </span>
                      <span className="shrink-0 text-[11px] tabular-nums text-fg/90">
                        {peer.count}
                      </span>
                    </span>
                    <span className="flex min-w-0 items-center gap-1.5 pl-3.5 text-[9.5px] uppercase tracking-[0.1em]">
                      <span className={cn("shrink-0", TONE_TEXT[KIND_TONE[peer.kind]])}>
                        {peer.kind}
                      </span>
                      {peer.ports.length > 0 ? (
                        <>
                          <span aria-hidden className="text-muted-foreground/40">
                            ·
                          </span>
                          <span className="min-w-0 truncate font-mono text-muted-foreground">
                            {peer.ports.join(" ")}
                          </span>
                        </>
                      ) : null}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          <div className="mt-auto border-t border-edge/50 pt-2 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
            {peers.length === 0
              ? "no geolocated peers"
              : selectedPeer
                ? "click selected peer again to clear"
                : "click a peer to filter connections"}
          </div>
        </aside>

        <section className="flex min-w-0 flex-col border border-edge/60 bg-bg p-2.5">
          <SectionTitle
            tone="violet"
            className="mb-2"
            right={
              <span className="tabular-nums uppercase tracking-[0.08em]">
                showing {shown.length} of {filtered.length}
              </span>
            }
          >
            CONNECTIONS
          </SectionTitle>

          <div className="flex flex-wrap items-center gap-1">
            <div
              className="flex flex-wrap items-center gap-1"
              role="group"
              aria-label="Filter connections by direction"
            >
              {DIRECTION_TABS.map((tab) => {
                const active = direction === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => selectDirection(tab.id)}
                    className={cn(
                      "inline-flex items-center gap-1 rounded-[2px] border px-1.5 py-[3px] text-[9.5px] uppercase leading-none tracking-[0.12em] transition-colors",
                      active
                        ? "border-violet/60 bg-violet/10 text-violet"
                        : "border-edge bg-panel-2 text-muted-foreground hover:border-edge-bright hover:text-fg/85",
                    )}
                  >
                    {tab.label}
                    <span className="tabular-nums opacity-70">{tabCount(tab.id)}</span>
                  </button>
                );
              })}
            </div>

            {peerChip}

            <label className="ml-auto flex min-w-0 items-center gap-1.5 border border-edge bg-bg px-1.5 focus-within:border-violet/60">
              <span
                aria-hidden
                className="text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground"
              >
                /
              </span>
              <input
                type="text"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Escape") setQuery("");
                }}
                placeholder="process / addr"
                aria-label="Filter connections by process or address"
                spellCheck={false}
                autoComplete="off"
                className="h-6 w-36 bg-transparent text-[10.5px] text-fg placeholder:text-muted-foreground/50 focus:outline-none sm:w-52"
              />
              {query.length > 0 ? (
                <button
                  type="button"
                  onClick={() => setQuery("")}
                  aria-label="Clear text filter"
                  title="Clear text filter"
                  className="text-[11px] leading-none text-muted-foreground hover:text-fg"
                >
                  ×
                </button>
              ) : null}
            </label>
          </div>

          {exposureCounts ? (
            <div
              className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 border border-edge/50 bg-panel-2 px-2 py-1.5 text-[10px] leading-snug"
              title={EXPOSURE_HINT}
            >
              <span className="mr-1 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
                EXPOSURE
              </span>
              <Tag
                tone={
                  exposureCounts.critical > 0
                    ? "danger"
                    : exposureCounts.exposed > 0
                      ? "amber"
                      : "mint"
                }
              >
                {exposureCounts.exposed} exposed
              </Tag>
              {exposureCounts.critical > 0 ? (
                <Tag tone="danger">{exposureCounts.critical} critical</Tag>
              ) : null}
              <span aria-hidden className="text-muted-foreground/40">
                ·
              </span>
              {(["loopback", "lan", "wildcard", "public"] as const).map((scope) => (
                <span
                  key={scope}
                  className="inline-flex items-center gap-1 text-[9.5px] uppercase tracking-[0.1em] text-muted-foreground"
                  title={SCOPE_NOTE[scope]}
                >
                  {scope}
                  <span className="tabular-nums text-fg/75">{exposureCounts[scope]}</span>
                </span>
              ))}
              <span className="basis-full text-[9.5px] leading-snug text-muted-foreground/80">
                listening sockets: {exposureCounts.total} distinct proto+addr+port · exposed = bound beyond
                loopback, reachable from another machine · hover the tags for what each scope means
              </span>
            </div>
          ) : null}

          <div className="mt-2 min-h-0 overflow-auto border border-edge/50 bg-bg [max-height:460px]">
            <table className="w-full min-w-[720px] border-collapse text-left text-[10.5px]">
              <thead className="sticky top-0 z-10 bg-panel-2">
                <tr className="border-b border-edge text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
                  <th scope="col" className="px-2 py-1.5 font-medium">
                    DIR
                  </th>
                  <th scope="col" className="px-1.5 py-1.5 font-medium" title={EXPOSURE_HINT}>
                    EXPOSURE
                  </th>
                  <th scope="col" className="px-1.5 py-1.5 font-medium">
                    PROTO
                  </th>
                  <th scope="col" className="px-1.5 py-1.5 font-medium">
                    LOCAL
                  </th>
                  <th scope="col" className="px-1.5 py-1.5 font-medium">
                    REMOTE
                  </th>
                  <th scope="col" className="px-1.5 py-1.5 font-medium">
                    GEO
                  </th>
                  <th scope="col" className="px-1.5 py-1.5 font-medium">
                    TRAFFIC
                  </th>
                  <th scope="col" className="px-1.5 py-1.5 font-medium">
                    PROCESS
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.length === 0 ? (
                  <tr>
                    <td
                      colSpan={8}
                      className="px-2 py-8 text-center text-[10px] uppercase tracking-[0.2em] text-muted-foreground/70"
                    >
                      {emptyMessage}
                    </td>
                  </tr>
                ) : (
                  shown.map((row, index) => {
                    const meta = socketMetaFor(row);
                    return (
                    <tr
                      key={`${row.direction}:${row.proto}:${row.local_addr}:${row.local_port}:${row.remote_addr}:${row.remote_port}:${row.pid ?? "x"}:${index}`}
                      className={cn(
                        "border-b border-edge/35 last:border-b-0 hover:bg-fg/[0.035]",
                        meta?.critical && "bg-danger-soft",
                      )}
                    >
                      <td className="whitespace-nowrap px-2 py-1 align-top">
                        <span
                          className={cn(
                            "inline-flex items-center rounded-[1px] border px-1 py-[1px] text-[9px] uppercase leading-none tracking-[0.1em]",
                            TONE_CHIP[DIR_TONE[row.direction]],
                          )}
                        >
                          {row.direction}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-1.5 py-1 align-top">
                        {meta ? (
                          <span className="inline-flex items-center gap-1">
                            <Tag
                              tone={meta.scope ? SCOPE_TONE[meta.scope] : undefined}
                              title={meta.scope ? SCOPE_NOTE[meta.scope] : undefined}
                            >
                              {meta.scope ?? DASH}
                            </Tag>
                            {meta.critical ? (
                              <Tag tone="danger" title={EXPOSURE_HINT}>
                                critical
                              </Tag>
                            ) : null}
                          </span>
                        ) : (
                          <span className="text-muted-foreground/50">{DASH}</span>
                        )}
                      </td>
                      <td
                        className="whitespace-nowrap px-1.5 py-1 align-top text-muted-foreground"
                        title={`${row.proto} · ${row.state}`}
                      >
                        {row.proto}
                      </td>
                      <td className="whitespace-nowrap px-1.5 py-1 align-top tabular-nums text-fg/85">
                        {endpoint(row.local_addr, row.local_port)}
                      </td>
                      <td className="whitespace-nowrap px-1.5 py-1 align-top tabular-nums">
                        {row.direction === "listen" ? (
                          <span className="text-muted-foreground/50">{DASH}</span>
                        ) : (
                          <span className="text-fg/85">
                            {endpoint(row.remote_addr, row.remote_port)}
                          </span>
                        )}
                      </td>
                      <td
                        className={cn(
                          "max-w-[190px] truncate px-1.5 py-1 align-top uppercase",
                          row.geo ? "text-fg/80" : "text-muted-foreground/50",
                        )}
                        title={
                          row.geo
                            ? `${row.geo.lat.toFixed(2)}, ${row.geo.lon.toFixed(2)}`
                            : undefined
                        }
                      >
                        {geoLabel(row.geo)}
                      </td>
                      <td
                        className="whitespace-nowrap px-1.5 py-1 align-top text-[10px] leading-tight tabular-nums"
                        title={
                          row.rx_bps === null && row.tx_bps === null
                            ? undefined
                            : `received ${humanBytes(row.bytes_received)} · sent ${humanBytes(row.bytes_sent)} since socket open`
                        }
                      >
                        {row.rx_bps === null && row.tx_bps === null ? (
                          <span className="text-muted-foreground/50">{DASH}</span>
                        ) : (
                          <>
                            <div className="text-mint">↓ {humanRate(row.rx_bps)}</div>
                            <div className="text-pink">↑ {humanRate(row.tx_bps)}</div>
                          </>
                        )}
                      </td>
                      <td
                        className={cn(
                          "max-w-[170px] truncate px-1.5 py-1 align-top",
                          row.process ? "text-fg/90" : "text-muted-foreground/50",
                        )}
                        title={
                          row.process
                            ? row.pid !== null
                              ? `${row.process} · pid ${row.pid}`
                              : row.process
                            : undefined
                        }
                      >
                        {row.process ?? DASH}
                      </td>
                    </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground/70">
            <span>in/out sorted by remote · listen/local by local port · listen rows carry the exposure scope</span>
            <span className={cn("tabular-nums", capped && "text-amber")}>
              showing {shown.length} of {filtered.length}
              {filtered.length !== connections.length ? ` · ${connections.length} total` : ""}
              {capped ? ` · cap ${ROW_CAP} rows` : ""}
            </span>
          </div>
        </section>
      </div>
    </div>
  );
}

export default function Network() {
  const network = useApi<NetworkResponse>("/api/network", { refreshMs: REFRESH_MS });
  const data = network.data;

  return (
    <Panel
      title="NETWORK"
      glyph="02"
      accent="violet"
      className="min-h-[60vh]"
      loading={network.loading && data === null}
      error={network.error}
      right={
        <span className="uppercase tracking-[0.16em]">
          <span className="tabular-nums text-fg/80">{data ? data.peers.length : DASH}</span> peers
          <span aria-hidden className="mx-1 text-muted-foreground/40">
            ·
          </span>
          <span className="tabular-nums text-fg/80">
            {data ? data.connections.counts.total : DASH}
          </span>{" "}
          conns
        </span>
      }
    >
      {data ? <NetworkBody data={data} /> : null}
    </Panel>
  );
}
