// ARCH-C2 local API server (Node 26 native TypeScript, ESM, no framework).
// Contract: docs/api.md and docs/cli.md. Binds 127.0.0.1 only; never logs the token.

import http from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { execFile, spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { promisify } from "node:util";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { access, readFile, readdir, realpath, stat } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { isIP } from "node:net";
import geoip from "geoip-lite";

import type {
  CronJob,
  CronToggleData,
  Envelope,
  GeoPoint,
  HomePoint,
  NetworkResponse,
  OverviewResponse,
  PackagesOverview,
  PackagesSearchResponse,
  Peer,
  RoutineDef,
  RoutineReport,
  RoutinesResponse,
  ServicesData,
  Session,
  StorageData,
} from "../web/src/lib/types.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");
const DIST_DIR = path.join(REPO_ROOT, "web", "dist");
const ROUTINES_DIR = path.join(REPO_ROOT, "routines");
const ARCHCTL_BIN = path.join(REPO_ROOT, "bin", "archctl");
const VERSION = "0.1.0";
const TOKEN = randomBytes(32).toString("hex");
const PORT = parsePort(process.env.ARCH_C2_PORT);
const ALLOWED_HOSTS = new Set(
  ["127.0.0.1", "localhost", "::1", os.hostname().toLowerCase()].filter(Boolean)
);

interface CliOptions {
  timeout?: number;
  maxBuffer?: number;
}

class HttpError extends Error {
  status: number;
  code: string;
  detail?: string;

  constructor(status: number, code: string, detail?: string) {
    super(detail || code);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

class CliError extends Error {
  status: number;
  code: string;

  constructor(message: string, code = "archctl_failed", status = 502) {
    super(message);
    this.name = "CliError";
    this.code = code;
    this.status = status;
  }
}

function parsePort(raw: string | undefined): number {
  const n = raw ? Number(raw) : 8787;
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : 8787;
}

function envString(name: string): string {
  const value = process.env[name];
  return typeof value === "string" ? value : "";
}

// ------------------------------------------------------------------ CLI runner

const execFileAsync = promisify(execFile);

function cliDetail(env: any): string {
  const err = env?.error;
  if (err && typeof err === "object") {
    const type = typeof err.type === "string" ? err.type : "";
    const message = typeof err.message === "string" ? err.message : "";
    const joined = [type, message].filter(Boolean).join(": ");
    if (joined) return joined;
  }
  if (typeof err === "string" && err.trim()) return err;
  if (Array.isArray(env?.warnings) && env.warnings.length) {
    return env.warnings.map((w: any) => String(w)).join("; ");
  }
  return "archctl command failed";
}

async function runArchctl(argv: string[], options: CliOptions = {}): Promise<Envelope<any>> {
  const timeout = options.timeout ?? 30000;
  const maxBuffer = options.maxBuffer ?? 32 * 1024 * 1024;
  let stdout = "";
  let failMeta = "";
  try {
    const result = await execFileAsync(ARCHCTL_BIN, ["--json", ...argv], {
      cwd: REPO_ROOT,
      env: { ...process.env },
      timeout,
      maxBuffer,
      encoding: "utf8",
      killSignal: "SIGKILL",
    });
    stdout = typeof result.stdout === "string" ? result.stdout : String(result.stdout ?? "");
  } catch (err: any) {
    // archctl emits a JSON error envelope on exit 1; preserve it.
    if (err && typeof err.stdout === "string" && err.stdout.trim()) {
      stdout = err.stdout;
    } else {
      const parts: string[] = [];
      if (err?.killed || err?.code === "ETIMEDOUT") parts.push(`timeout after ${timeout}ms`);
      if (err?.code && err.code !== "ETIMEDOUT") parts.push(String(err.code));
      if (typeof err?.stderr === "string" && err.stderr.trim()) {
        parts.push(err.stderr.trim().slice(0, 500));
      }
      if (typeof err?.message === "string" && err.message.trim()) {
        parts.push(err.message.trim().slice(0, 500));
      }
      failMeta = parts.filter(Boolean).join(" — ");
      throw new CliError(`archctl ${argv.join(" ")} failed${failMeta ? `: ${failMeta}` : ""}`);
    }
  }

  let parsed: any;
  try {
    parsed = JSON.parse(stdout.trim());
  } catch {
    throw new CliError(
      `archctl ${argv.join(" ")} returned invalid JSON${failMeta ? ` (${failMeta})` : ""}`
    );
  }
  if (!parsed || typeof parsed !== "object" || typeof parsed.ok !== "boolean") {
    throw new CliError(`archctl ${argv.join(" ")} returned an unexpected payload`);
  }
  return parsed as Envelope<any>;
}

function envWarnings(env: any): string[] {
  if (!env || !Array.isArray(env.warnings)) return [];
  return env.warnings.map((w: any) => String(w)).filter(Boolean);
}

function mergeWarnings(...lists: any[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (item === null || item === undefined) continue;
      const s = typeof item === "string" ? item : String(item);
      if (!s || seen.has(s)) continue;
      seen.add(s);
      out.push(s);
    }
  }
  return out;
}

function failedEnvelope(env: any, fallback: string): CliError {
  return new CliError(cliDetail(env) || fallback);
}

// ------------------------------------------------------------------ HTTP helpers

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent) {
    try {
      res.end();
    } catch {
      // ignore
    }
    return;
  }
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

function sendJsonError(res: ServerResponse, status: number, error: string, detail?: string): void {
  const body: Record<string, string> = { error };
  if (detail) body.detail = detail;
  sendJson(res, status, body);
}

function normalizeHostname(raw: string): string {
  let h = raw.trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  return h;
}

function hostHeaderAllowed(raw: string | string[] | undefined): boolean {
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (!value) return false;
  let h = value.trim().toLowerCase();
  if (!h) return false;
  if (h.startsWith("[")) {
    const end = h.indexOf("]");
    if (end <= 1) return false;
    h = h.slice(1, end);
  } else {
    const first = h.indexOf(":");
    if (first !== -1 && h.indexOf(":", first + 1) === -1) {
      h = h.slice(0, first);
    }
  }
  return ALLOWED_HOSTS.has(h);
}

function originAllowed(raw: string | string[] | undefined): boolean {
  if (raw === undefined) return true;
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (!value) return false;
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return false;
  }
  if (u.protocol !== "http:") return false;
  if (!ALLOWED_HOSTS.has(normalizeHostname(u.hostname))) return false;
  const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
  return port === PORT;
}

function tokenHeaderValid(raw: string | string[] | undefined): boolean {
  if (typeof raw !== "string") return false;
  const a = Buffer.from(raw, "utf8");
  const b = Buffer.from(TOKEN, "utf8");
  if (a.length !== b.length) return false;
  try {
    return timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function normalizePath(pathname: string): string {
  if (pathname.length > 1 && pathname.endsWith("/")) {
    const stripped = pathname.replace(/\/+$/, "");
    return stripped || "/";
  }
  return pathname;
}

async function readJsonBody(req: IncomingMessage): Promise<any> {
  return await new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const fail = (err: any) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    req.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      total += buf.length;
      if (total > 1024 * 1024) {
        fail(new HttpError(413, "payload_too_large"));
        req.resume();
        return;
      }
      chunks.push(buf);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      try {
        const text = Buffer.concat(chunks).toString("utf8").trim();
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new HttpError(400, "invalid_json"));
      }
    });
    req.on("error", (err) => fail(err));
  });
}

// ------------------------------------------------------------------ API handlers

let overviewCache: { at: number; body: OverviewResponse } | null = null;
let overviewInflight: Promise<OverviewResponse> | null = null;

async function getOverview(): Promise<OverviewResponse> {
  if (overviewCache && Date.now() - overviewCache.at < 3000) return overviewCache.body;
  if (overviewInflight) return overviewInflight;

  overviewInflight = (async () => {
    const [statusEnv, healthEnv] = await Promise.all([
      runArchctl(["status"], { timeout: 20000 }),
      runArchctl(["health"], { timeout: 20000 }),
    ]);
    if (!statusEnv.ok) throw failedEnvelope(statusEnv, "status failed");
    if (!healthEnv.ok) throw failedEnvelope(healthEnv, "health failed");
    if (!statusEnv.data || !healthEnv.data) throw new CliError("status/health returned no data");
    const body: OverviewResponse = {
      status: statusEnv.data as any,
      health: healthEnv.data as any,
      generated_at: new Date().toISOString(),
    };
    overviewCache = { at: Date.now(), body };
    return body;
  })();

  try {
    return await overviewInflight;
  } finally {
    overviewInflight = null;
  }
}

let storageCache: { at: number; body: StorageData } | null = null;
let storageDeepCache: { at: number; body: StorageData } | null = null;
let storageInflight: Promise<StorageData> | null = null;
let storageDeepInflight: Promise<StorageData> | null = null;

/**
 * Quick scan by default (`archctl storage`); `deep=true` runs
 * `archctl storage --deep` only when the user explicitly asks for it (panel
 * deep-scan button). Separate caches and in-flight slots: a deep scan never
 * blocks the quick view, and the quick poll never triggers the slow scan.
 * `fresh=true` skips the response cache (panel QUICK SCAN button: the user
 * asked for a scan now, not the cached snapshot from up to 60 s ago).
 */
async function getStorage(deep = false, fresh = false): Promise<StorageData> {
  const cache = deep ? storageDeepCache : storageCache;
  const inflight = deep ? storageDeepInflight : storageInflight;
  const ttl = deep ? 300000 : 60000;
  if (!fresh && cache && Date.now() - cache.at < ttl) return cache.body;
  if (inflight) return inflight;

  const job = (async () => {
    const env = await runArchctl(deep ? ["storage", "--deep"] : ["storage"], {
      timeout: deep ? 150000 : 20000,
    });
    if (!env.ok) throw failedEnvelope(env, "storage failed");
    if (!env.data || typeof env.data !== "object") throw new CliError("storage returned no data");
    const data = env.data as any;
    const body = {
      ...data,
      warnings: mergeWarnings(envWarnings(env), data.warnings),
    } as StorageData;
    if (deep) storageDeepCache = { at: Date.now(), body };
    else storageCache = { at: Date.now(), body };
    return body;
  })();

  if (deep) storageDeepInflight = job;
  else storageInflight = job;

  try {
    return await job;
  } finally {
    if (deep) storageDeepInflight = null;
    else storageInflight = null;
  }
}

let servicesCache: { at: number; body: ServicesData } | null = null;
let servicesInflight: Promise<ServicesData> | null = null;
const SERVICES_CACHE_TTL = 45000;

/** Cached `archctl services` (failed units, timers, enabled boot units). */
async function getServices(): Promise<ServicesData> {
  if (servicesCache && Date.now() - servicesCache.at < SERVICES_CACHE_TTL) {
    return servicesCache.body;
  }
  if (servicesInflight) return servicesInflight;

  const job = (async () => {
    const env = await runArchctl(["services"], { timeout: 20000 });
    if (!env.ok) throw failedEnvelope(env, "services failed");
    if (!env.data || typeof env.data !== "object") {
      throw new CliError("services returned no data");
    }
    const data = env.data as any;
    const bootRaw = data.boot && typeof data.boot === "object" ? data.boot : {};
    const bootUnits = Array.isArray(bootRaw.units) ? bootRaw.units : [];
    const body: ServicesData = {
      failed: Array.isArray(data.failed) ? data.failed : [],
      timers: Array.isArray(data.timers) ? data.timers : [],
      boot: {
        units: bootUnits,
        count: typeof bootRaw.count === "number" ? bootRaw.count : bootUnits.length,
        total_memory_bytes:
          typeof bootRaw.total_memory_bytes === "number" ? bootRaw.total_memory_bytes : 0,
      },
      warnings: mergeWarnings(envWarnings(env), data.warnings),
    };
    servicesCache = { at: Date.now(), body };
    return body;
  })();

  servicesInflight = job;
  try {
    return await job;
  } finally {
    servicesInflight = null;
  }
}

function isPrivateIPv4(addr: string): boolean {
  const parts = addr.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

function normalizeAddress(raw: string): string {
  let addr = (raw || "").trim();
  if (addr.startsWith("[") && addr.endsWith("]")) addr = addr.slice(1, -1);
  const zone = addr.indexOf("%");
  if (zone !== -1) addr = addr.slice(0, zone);
  addr = addr.toLowerCase();
  if (addr.startsWith("::ffff:")) {
    const rest = addr.slice("::ffff:".length);
    if (isIP(rest) === 4) addr = rest;
  }
  return addr;
}

function isPublicAddress(raw: string): boolean {
  const addr = normalizeAddress(raw);
  if (!addr) return false;
  const version = isIP(addr);
  if (version === 4) return !isPrivateIPv4(addr);
  if (version === 6) {
    if (addr === "::1" || addr === "::") return false;
    if (addr.startsWith("fc") || addr.startsWith("fd")) return false; // ULA fc00::/7
    if (/^fe[89ab]/.test(addr)) return false; // link-local fe80::/10
    if (addr.startsWith("ff")) return false; // multicast
    return true;
  }
  return false;
}

const geoCache = new Map<string, GeoPoint | null>();

function lookupGeo(raw: string): GeoPoint | null {
  const addr = normalizeAddress(raw);
  if (!isPublicAddress(addr)) return null;
  if (geoCache.has(addr)) return geoCache.get(addr) ?? null;
  let point: GeoPoint | null = null;
  try {
    const hit: any = geoip.lookup(addr);
    if (
      hit &&
      Array.isArray(hit.ll) &&
      hit.ll.length === 2 &&
      Number.isFinite(hit.ll[0]) &&
      Number.isFinite(hit.ll[1])
    ) {
      point = { lat: hit.ll[0], lon: hit.ll[1] };
      if (typeof hit.country === "string" && hit.country) point.country = hit.country;
      if (typeof hit.region === "string" && hit.region) point.region = hit.region;
      if (typeof hit.city === "string" && hit.city) point.city = hit.city;
    }
  } catch {
    point = null;
  }
  geoCache.set(addr, point);
  return point;
}

// Exit geo: local geoip-lite mislabels some VPN/hosting ranges (e.g. Proton M247
// 195.242.214.0/24 -> GB while ipinfo says Montréal, CA), so ask an online resolver
// for the public egress (one request, 60 s cache) and fall back to local geoip-lite
// on the VPN endpoint IP when the resolver is unreachable.
const EXIT_GEO_TTL_MS = 60_000;
let exitGeoCache: { at: number; endpointIp: string; value: HomePoint } | null = null;

async function resolveExitGeo(endpointIp: string): Promise<HomePoint | null> {
  if (!endpointIp) return null;
  const now = Date.now();
  if (exitGeoCache && exitGeoCache.endpointIp === endpointIp && now - exitGeoCache.at < EXIT_GEO_TTL_MS) {
    return exitGeoCache.value;
  }
  let value: HomePoint | null = null;
  try {
    const res = await fetch("https://ipinfo.io/json", { signal: AbortSignal.timeout(3500) });
    if (res.ok) {
      const j: any = await res.json();
      const [lat, lon] = String(j?.loc ?? "").split(",").map((n: string) => Number(n));
      if (Number.isFinite(lat) && Number.isFinite(lon)) {
        const label = [j?.city, j?.region, j?.country].find((v: any) => typeof v === "string" && v.trim());
        value = { lat, lon, label: String(label ?? "EXIT").trim() };
      }
    }
  } catch {
    value = null;
  }
  if (!value) {
    const g = lookupGeo(endpointIp);
    if (g) value = { lat: g.lat, lon: g.lon, label: (g.city || g.region || g.country || "EXIT").trim() };
  }
  if (value) exitGeoCache = { at: now, endpointIp, value };
  return value;
}

async function handleNetwork(res: ServerResponse): Promise<void> {
  const [statusEnv, connEnv] = await Promise.all([
    runArchctl(["network", "status"], { timeout: 20000 }),
    runArchctl(["network", "connections"], { timeout: 20000 }),
  ]);
  if (!statusEnv.ok) throw failedEnvelope(statusEnv, "network status failed");
  if (!connEnv.ok) throw failedEnvelope(connEnv, "network connections failed");
  const status = (statusEnv.data ?? {}) as any;
  const connData = (connEnv.data ?? {}) as any;
  const rowsIn = Array.isArray(connData.connections) ? connData.connections : [];

  let unmappedCount = 0;
  const rowsOut = rowsIn.map((row: any) => {
    const remote = typeof row?.remote_addr === "string" ? row.remote_addr : "";
    let geo: GeoPoint | null = null;
    if (isPublicAddress(remote)) {
      geo = lookupGeo(remote);
      if (!geo) unmappedCount += 1;
    }
    return { ...row, geo };
  });

  interface PeerAcc {
    key: string;
    label: string;
    lat: number;
    lon: number;
    count: number;
    hasOut: boolean;
    portCounts: Map<string, number>;
  }
  const groups = new Map<string, PeerAcc>();

  for (const row of rowsOut) {
    const geo = row.geo as GeoPoint | null;
    if (!geo) continue;
    if (row.direction === "listen" || row.direction === "local") continue;
    const city = String(geo.city ?? "").trim();
    const country = String(geo.country ?? "").trim();
    let key: string;
    let label: string;
    if (city) {
      key = `geo:${city.toLowerCase()},${country.toLowerCase()}`;
      label = country ? `${city.toUpperCase()}, ${country.toUpperCase()}` : city.toUpperCase();
    } else if (country) {
      key = `geo:${country.toLowerCase()}`;
      label = country.toUpperCase();
    } else {
      key = `geo:${geo.lat.toFixed(2)},${geo.lon.toFixed(2)}`;
      label = `${geo.lat.toFixed(2)}, ${geo.lon.toFixed(2)}`;
    }

    let acc = groups.get(key);
    if (!acc) {
      acc = {
        key,
        label,
        lat: geo.lat,
        lon: geo.lon,
        count: 0,
        hasOut: false,
        portCounts: new Map(),
      };
      groups.set(key, acc);
    }
    acc.count += 1;
    if (row.direction === "out") acc.hasOut = true;
    const remotePort = Number(row.remote_port);
    if (Number.isInteger(remotePort) && remotePort > 0) {
      const proto = String(row.proto ?? "tcp").toLowerCase() || "tcp";
      const portKey = `${remotePort}/${proto}`;
      acc.portCounts.set(portKey, (acc.portCounts.get(portKey) ?? 0) + 1);
    }
  }

  const peers: Peer[] = Array.from(groups.values())
    .map((acc) => ({
      key: acc.key,
      label: acc.label,
      lat: acc.lat,
      lon: acc.lon,
      count: acc.count,
      kind: (acc.hasOut ? "out" : "in") as Peer["kind"],
      ports: Array.from(acc.portCounts.entries())
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, 4)
        .map(([p]) => p),
    }))
    .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));

  const counts =
    connData.counts && typeof connData.counts === "object"
      ? connData.counts
      : {
          total: rowsOut.length,
          in: rowsOut.filter((r: any) => r.direction === "in").length,
          out: rowsOut.filter((r: any) => r.direction === "out").length,
          listen: rowsOut.filter((r: any) => r.direction === "listen").length,
          local: rowsOut.filter((r: any) => r.direction === "local").length,
        };

  const endpointIp = typeof (status as any)?.vpn?.endpoint_ip === "string" ? (status as any).vpn.endpoint_ip : "";
  const exit: HomePoint | null = await resolveExitGeo(endpointIp);

  const body: NetworkResponse = {
    status,
    connections: { ...connData, connections: rowsOut, counts } as any,
    peers,
    exit,
    unmapped_count: unmappedCount,
    warnings: mergeWarnings(envWarnings(statusEnv), envWarnings(connEnv)),
  };
  sendJson(res, 200, body);
}

function mapCronJob(job: any): CronJob {
  let schedule = "";
  const s = job.schedule;
  if (typeof s === "string") {
    schedule = s;
  } else if (s && typeof s === "object") {
    const candidate = s.expr ?? s.display ?? s.cron ?? s.value ?? s.interval ?? s.kind ?? "";
    schedule = String(candidate);
  }
  if (!schedule && typeof job.schedule_display === "string") schedule = job.schedule_display;

  const out: CronJob = {
    id: String(job.id ?? ""),
    name: String(job.name ?? ""),
    schedule,
    no_agent: Boolean(job.no_agent),
    enabled: typeof job.enabled === "boolean" ? job.enabled : true,
    last_run:
      typeof job.last_run === "string"
        ? job.last_run
        : typeof job.last_run_at === "string"
          ? job.last_run_at
          : null,
    next_run:
      typeof job.next_run === "string"
        ? job.next_run
        : typeof job.next_run_at === "string"
          ? job.next_run_at
          : null,
    state:
      typeof job.state === "string"
        ? job.state
        : job.enabled === false
          ? "paused"
          : "active",
  };
  if (typeof job.script === "string") out.script = job.script;
  return out;
}

// Hermes cron homes: this server's own HERMES_HOME ("default"), its profiles
// ($HERMES_HOME/profiles/<name>), and the pods under <root>/pods/<name> when
// HERMES_HOME is <root>/host. Host homes toggle through `hermes cron` with
// HERMES_HOME pointed at the home; pod homes are read-only because their
// gateway runs inside the container.
interface CronHome {
  label: string;
  home: string;
  togglable: boolean;
}

interface CronJobRecord {
  job: CronJob;
  home: string;
}

type HermesCronRead = RoutinesResponse["cron"] & { records: CronJobRecord[] };

function hostHermesHome(): string {
  return envString("HERMES_HOME").trim() || path.join(os.homedir(), ".hermes");
}

async function podsRoot(hermesHome: string): Promise<string | null> {
  const explicit = envString("ARCH_C2_PODS_DIR").trim();
  if (explicit) return explicit;
  const hermesRoot = envString("HERMES_ROOT").trim();
  if (hermesRoot) return path.join(hermesRoot, "pods");
  // ~/.hermes may be a symlink into a Hermes host tree; resolve before deciding.
  const candidates = [hermesHome];
  try {
    const real = await realpath(hermesHome);
    if (real !== hermesHome) candidates.push(real);
  } catch {
    // home may not exist yet; fall through to the naming heuristic
  }
  for (const candidate of candidates) {
    if (path.basename(candidate) === "host") return path.join(path.dirname(candidate), "pods");
  }
  return null;
}

async function childDirs(dir: string): Promise<string[]> {
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    return entries
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort();
  } catch {
    return [];
  }
}

async function discoverCronHomes(): Promise<CronHome[]> {
  const hermesHome = hostHermesHome();
  const homes: CronHome[] = [{ label: "default", home: hermesHome, togglable: true }];
  for (const name of await childDirs(path.join(hermesHome, "profiles"))) {
    homes.push({ label: name, home: path.join(hermesHome, "profiles", name), togglable: true });
  }
  const pods = await podsRoot(hermesHome);
  if (pods) {
    for (const name of await childDirs(pods)) {
      homes.push({ label: `pod:${name}`, home: path.join(pods, name), togglable: false });
    }
  }
  return homes;
}

async function readHermesCron(): Promise<HermesCronRead> {
  const jobs: CronJob[] = [];
  const records: CronJobRecord[] = [];
  const warnings: string[] = [];
  let available = false;

  for (const home of await discoverCronHomes()) {
    const jobsPath = path.join(home.home, "cron", "jobs.json");
    let raw: string;
    try {
      raw = await readFile(jobsPath, "utf8");
    } catch (err: any) {
      // Only the default home is required; a profile or pod without a cron store is normal.
      if (err?.code === "ENOENT" && home.label !== "default") continue;
      warnings.push(
        err?.code === "ENOENT"
          ? `Hermes cron storage not found: ${jobsPath}`
          : `Hermes cron storage unreadable (${home.label}): ${err?.message || String(err)}`
      );
      continue;
    }

    let parsed: any;
    try {
      parsed = JSON.parse(raw);
    } catch (err: any) {
      warnings.push(`Hermes cron storage is not valid JSON (${home.label}): ${err?.message || String(err)}`);
      continue;
    }

    let list: any[] | null = null;
    if (Array.isArray(parsed)) {
      list = parsed;
    } else if (parsed && typeof parsed === "object" && Array.isArray(parsed.jobs)) {
      list = parsed.jobs;
    } else if (parsed && typeof parsed === "object" && parsed.jobs && typeof parsed.jobs === "object") {
      list = Object.values(parsed.jobs);
    }
    if (!list) {
      warnings.push(`Hermes cron storage has an unknown format (${home.label})`);
      continue;
    }

    for (const rawJob of list) {
      if (!rawJob || typeof rawJob !== "object") continue;
      const job = mapCronJob(rawJob);
      if (!job.id) continue;
      job.profile = home.label;
      job.togglable = home.togglable;
      jobs.push(job);
      records.push({ job, home: home.home });
    }
    available = true;
  }

  return { jobs, records, available, source: "hermes-cron", warnings: mergeWarnings(warnings) };
}

// ------------------------------------------------------------------ Hermes cron toggles

const HERMES_CRON_TIMEOUT_MS = 20000;
const CRON_JOB_ID_RE = /^[A-Za-z0-9_-]{1,80}$/;
const cronToggleInFlight = new Set<string>();

function stripAnsi(text: string): string {
  return text.replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, "");
}

function cleanHermesOutput(text: unknown): string {
  if (typeof text !== "string" || !text) return "";
  return stripAnsi(text).trim().slice(0, 500);
}

async function isExecutableFile(candidate: string): Promise<boolean> {
  if (!candidate || !path.isAbsolute(candidate)) return false;
  try {
    const st = await stat(candidate);
    if (!st.isFile()) return false;
    await access(candidate, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

interface HermesBinResolution {
  bin: string | null;
  error?: string;
}

async function resolveHermesBin(): Promise<HermesBinResolution> {
  const override = envString("HERMES_BIN").trim();
  if (override) {
    if (!path.isAbsolute(override)) {
      return { bin: null, error: "HERMES_BIN must be an absolute path" };
    }
    if (!(await isExecutableFile(override))) {
      return { bin: null, error: `HERMES_BIN is not an executable file: ${override}` };
    }
    return { bin: override };
  }
  for (const dir of envString("PATH").split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, "hermes");
    if (await isExecutableFile(candidate)) return { bin: candidate };
  }
  const hermesHome = envString("HERMES_HOME").trim() || path.join(os.homedir(), ".hermes");
  const known = [
    path.join(os.homedir(), ".local", "bin", "hermes"),
    path.join(hermesHome, "hermes-agent", ".hermes", "bin", "hermes"),
  ];
  for (const candidate of known) {
    if (await isExecutableFile(candidate)) return { bin: candidate };
  }
  return {
    bin: null,
    error: "hermes binary not found (set HERMES_BIN, add hermes to PATH, or install it in a known location)",
  };
}

function cronToggleEnvelope(args: {
  ok: boolean;
  command: string;
  durationMs: number;
  data: CronToggleData;
  error?: { type: string; message: string } | null;
}): Envelope<CronToggleData> {
  return {
    ok: args.ok,
    command: args.command,
    version: VERSION,
    generated_at: new Date().toISOString(),
    duration_ms: args.durationMs,
    data: args.data,
    findings: [],
    warnings: [],
    error: args.ok ? null : args.error ?? { type: "hermes_cron_failed", message: "hermes cron failed" },
  };
}

async function handleCronToggle(res: ServerResponse, body: Record<string, unknown>): Promise<void> {
  const id = body.id;
  if (typeof id !== "string" || !CRON_JOB_ID_RE.test(id)) {
    throw new HttpError(400, "invalid_cron_id", "id must match ^[A-Za-z0-9_-]{1,80}$");
  }
  const paused = body.paused;
  if (typeof paused !== "boolean") {
    throw new HttpError(400, "invalid_paused", "paused must be a boolean");
  }

  const cron = await readHermesCron();
  if (!cron.available) {
    throw new HttpError(
      502,
      "cron_unavailable",
      cron.warnings[0] || "Hermes cron storage is unavailable"
    );
  }
  const record = cron.records.find((entry) => entry.job.id === id);
  if (!record) {
    throw new HttpError(400, "unknown_cron_job", `cron job ${id} is not in any Hermes cron store`);
  }
  const job = record.job;
  if (job.togglable === false) {
    throw new HttpError(
      400,
      "cron_job_read_only",
      `cron job ${id} belongs to ${job.profile} and is read-only from the host`
    );
  }

  const verb = paused ? "pause" : "resume";
  const command =
    record.home === hostHermesHome()
      ? `hermes cron ${verb} ${id}`
      : `HERMES_HOME=${record.home} hermes cron ${verb} ${id}`;
  const currentlyPaused = job.enabled === false || job.state === "paused";
  if (currentlyPaused === paused) {
    const data: CronToggleData = {
      ok: true,
      id,
      paused,
      changed: false,
      output: "",
      exit_code: null,
      stderr: "",
      profile: job.profile,
    };
    sendJson(res, 200, {
      ok: true,
      result: cronToggleEnvelope({ ok: true, command, durationMs: 0, data }),
    });
    return;
  }

  if (cronToggleInFlight.has(id)) {
    throw new HttpError(409, "cron_toggle_busy", `cron job ${id} is already being toggled`);
  }
  cronToggleInFlight.add(id);
  const started = Date.now();
  try {
    const resolution = await resolveHermesBin();
    if (!resolution.bin) {
      throw new HttpError(502, "hermes_unavailable", resolution.error);
    }
    const argv = ["cron", verb, id];
    try {
      const result = await execFileAsync(resolution.bin, argv, {
        env: { ...process.env, HERMES_HOME: record.home },
        timeout: HERMES_CRON_TIMEOUT_MS,
        maxBuffer: 1024 * 1024,
        encoding: "utf8",
        killSignal: "SIGKILL",
      });
      const stdout = cleanHermesOutput(typeof result.stdout === "string" ? result.stdout : String(result.stdout ?? ""));
      const stderrText = cleanHermesOutput(typeof result.stderr === "string" ? result.stderr : String(result.stderr ?? ""));
      const output = cleanHermesOutput([stdout, stderrText].filter(Boolean).join("\n"));
      const data: CronToggleData = {
        ok: true,
        id,
        paused,
        changed: true,
        output,
        exit_code: 0,
        stderr: stderrText,
        profile: job.profile,
      };
      sendJson(res, 200, {
        ok: true,
        result: cronToggleEnvelope({ ok: true, command, durationMs: Date.now() - started, data }),
      });
    } catch (err: any) {
      const exitCode = typeof err?.code === "number" ? err.code : null;
      const timedOut = err?.killed === true || err?.code === "ETIMEDOUT";
      const stderrText = cleanHermesOutput(err?.stderr);
      const stdout = cleanHermesOutput(err?.stdout);
      const output = cleanHermesOutput([stdout, stderrText].filter(Boolean).join("\n"));
      let type = "hermes_cron_failed";
      if (err?.code === "ENOENT") type = "hermes_spawn_failed";
      else if (timedOut) type = "hermes_timeout";
      const bits: string[] = [];
      if (timedOut) bits.push(`timeout after ${HERMES_CRON_TIMEOUT_MS}ms`);
      if (exitCode !== null) bits.push(`exit ${exitCode}`);
      else if (typeof err?.code === "string" && err.code !== "ETIMEDOUT") bits.push(err.code);
      if (stderrText) bits.push(stderrText);
      else if (output) bits.push(output);
      else if (typeof err?.message === "string" && err.message.trim()) {
        bits.push(err.message.trim().slice(0, 300));
      }
      const message = bits.filter(Boolean).join(" — ") || "hermes cron failed";
      const data: CronToggleData = {
        ok: false,
        id,
        paused,
        changed: false,
        output,
        exit_code: exitCode,
        stderr: stderrText,
        profile: job.profile,
      };
      sendJson(res, 200, {
        ok: false,
        result: cronToggleEnvelope({
          ok: false,
          command,
          durationMs: Date.now() - started,
          data,
          error: { type, message },
        }),
      });
    }
  } finally {
    cronToggleInFlight.delete(id);
  }
}

async function loadRoutineIds(): Promise<Set<string>> {
  const ids = new Set<string>();
  let entries: string[];
  try {
    entries = await readdir(ROUTINES_DIR);
  } catch {
    return ids;
  }
  for (const entry of entries) {
    if (!entry.endsWith(".json")) continue;
    try {
      const raw = await readFile(path.join(ROUTINES_DIR, entry), "utf8");
      const def = JSON.parse(raw) as any;
      if (def && typeof def === "object" && typeof def.id === "string") ids.add(def.id);
    } catch {
      // Ignore unreadable/malformed routine files.
    }
  }
  return ids;
}

async function handleRoutines(res: ServerResponse): Promise<void> {
  const [listResult, reportsResult] = await Promise.allSettled([
    runArchctl(["routines", "list"], { timeout: 20000 }),
    runArchctl(["routines", "reports", "--limit", "12"], { timeout: 20000 }),
  ]);

  const warnings: string[] = [];
  let routines: RoutineDef[] = [];
  let reports: RoutineReport[] = [];

  if (listResult.status === "fulfilled") {
    const env = listResult.value;
    warnings.push(...envWarnings(env));
    if (env.ok && env.data && Array.isArray((env.data as any).routines)) {
      routines = (env.data as any).routines;
    } else if (!env.ok) {
      warnings.push(`routines list: ${cliDetail(env)}`);
    } else {
      warnings.push("routines list: unexpected payload");
    }
  } else {
    warnings.push(`routines list: ${(listResult.reason as any)?.message || "failed"}`);
  }

  if (reportsResult.status === "fulfilled") {
    const env = reportsResult.value;
    warnings.push(...envWarnings(env));
    if (env.ok && env.data && Array.isArray((env.data as any).reports)) {
      reports = (env.data as any).reports;
    } else if (!env.ok) {
      warnings.push(`routines reports: ${cliDetail(env)}`);
    } else {
      warnings.push("routines reports: unexpected payload");
    }
  } else {
    warnings.push(`routines reports: ${(reportsResult.reason as any)?.message || "failed"}`);
  }

  const cronRead = await readHermesCron();
  const cron: RoutinesResponse["cron"] = {
    jobs: cronRead.jobs,
    available: cronRead.available,
    source: cronRead.source,
    warnings: cronRead.warnings,
  };
  const body: RoutinesResponse = {
    routines,
    reports,
    cron,
    warnings: mergeWarnings(warnings),
  };
  sendJson(res, 200, body);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const CONTAINER_ENGINES = new Set(["docker", "podman"]);
const CONTAINER_CONTROL_OPS = new Set(["start", "stop", "restart", "pause", "unpause"]);
const CONTAINER_IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;

async function handleAction(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJsonBody(req);
  if (!body || typeof body !== "object" || Array.isArray(body) || typeof body.action !== "string") {
    throw new HttpError(400, "invalid_body");
  }

  if (body.action === "cron.toggle") {
    await handleCronToggle(res, body);
    return;
  }

  if (body.action === "refresh") {
    // UI refresh key (R): drop the server-side response caches, then force a
    // new updates snapshot so panels remounting after this call read fresh
    // data instead of the 600 s CLI cache.
    overviewCache = null;
    storageCache = null;
    storageDeepCache = null;
    servicesCache = null;
    const env = await runArchctl(["updates", "--refresh"], { timeout: 90000 });
    sendJson(res, 200, { ok: Boolean(env.ok), result: env });
    return;
  }

  let argv: string[];
  let timeoutMs = 60000;
  switch (body.action) {
    case "routine.run": {
      const id = body.id;
      if (typeof id !== "string" || !/^[a-z0-9-]{1,32}$/.test(id)) {
        throw new HttpError(400, "invalid_routine_id");
      }
      const ids = await loadRoutineIds();
      if (!ids.has(id)) throw new HttpError(400, "unknown_routine");
      argv = ["routines", "run", id];
      break;
    }
    case "hyprland.verify":
      argv = ["hyprland", "verify"];
      break;
    case "hyprland.reload":
      if (body.confirm !== true) throw new HttpError(400, "confirm_required");
      argv = ["hyprland", "reload"];
      break;
    case "hyprland.windowrule.add": {
      const address = body.address;
      if (typeof address !== "string" || !/^0x[0-9a-fA-F]{1,32}$/.test(address)) {
        throw new HttpError(400, "invalid_address", "address must match ^0x[0-9a-f]+$");
      }
      const next: string[] = ["hyprland", "windowrule", "add", "--address", address];
      let anyProp = false;
      const boolFields: [string, string][] = [
        ["float", "--float"],
        ["pin", "--pin"],
        ["center", "--center"],
      ];
      for (const [field, flag] of boolFields) {
        const value = body[field];
        if (value === undefined) continue;
        if (typeof value !== "boolean") {
          throw new HttpError(400, `invalid_${field}`, `${field} must be a boolean`);
        }
        if (value) {
          next.push(flag);
          anyProp = true;
        }
      }
      if (body.size !== undefined) {
        if (!isPlainObject(body.size)) {
          throw new HttpError(400, "invalid_size", "size must be {w,h}");
        }
        const w = body.size.w;
        const h = body.size.h;
        if (
          typeof w !== "number" || typeof h !== "number" ||
          !Number.isInteger(w) || !Number.isInteger(h) ||
          w < 50 || w > 10000 || h < 50 || h > 10000
        ) {
          throw new HttpError(400, "invalid_size", "size w/h must be integers 50..10000");
        }
        next.push("--size", `${w}x${h}`);
        anyProp = true;
      }
      if (body.opacity !== undefined) {
        if (!isPlainObject(body.opacity)) {
          throw new HttpError(400, "invalid_opacity", "opacity must be {active,inactive}");
        }
        const active = body.opacity.active;
        const inactive = body.opacity.inactive;
        if (
          typeof active !== "number" || typeof inactive !== "number" ||
          !Number.isFinite(active) || !Number.isFinite(inactive) ||
          active < 0 || active > 1 || inactive < 0 || inactive > 1
        ) {
          throw new HttpError(400, "invalid_opacity", "opacity active/inactive must be numbers 0..1");
        }
        next.push("--opacity", String(active), String(inactive));
        anyProp = true;
      }
      if (body.name !== undefined) {
        if (typeof body.name !== "string" || !/^[a-z0-9-]{1,32}$/.test(body.name)) {
          throw new HttpError(400, "invalid_name", "name must match ^[a-z0-9-]{1,32}$");
        }
        next.push("--name", body.name);
      }
      if (!anyProp) {
        throw new HttpError(400, "no_rule_props", "at least one of float, pin, center, size, opacity is required");
      }
      argv = next;
      break;
    }
    case "hyprland.bind.set": {
      const line = body.line;
      if (typeof line !== "number" || !Number.isInteger(line) || line < 1 || line > 100000) {
        throw new HttpError(400, "invalid_line", "line must be an integer 1..100000");
      }
      const expectRaw = body.expect_raw;
      if (
        typeof expectRaw !== "string" || expectRaw.length < 1 || expectRaw.length > 2000 ||
        CONTROL_CHARS.test(expectRaw)
      ) {
        throw new HttpError(400, "invalid_expect_raw", "expect_raw must be 1-2000 printable characters");
      }
      const mods = body.mods ?? "";
      if (typeof mods !== "string" || mods.length > 64 || !/^[A-Za-z0-9_ +:.-]*$/.test(mods)) {
        throw new HttpError(400, "invalid_mods", "mods must match [A-Za-z0-9_ +:.-]{0,64}");
      }
      const key = body.key;
      if (
        typeof key !== "string" || key.length < 1 || key.length > 32 ||
        !/^[A-Za-z0-9_ +:.-]+$/.test(key)
      ) {
        throw new HttpError(400, "invalid_key", "key must match [A-Za-z0-9_ +:.-]{1,32}");
      }
      const dispatcher = body.dispatcher;
      if (
        typeof dispatcher !== "string" || dispatcher.length > 40 ||
        !/^[a-z][a-z0-9_.]*$/.test(dispatcher)
      ) {
        throw new HttpError(400, "invalid_dispatcher", "dispatcher must match ^[a-z][a-z0-9_.]*$");
      }
      const arg = body.arg ?? "";
      if (typeof arg !== "string" || arg.length > 1000 || CONTROL_CHARS.test(arg)) {
        throw new HttpError(400, "invalid_arg", "arg must be at most 1000 printable characters");
      }
      argv = [
        "hyprland", "bind", "set",
        `--line=${line}`,
        `--expect-raw=${expectRaw}`,
        `--mods=${mods}`,
        `--key=${key}`,
        `--dispatcher=${dispatcher}`,
        `--arg=${arg}`,
      ];
      break;
    }
    case "hyprland.windowrule.set": {
      const line = body.line;
      if (typeof line !== "number" || !Number.isInteger(line) || line < 1 || line > 100000) {
        throw new HttpError(400, "invalid_line", "line must be an integer 1..100000");
      }
      const expectRaw = body.expect_raw;
      if (
        typeof expectRaw !== "string" || expectRaw.length < 1 || expectRaw.length > 2000 ||
        CONTROL_CHARS.test(expectRaw)
      ) {
        throw new HttpError(400, "invalid_expect_raw", "expect_raw must be 1-2000 printable characters");
      }
      const patchBody = body.patch;
      if (!isPlainObject(patchBody)) {
        throw new HttpError(400, "invalid_patch", "patch must be an object");
      }
      const patchKeys = Object.keys(patchBody);
      if (patchKeys.length === 0) {
        throw new HttpError(400, "empty_patch", "patch must contain at least one field");
      }
      const allowedPatchKeys = new Set([
        "name", "class", "title", "float", "pin", "center", "size", "opacity",
      ]);
      for (const key of patchKeys) {
        if (!allowedPatchKeys.has(key)) {
          throw new HttpError(400, "invalid_patch_key", `unknown patch field: ${key}`);
        }
      }
      if ("name" in patchBody) {
        if (typeof patchBody.name !== "string" || !/^[a-z0-9-]{1,32}$/.test(patchBody.name)) {
          throw new HttpError(400, "invalid_name", "name must match ^[a-z0-9-]{1,32}$");
        }
      }
      for (const field of ["class", "title"] as const) {
        if (field in patchBody) {
          const value = patchBody[field];
          if (
            typeof value !== "string" || value.length < 1 || value.length > 200 ||
            CONTROL_CHARS.test(value)
          ) {
            throw new HttpError(400, `invalid_${field}`, `${field} must be 1-200 printable characters`);
          }
        }
      }
      for (const field of ["float", "pin", "center"] as const) {
        if (field in patchBody && typeof patchBody[field] !== "boolean") {
          throw new HttpError(400, `invalid_${field}`, `${field} must be a boolean`);
        }
      }
      if ("size" in patchBody && patchBody.size !== null) {
        const size = patchBody.size;
        if (!Array.isArray(size) || size.length !== 2) {
          throw new HttpError(400, "invalid_size", "size must be [w,h] or null");
        }
        const [w, h] = size as unknown[];
        if (
          typeof w !== "number" || typeof h !== "number" ||
          !Number.isInteger(w) || !Number.isInteger(h) ||
          w < 50 || w > 10000 || h < 50 || h > 10000
        ) {
          throw new HttpError(400, "invalid_size", "size w/h must be integers 50..10000");
        }
      }
      if ("opacity" in patchBody && patchBody.opacity !== null) {
        const opacity = patchBody.opacity;
        if (!Array.isArray(opacity) || opacity.length !== 2) {
          throw new HttpError(400, "invalid_opacity", "opacity must be [active,inactive] or null");
        }
        const [active, inactive] = opacity as unknown[];
        if (
          typeof active !== "number" || typeof inactive !== "number" ||
          !Number.isFinite(active) || !Number.isFinite(inactive) ||
          active < 0 || active > 1 || inactive < 0 || inactive > 1
        ) {
          throw new HttpError(400, "invalid_opacity", "opacity active/inactive must be numbers 0..1");
        }
      }
      argv = [
        "hyprland", "windowrule", "set",
        `--line=${line}`,
        `--expect-raw=${expectRaw}`,
        `--patch=${JSON.stringify(patchBody)}`,
      ];
      break;
    }
    case "cleanup.plan":
      argv = ["cleanup", "plan"];
      break;
    case "cleanup.run": {
      if (body.confirm !== true) throw new HttpError(400, "confirm_required");
      const rawIds = body.ids;
      if (rawIds === undefined) {
        argv = ["cleanup", "run", "--yes"];
        break;
      }
      if (!Array.isArray(rawIds) || rawIds.length < 1 || rawIds.length > 20) {
        throw new HttpError(400, "invalid_ids", "ids must be an array of 1..20 cleanup ids");
      }
      const ids: string[] = [];
      for (const rawId of rawIds) {
        if (typeof rawId !== "string" || !/^[a-z][a-z0-9_.]{1,40}$/.test(rawId)) {
          throw new HttpError(400, "invalid_id", "each id must match ^[a-z][a-z0-9_.]{1,40}$");
        }
        ids.push(rawId);
      }
      argv = ["cleanup", "run", "--yes", ...ids.flatMap((id) => ["--id", id])];
      break;
    }
    case "containers.control": {
      // Lifecycle only: pause/unpause/start/stop/restart. Never remove/recreate.
      // "reset" in the UI maps to restart. argv-only, no shell; 60 s timeout.
      const engine = body.engine;
      if (typeof engine !== "string" || !CONTAINER_ENGINES.has(engine)) {
        throw new HttpError(400, "invalid_engine", "engine must be one of docker, podman");
      }
      const container = body.container;
      if (
        typeof container !== "string" ||
        !CONTAINER_IDENT_RE.test(container) ||
        CONTROL_CHARS.test(container)
      ) {
        throw new HttpError(
          400,
          "invalid_container",
          "container must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ or be a 64-hex id"
        );
      }
      const op = body.op;
      if (typeof op !== "string" || !CONTAINER_CONTROL_OPS.has(op)) {
        throw new HttpError(400, "invalid_op", "op must be one of start, stop, restart, pause, unpause");
      }
      argv = ["containers", "control", "--engine", engine, "--container", container, "--op", op];
      break;
    }
    case "bluetooth.repair": {
      // Guided repair for an audio device paired LE-only (no classic bond).
      // User must put the device in pairing mode first; argv-only, no shell; 120 s timeout.
      const addr = body.addr;
      if (typeof addr !== "string" || !/^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$/.test(addr)) {
        throw new HttpError(400, "invalid_addr", "addr must be a Bluetooth MAC (AA:BB:CC:DD:EE:FF)");
      }
      if (body.confirm !== true) throw new HttpError(400, "confirm_required");
      argv = ["network", "bluetooth", "repair", "--addr", addr];
      timeoutMs = 120000;
      break;
    }
    case "network.speedtest":
      // User-triggered download/upload/latency probe (external transfer).
      argv = ["network", "speedtest"];
      timeoutMs = 120000;
      break;
    default:
      throw new HttpError(400, "unknown_action");
  }

  const result = await runArchctl(argv, { timeout: timeoutMs });
  sendJson(res, 200, { ok: Boolean(result.ok), result });
}

async function handleApi(
  req: IncomingMessage,
  res: ServerResponse,
  method: string,
  pathname: string,
  url: URL
): Promise<void> {
  if (pathname === "/api/overview") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const body = await getOverview();
    sendJson(res, 200, body);
    return;
  }

  if (pathname === "/api/services") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const body = await getServices();
    sendJson(res, 200, body);
    return;
  }

  if (pathname === "/api/stream") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    handleStream(req, res);
    return;
  }

  if (pathname === "/api/packages/search") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const q = url.searchParams.get("q");
    if (q === null || q.length === 0 || q.length > 80) {
      throw new HttpError(400, "invalid_query", "q must be 1-80 characters");
    }
    const aur = url.searchParams.get("aur") === "1";
    const argv = ["packages", "search", q];
    if (aur) argv.push("--aur");
    const env = await runArchctl(argv, { timeout: 30000 });
    if (!env.ok) throw failedEnvelope(env, "packages search failed");
    const data = (env.data ?? {}) as any;
    const results = Array.isArray(data.results) ? data.results : [];
    const body: PackagesSearchResponse = {
      query: typeof data.query === "string" ? data.query : q,
      source: data.source === "aur" || data.source === "official" ? data.source : aur ? "aur" : "official",
      count: typeof data.count === "number" ? data.count : results.length,
      results,
      warnings: envWarnings(env),
    };
    if (typeof data.truncated === "boolean") body.truncated = data.truncated;
    sendJson(res, 200, body);
    return;
  }

  if (pathname === "/api/packages/info") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const name = url.searchParams.get("name") ?? "";
    if (!/^[A-Za-z0-9@._+-]{1,80}$/.test(name)) {
      throw new HttpError(400, "invalid_name", "invalid package name");
    }
    const env = await runArchctl(["packages", "info", name], { timeout: 30000 });
    if (!env.ok) throw failedEnvelope(env, "packages info failed");
    const data = (env.data ?? {}) as any;
    sendJson(res, 200, {
      ...data,
      warnings: mergeWarnings(envWarnings(env), data.warnings),
    });
    return;
  }

  if (pathname === "/api/packages/overview") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const specs: Array<[keyof Omit<PackagesOverview, "warnings">, string[], number]> = [
      ["updates", ["updates"], 70000],
      ["orphans", ["packages", "list", "--orphans"], 20000],
      ["foreign", ["packages", "list", "--foreign"], 20000],
      ["recent", ["packages", "list", "--recent", "12"], 20000],
      ["history", ["packages", "history", "--limit", "8"], 20000],
      ["installed", ["packages", "installed"], 15000],
      // audit may hit security.archlinux.org on the first call (12h cache in CLI)
      ["audit", ["packages", "audit"], 25000],
    ];
    const warnings: string[] = [];
    const results = await Promise.all(
      specs.map(async ([key, argv, timeout]) => {
        try {
          const env = await runArchctl(argv, { timeout });
          if (!env.ok) {
            warnings.push(`${key}: ${cliDetail(env)}`);
            return [key, null] as [string, null];
          }
          warnings.push(...envWarnings(env));
          if (env.data === undefined || env.data === null) {
            warnings.push(`${key}: returned no data`);
            return [key, null] as [string, null];
          }
          return [key, env.data] as [string, any];
        } catch (err: any) {
          warnings.push(`${key}: ${err?.message || "failed"}`);
          return [key, null] as [string, null];
        }
      })
    );
    const body: PackagesOverview = {
      updates: null,
      orphans: null,
      foreign: null,
      recent: null,
      history: null,
      installed: null,
      audit: null,
      warnings: mergeWarnings(warnings),
    };
    for (const [key, value] of results) {
      (body as any)[key] = value;
    }
    sendJson(res, 200, body);
    return;
  }

  if (pathname === "/api/packages/graph") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const focus = url.searchParams.get("focus") ?? "";
    if (focus !== "" && !/^[A-Za-z0-9@._+-]{1,80}$/.test(focus)) {
      throw new HttpError(400, "invalid_focus", "focus must be a package name");
    }
    const depthRaw = url.searchParams.get("depth");
    let depth = 1;
    if (depthRaw !== null) {
      if (!/^[0-3]$/.test(depthRaw)) {
        throw new HttpError(400, "invalid_depth", "depth must be an integer 0..3");
      }
      depth = Number(depthRaw);
    }
    const argv = ["packages", "graph"];
    if (focus !== "") argv.push("--focus", focus, "--depth", String(depth));
    const env = await runArchctl(argv, { timeout: 20000 });
    if (!env.ok) throw failedEnvelope(env, "packages graph failed");
    const data = (env.data ?? {}) as any;
    sendJson(res, 200, {
      ...data,
      warnings: mergeWarnings(envWarnings(env), data.warnings),
    });
    return;
  }

  if (pathname === "/api/storage") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const deep = url.searchParams.get("deep") === "1";
    const fresh = url.searchParams.get("fresh") === "1";
    const body = await getStorage(deep, fresh);
    sendJson(res, 200, body);
    return;
  }

  if (pathname === "/api/security") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const env = await runArchctl(["security"], { timeout: 30000 });
    if (!env.ok) throw failedEnvelope(env, "security failed");
    if (!env.data || typeof env.data !== "object") throw new CliError("security returned no data");
    const data = env.data as any;
    sendJson(res, 200, {
      ...data,
      warnings: mergeWarnings(envWarnings(env), data.warnings),
    });
    return;
  }

  if (pathname === "/api/network") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    await handleNetwork(res);
    return;
  }

  if (pathname === "/api/hyprland") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const env = await runArchctl(["hyprland", "summary"], { timeout: 20000 });
    if (!env.ok) throw failedEnvelope(env, "hyprland summary failed");
    const data = (env.data ?? {}) as any;
    sendJson(res, 200, {
      ...data,
      warnings: mergeWarnings(envWarnings(env), data.warnings),
    });
    return;
  }

  if (pathname === "/api/containers") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const env = await runArchctl(["containers"], { timeout: 20000 });
    if (!env.ok) throw failedEnvelope(env, "containers failed");
    const data = (env.data ?? {}) as any;
    sendJson(res, 200, {
      ...data,
      warnings: mergeWarnings(envWarnings(env), data.warnings),
    });
    return;
  }

  if (pathname === "/api/routines") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    await handleRoutines(res);
    return;
  }

  if (pathname === "/api/action") {
    if (method !== "POST") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    await handleAction(req, res);
    return;
  }

  sendJsonError(res, 404, "not_found");
}

// ------------------------------------------------------------------ SSE

let activeStreams = 0;
const activeChildren = new Set<ChildProcess>();
const activeStreamResponses = new Set<ServerResponse>();
const MAX_STREAMS = 4;

function handleStream(req: IncomingMessage, res: ServerResponse): void {
  if (activeStreams >= MAX_STREAMS) {
    sendJsonError(res, 429, "too_many_streams");
    return;
  }
  activeStreams += 1;

  res.writeHead(200, {
    "content-type": "text/event-stream; charset=utf-8",
    "cache-control": "no-store",
    connection: "keep-alive",
    "x-accel-buffering": "no",
  });
  res.flushHeaders();
  activeStreamResponses.add(res);

  const child = spawn(ARCHCTL_BIN, ["watch", "--interval", "1"], {
    cwd: REPO_ROOT,
    env: { ...process.env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  activeChildren.add(child);

  let closed = false;
  let buffer = "";

  const cleanup = () => {
    if (closed) return;
    closed = true;
    activeStreamResponses.delete(res);
    activeChildren.delete(child);
    activeStreams = Math.max(0, activeStreams - 1);
    if (child.exitCode === null && child.signalCode === null) {
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
      const killTimer = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try {
            child.kill("SIGKILL");
          } catch {
            // ignore
          }
        }
      }, 1000);
      killTimer.unref();
    }
  };

  res.on("close", cleanup);
  res.on("error", cleanup);
  req.on("aborted", cleanup);

  const pingTimer = setInterval(() => {
    if (closed || res.writableEnded) return;
    try {
      res.write(": ping\n\n");
    } catch {
      cleanup();
    }
  }, 15000);

  const stopPing = () => clearInterval(pingTimer);
  res.on("close", stopPing);
  res.on("error", stopPing);

  child.stdout?.setEncoding("utf8");
  child.stdout?.on("data", (chunk: string) => {
    if (closed) return;
    buffer += chunk;
    let idx = buffer.indexOf("\n");
    while (idx !== -1) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (line && !closed && !res.writableEnded) {
        try {
          res.write(`event: sample\ndata: ${line}\n\n`);
        } catch {
          cleanup();
          return;
        }
      }
      idx = buffer.indexOf("\n");
    }
  });

  child.stderr?.setEncoding("utf8");
  child.stderr?.on("data", () => {
    // Discard stderr; the CLI is expected to report structured data on stdout.
  });

  child.on("error", (err: Error) => {
    if (!closed && !res.writableEnded) {
      try {
        res.write(
          `event: error\ndata: ${JSON.stringify({
            error: "archctl_failed",
            detail: err?.message || "watch failed to start",
          })}\n\n`
        );
        res.end();
      } catch {
        // ignore
      }
    }
    cleanup();
  });

  child.on("exit", () => {
    if (!closed && !res.writableEnded) {
      const rest = buffer.trim();
      if (rest) {
        try {
          res.write(`event: sample\ndata: ${rest}\n\n`);
        } catch {
          // ignore
        }
      }
      try {
        res.end();
      } catch {
        // ignore
      }
    }
    cleanup();
  });
}

// ------------------------------------------------------------------ Static files

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".wasm": "application/wasm",
};

function mimeFor(filePath: string): string {
  return MIME_TYPES[path.extname(filePath).toLowerCase()] || "application/octet-stream";
}

function resolveWithin(baseDir: string, urlPath: string): string | null {
  const rel = urlPath.replace(/^\/+/, "");
  const resolved = path.resolve(baseDir, rel);
  const prefix = baseDir.endsWith(path.sep) ? baseDir : baseDir + path.sep;
  if (resolved !== baseDir && !resolved.startsWith(prefix)) return null;
  return resolved;
}

function injectToken(html: string): string {
  const meta = `<meta name="arch-c2-token" content="${TOKEN}">`;
  if (/<\/head>/i.test(html)) return html.replace(/<\/head>/i, `${meta}\n</head>`);
  if (/<head[^>]*>/i.test(html)) return html.replace(/<head[^>]*>/i, (m) => `${m}\n${meta}`);
  return `${meta}\n${html}`;
}

function sendText(
  res: ServerResponse,
  status: number,
  text: string,
  method: string,
  cacheControl = "no-store"
): void {
  const body = Buffer.from(text, "utf8");
  res.writeHead(status, {
    "content-type": "text/plain; charset=utf-8",
    "cache-control": cacheControl,
    "content-length": body.length,
  });
  if (method === "HEAD") res.end();
  else res.end(body);
}

async function serveStatic(
  req: IncomingMessage,
  res: ServerResponse,
  method: string,
  pathname: string
): Promise<void> {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    sendText(res, 400, "bad request", method);
    return;
  }
  if (decoded.includes("\0")) {
    sendText(res, 400, "bad request", method);
    return;
  }

  const indexPath = path.join(DIST_DIR, "index.html");
  let indexHtml: string;
  try {
    const st = await stat(indexPath);
    if (!st.isFile()) throw new Error("not a file");
    indexHtml = await readFile(indexPath, "utf8");
  } catch {
    sendText(res, 503, "web not built: cd web && pnpm build", method);
    return;
  }

  const sendIndex = () => {
    const html = injectToken(indexHtml);
    const body = Buffer.from(html, "utf8");
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-length": body.length,
    });
    if (method === "HEAD") res.end();
    else res.end(body);
  };

  if (decoded === "/" || decoded === "") {
    sendIndex();
    return;
  }

  if (decoded.split("/").includes("..")) {
    sendText(res, 404, "not found", method);
    return;
  }

  const candidate = resolveWithin(DIST_DIR, decoded);
  if (candidate === indexPath) {
    sendIndex();
    return;
  }
  if (candidate) {
    try {
      const st = await stat(candidate);
      if (st.isFile()) {
        const data = await readFile(candidate);
        const isAsset = decoded.startsWith("/assets/");
        const headers: Record<string, string | number> = {
          "content-type": mimeFor(candidate),
          "cache-control": isAsset
            ? "public, max-age=31536000, immutable"
            : "no-cache",
          "content-length": data.length,
        };
        res.writeHead(200, headers);
        if (method === "HEAD") res.end();
        else res.end(data);
        return;
      }
    } catch {
      // fall through to 404 / SPA fallback
    }
  }

  if (decoded.startsWith("/assets/")) {
    sendText(res, 404, "not found", method);
    return;
  }

  sendIndex();
}

// ------------------------------------------------------------------ Server

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const method = (req.method || "GET").toUpperCase();
  let url: URL;
  try {
    url = new URL(req.url || "/", `http://127.0.0.1:${PORT}`);
  } catch {
    sendJsonError(res, 400, "bad_request");
    return;
  }

  if (!hostHeaderAllowed(req.headers.host)) {
    sendJsonError(res, 403, "forbidden_host");
    return;
  }
  if (!originAllowed(req.headers.origin)) {
    sendJsonError(res, 403, "forbidden_origin");
    return;
  }

  const pathname = normalizePath(url.pathname);

  if (pathname === "/api/session") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    const session: Session = {
      token: TOKEN,
      version: VERSION,
      hostname: os.hostname(),
      uptime_s: Math.floor(process.uptime()),
    };
    sendJson(res, 200, session);
    return;
  }

  if (pathname === "/api/health") {
    if (method !== "GET") {
      sendJsonError(res, 405, "method_not_allowed");
      return;
    }
    sendJson(res, 200, {
      ok: true,
      version: VERSION,
      uptime_s: Math.floor(process.uptime()),
    });
    return;
  }

  if (pathname === "/api" || pathname.startsWith("/api/")) {
    if (!tokenHeaderValid(req.headers["x-arch-c2-token"])) {
      sendJsonError(res, 401, "unauthorized");
      return;
    }
    await handleApi(req, res, method, pathname, url);
    return;
  }

  if (method !== "GET" && method !== "HEAD") {
    sendText(res, 405, "method not allowed", method);
    return;
  }
  await serveStatic(req, res, method, pathname);
}

function handleRequestError(res: ServerResponse, err: any): void {
  if (res.headersSent) {
    try {
      res.end();
    } catch {
      // ignore
    }
    return;
  }
  if (err instanceof HttpError) {
    sendJsonError(res, err.status, err.code, err.detail);
    return;
  }
  if (err instanceof CliError) {
    sendJsonError(res, err.status, err.code, err.message);
    return;
  }
  console.error(`[arch-c2] internal error: ${err?.message || String(err)}`);
  sendJsonError(res, 500, "internal_error");
}

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch((err) => handleRequestError(res, err));
});

server.on("error", (err: Error) => {
  console.error(`[arch-c2] server error: ${err.message}`);
  process.exit(1);
});

let shuttingDown = false;

function shutdown(signal: string): void {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[arch-c2] ${signal} received, shutting down`);
  for (const child of activeChildren) {
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
  }
  for (const res of activeStreamResponses) {
    try {
      res.end();
    } catch {
      // ignore
    }
  }
  server.close(() => {
    // closed
  });
  if (typeof (server as any).closeAllConnections === "function") {
    try {
      (server as any).closeAllConnections();
    } catch {
      // ignore
    }
  }
  setTimeout(() => {
    for (const child of activeChildren) {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
    process.exit(0);
  }, 300);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("exit", () => {
  for (const child of activeChildren) {
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore
    }
  }
});

async function main(): Promise<void> {
  server.listen(PORT, "127.0.0.1", () => {
    console.log(`[arch-c2] listening on http://127.0.0.1:${PORT} (repo: ${REPO_ROOT})`);
  });
}

main().catch((err) => {
  console.error(`[arch-c2] startup failed: ${err?.message || String(err)}`);
  process.exit(1);
});
