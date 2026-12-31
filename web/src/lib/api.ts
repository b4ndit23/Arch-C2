// ARCH-C2 HTTP client + React data hooks.
//
// Auth: the server injects <meta name="arch-c2-token"> into dist/index.html.
// In dev (Vite proxy) there is no meta, so the token is fetched once from
// GET /api/session and cached. Every /api request sends x-arch-c2-token.
// A 401 means the server restarted and rotated the token: renew once from
// /api/session and retry before surfacing the error.

import { useCallback, useEffect, useState } from "react";

import { clip } from "@/lib/format";
import type { MetricsSample, Session } from "@/lib/types";

const TOKEN_HEADER = "x-arch-c2-token";
const TOKEN_META = 'meta[name="arch-c2-token"]';
const SESSION_URL = "/api/session";
const STREAM_URL = "/api/stream";
/** Rolling window kept by useStream (~3 minutes at the server's 1 s cadence). */
export const STREAM_WINDOW = 180;

let tokenCache: string | null = null;
let tokenRequest: Promise<string | null> | null = null;

function readMetaToken(): string | null {
  if (typeof document === "undefined") return null;
  const meta = document.querySelector<HTMLMetaElement>(TOKEN_META);
  const value = meta?.content?.trim();
  return value ? value : null;
}

/** Ask the unauthenticated session route for the process token (local only). */
async function fetchSessionToken(signal?: AbortSignal): Promise<string | null> {
  try {
    const res = await fetch(SESSION_URL, {
      cache: "no-store",
      credentials: "same-origin",
      headers: { accept: "application/json" },
      signal,
    });
    if (!res.ok) return null;
    const data = (await res.json()) as Partial<Session> | null;
    const token = typeof data?.token === "string" ? data.token.trim() : "";
    if (!token) return null;
    tokenCache = token;
    return token;
  } catch {
    return null;
  }
}

/** Cached token: meta tag first, else /api/session (deduped across callers). */
async function getToken(): Promise<string | null> {
  if (tokenCache) return tokenCache;
  const meta = readMetaToken();
  if (meta) {
    tokenCache = meta;
    return meta;
  }
  if (!tokenRequest) {
    tokenRequest = fetchSessionToken().finally(() => {
      tokenRequest = null;
    });
  }
  return tokenRequest;
}

/** Drop the cached token and fetch the server's current one. */
async function renewToken(): Promise<string | null> {
  tokenCache = null;
  return fetchSessionToken();
}

function describeHttpError(status: number, statusText: string, body: unknown, raw: string): string {
  if (body && typeof body === "object") {
    const { error, detail } = body as { error?: unknown; detail?: unknown };
    const parts: string[] = [];
    if (typeof error === "string" && error) parts.push(error);
    if (typeof detail === "string" && detail) parts.push(detail);
    if (parts.length > 0) return parts.join(": ");
  }
  const text = clip(raw, 160);
  if (text) return `HTTP ${status}: ${text}`;
  return `HTTP ${status}${statusText ? ` ${statusText}` : ""}`;
}

interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  signal?: AbortSignal;
}

function send(
  path: string,
  method: "GET" | "POST",
  body: unknown,
  token: string | null,
  signal?: AbortSignal,
): Promise<Response> {
  const headers: Record<string, string> = { accept: "application/json" };
  if (token) headers[TOKEN_HEADER] = token;
  let payload: string | undefined;
  if (body !== undefined) {
    headers["content-type"] = "application/json";
    payload = JSON.stringify(body);
  }
  return fetch(path, {
    method,
    headers,
    body: payload,
    cache: "no-store",
    credentials: "same-origin",
    signal,
  });
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, signal } = options;
  const token = await getToken();
  let res = await send(path, method, body, token, signal);

  if (res.status === 401) {
    // Token rotates when the server restarts: renew once and retry.
    const fresh = await renewToken();
    if (fresh && fresh !== token) {
      res = await send(path, method, body, fresh, signal);
    }
  }

  const raw = await res.text();
  let parsed: unknown = null;
  if (raw.length > 0) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = null;
    }
  }
  if (!res.ok) {
    throw new Error(describeHttpError(res.status, res.statusText, parsed, raw));
  }
  return parsed as T;
}

/** GET a JSON route; throws Error with the server's error/detail text. */
export function apiGet<T>(path: string): Promise<T> {
  return request<T>(path);
}

/** POST a JSON body; throws Error with the server's error/detail text. */
export function apiPost<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, { method: "POST", body });
}

export interface UseApiOptions {
  /** Poll interval in ms. Omit (or 0) for a one-shot fetch. Paused while the tab is hidden. */
  refreshMs?: number;
}

export interface UseApiResult<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  refresh: () => void;
}

/**
 * Fetch + poll a JSON API route. Never throws in render: failures land in
 * `error` and the last good `data` is kept. Polling ticks are skipped while
 * the document is hidden, resume on visibility, and a failed tick simply
 * retries on the next interval. `refresh()` forces an immediate refetch.
 */
export function useApi<T>(path: string | null, opts?: UseApiOptions): UseApiResult<T> {
  const refreshMs = opts?.refreshMs;
  const [data, setData] = useState<T | null>(null);
  const [dataPath, setDataPath] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(path !== null);
  const [error, setError] = useState<{ path: string; message: string } | null>(null);
  const [tick, setTick] = useState(0);

  const refresh = useCallback(() => setTick((value) => value + 1), []);

  useEffect(() => {
    if (path === null) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    let disposed = false;
    let inFlight = false;

    const load = async () => {
      if (disposed || inFlight) return;
      inFlight = true;
      setLoading(true);
      try {
        const next = await request<T>(path, { signal: controller.signal });
        if (disposed) return;
        setData(next);
        setDataPath(path);
        setError(null);
      } catch (err) {
        if (disposed || controller.signal.aborted) return;
        setError({ message: err instanceof Error ? err.message : String(err), path });
      } finally {
        inFlight = false;
        if (!disposed) setLoading(false);
      }
    };

    void load();

    let timer: number | undefined;
    const onVisibility = () => {
      if (document.visibilityState === "visible") void load();
    };
    if (refreshMs !== undefined && refreshMs > 0) {
      timer = window.setInterval(() => {
        if (document.visibilityState === "hidden") return;
        void load();
      }, refreshMs);
      document.addEventListener("visibilitychange", onVisibility);
    }

    return () => {
      disposed = true;
      controller.abort();
      if (timer !== undefined) window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [path, refreshMs, tick]);

  const currentData = path !== null && dataPath === path ? data : null;
  const currentError = path !== null && error?.path === path ? error.message : null;
  const pending = path !== null && dataPath !== path && currentError === null;
  const isPathLoading = path !== null && (loading || pending);

  return { data: currentData, error: currentError, loading: isPathLoading, refresh };
}

export interface UseStreamResult {
  connected: boolean;
  /** Latest metrics sample from the SSE stream. */
  sample: MetricsSample | null;
  /** Rolling window of the last STREAM_WINDOW samples, oldest first. */
  samples: MetricsSample[];
}

/** Parse one SSE event block (`event:` / `data:` lines, `:` comments). */
function parseSampleBlock(block: string): MetricsSample | null {
  let event = "message";
  const data: string[] = [];
  for (const line of block.split(/\r?\n/)) {
    if (line.length === 0 || line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") event = value;
    else if (field === "data") data.push(value);
  }
  if (event !== "sample" || data.length === 0) return null;
  try {
    const parsed = JSON.parse(data.join("\n")) as MetricsSample | null;
    if (!parsed || typeof parsed !== "object" || typeof parsed.ts !== "string") return null;
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Live metrics over GET /api/stream. EventSource cannot send headers, so
 * this uses fetch() + ReadableStream with the token header, parses SSE
 * frames by hand, and reconnects with backoff when the stream drops.
 */
export function useStream(): UseStreamResult {
  const [connected, setConnected] = useState(false);
  const [sample, setSample] = useState<MetricsSample | null>(null);
  const [samples, setSamples] = useState<MetricsSample[]>([]);

  useEffect(() => {
    let disposed = false;
    let controller: AbortController | null = null;
    let retryTimer: number | undefined;
    let attempt = 0;

    const scheduleReconnect = () => {
      if (disposed) return;
      setConnected(false);
      const delay = Math.min(10_000, 800 * 2 ** attempt);
      attempt = Math.min(attempt + 1, 4);
      window.clearTimeout(retryTimer);
      retryTimer = window.setTimeout(() => {
        void connect();
      }, delay);
    };

    const handleBlock = (block: string) => {
      const next = parseSampleBlock(block);
      if (!next) return;
      setSample(next);
      setSamples((prev) => [...prev.slice(-(STREAM_WINDOW - 1)), next]);
    };

    const openStream = (token: string | null, signal: AbortSignal) =>
      fetch(STREAM_URL, {
        method: "GET",
        cache: "no-store",
        credentials: "same-origin",
        headers: {
          accept: "text/event-stream",
          ...(token ? { [TOKEN_HEADER]: token } : {}),
        },
        signal,
      });

    const connect = async (): Promise<void> => {
      if (disposed) return;
      controller?.abort();
      const own = new AbortController();
      controller = own;
      try {
        const token = await getToken();
        if (disposed || own.signal.aborted) return;
        let res = await openStream(token, own.signal);
        if (res.status === 401) {
          const fresh = await renewToken();
          if (disposed || own.signal.aborted) return;
          if (fresh) res = await openStream(fresh, own.signal);
        }
        if (!res.ok) throw new Error(`stream HTTP ${res.status}`);
        if (!res.body) throw new Error("stream body unavailable");

        attempt = 0;
        setConnected(true);
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) break;
          if (disposed) {
            void reader.cancel().catch(() => undefined);
            return;
          }
          buffer += decoder.decode(chunk.value, { stream: true });
          const separator = /\r?\n\r?\n/;
          for (;;) {
            const match = separator.exec(buffer);
            if (!match || match.index === undefined) break;
            const block = buffer.slice(0, match.index);
            buffer = buffer.slice(match.index + match[0].length);
            handleBlock(block);
          }
        }
        if (!disposed) scheduleReconnect();
      } catch {
        if (disposed || own.signal.aborted) return;
        scheduleReconnect();
      }
    };

    void connect();

    return () => {
      disposed = true;
      controller?.abort();
      window.clearTimeout(retryTimer);
    };
  }, []);

  return { connected, sample, samples };
}
