// Display formatters shared by every ARCH-C2 panel.
// All helpers are total: nullish / NaN input renders as an em dash (DASH).

export const DASH = "—";

function isNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

const BYTE_UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"] as const;

/**
 * Bytes with binary units, matching the CLI's `human_bytes`
 * (`0 B`, `1.5 GiB`, `12.3 MiB`). `precision` is the decimals for KiB+.
 */
export function humanBytes(n: number | null | undefined, precision = 1): string {
  if (!isNumber(n)) return DASH;
  const sign = n < 0 ? "-" : "";
  let value = Math.abs(n);
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  if (unit === 0) return `${sign}${Math.round(value)} B`;
  return `${sign}${value.toFixed(Math.max(0, precision))} ${BYTE_UNITS[unit]}`;
}

/** Byte rate (`rx_bps` / `tx_bps` are bytes per second): `humanBytes(n)/s`. */
export function humanRate(bps: number | null | undefined, precision = 1): string {
  if (!isNumber(bps)) return DASH;
  return `${humanBytes(bps, precision)}/s`;
}

/** `42%` — percentage with optional decimals; does not clamp. */
export function pct(n: number | null | undefined, digits = 0): string {
  if (!isNumber(n)) return DASH;
  return `${n.toFixed(Math.max(0, Math.min(6, digits)))}%`;
}

function toDate(input: string | number | Date | null | undefined): Date | null {
  if (input === null || input === undefined || input === "") return null;
  const date = input instanceof Date ? input : new Date(input);
  return Number.isNaN(date.getTime()) ? null : date;
}

const pad2 = (value: number) => String(value).padStart(2, "0");

/**
 * Relative time from an ISO timestamp: `12s ago`, `4m ago`, `2h ago`,
 * `3d ago`, `in 5m` for future stamps, `—` when unparseable.
 */
export function relTime(
  iso: string | number | Date | null | undefined,
  now: number = Date.now(),
): string {
  const date = toDate(iso);
  if (!date) return DASH;
  const delta = (now - date.getTime()) / 1000;
  const future = delta < 0;
  const s = Math.abs(delta);
  let text: string;
  if (s < 60) text = `${Math.floor(s)}s`;
  else if (s < 3600) text = `${Math.floor(s / 60)}m`;
  else if (s < 86400) text = `${Math.floor(s / 3600)}h`;
  else if (s < 86400 * 30) text = `${Math.floor(s / 86400)}d`;
  else if (s < 86400 * 365) text = `${Math.floor(s / (86400 * 30))}mo`;
  else text = `${Math.floor(s / (86400 * 365))}y`;
  return future ? `in ${text}` : `${text} ago`;
}

/**
 * Short local timestamp: `HH:MM` today, `MM-DD HH:MM` earlier this year,
 * `YYYY-MM-DD` for older dates (timezone-safe: uses local clock fields).
 */
export function shortTime(
  iso: string | number | Date | null | undefined,
  now: Date = new Date(),
): string {
  const date = toDate(iso);
  if (!date) return DASH;
  const time = `${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
  const sameYear = date.getFullYear() === now.getFullYear();
  const sameDay =
    sameYear && date.getMonth() === now.getMonth() && date.getDate() === now.getDate();
  if (sameDay) return time;
  const monthDay = `${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;
  if (sameYear) return `${monthDay} ${time}`;
  return `${date.getFullYear()}-${monthDay}`;
}

/**
 * Collapse whitespace and trim to at most `n` columns, ending with `…`
 * when shortened. Nullish input becomes an empty string.
 */
export function clip(value: string | null | undefined, n: number, ellipsis = "…"): string {
  if (value === null || value === undefined) return "";
  const text = String(value).replace(/\s+/g, " ").trim();
  const max = Math.floor(n);
  if (max <= 0) return "";
  if (text.length <= max) return text;
  const room = Math.max(0, max - ellipsis.length);
  return `${text.slice(0, room).trimEnd()}${ellipsis}`;
}

/**
 * Human uptime from seconds: `3d 4h 12m`, `4h 12m`, `12m 5s`, `42s`.
 */
export function uptime(seconds: number | null | undefined): string {
  if (!isNumber(seconds) || seconds < 0) return DASH;
  const total = Math.floor(seconds);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${secs}s`;
  return `${secs}s`;
}
