---
layout: default
title: HTTP API
---

# HTTP API

The server is `server/index.ts`: Node 26 native TypeScript, ESM, no framework. It listens on `127.0.0.1:8787` by default and uses `ARCH_C2_PORT` when set. It adds no CORS headers. Most routes are thin wrappers around `bin/archctl --json <argv>`; field names are defined in the [CLI reference](cli.md).

## Auth and origin guards

- **Host allowlist**: every request must use a `Host` header whose hostname is `127.0.0.1`, `localhost`, `::1` or the machine's hostname (`os.hostname()`, lowercased). The port is ignored and IPv6 brackets are handled. Anything else gets `403 {"error": "forbidden_host"}`.
- **Origin**: when an `Origin` header is present (browsers send it on POST), it must be `http://<allowed-host>:<port>` using an allowed host and the server's own port. Otherwise `403`.
- **Token**: a random 32-byte hex value generated per server process. It is injected into `web/dist/index.html` as `<meta name="arch-c2-token" content="...">` and returned by `GET /api/session`.
- Every `/api/*` route except `/api/session` and `/api/health` requires the header `x-arch-c2-token` equal to the process token (constant-time comparison). Otherwise `401 {"error": "unauthorized"}`. Tokens in query strings are not accepted and never logged.
- API responses use `cache-control: no-store`. Errors are `{error: string, detail?: string}`.
- Methods other than the documented one return `405 {"error": "method_not_allowed"}`.

## Routes

### `GET /api/session`

No token. Returns:

```json
{"token": "…", "version": "0.1.0", "hostname": "workstation", "uptime_s": 12345}
```

### `GET /api/health`

No token. Returns `{"ok": true, "version": "0.1.0", "uptime_s": 123}`.

### `GET /api/overview`

Runs `bin/archctl --json status` and `bin/archctl --json health` in parallel, cached for 3 seconds. `health` is the machine health score; security findings come from `/api/security`, which has its own score. Response:

```json
{
  "status": {"host": {}, "load": {}, "cpu": {}, "health": {}},
  "health": {"score": 92, "counts": {"crit": 0, "warn": 2, "info": 4, "ok": 3}, "findings": []},
  "generated_at": "2026-01-01T09:30:00+00:00"
}
```

A CLI envelope with `ok: false` becomes `502 {"error": "archctl_failed", "detail": "…"}`. The `status` and `health` shapes are in the [CLI reference](cli.md#archctl-status).

### `GET /api/services`

Runs `bin/archctl --json services` with a 20 second CLI timeout, cached for 45 seconds with in-flight deduplication. Returns `{failed, timers, boot: {units, count, total_memory_bytes}, warnings?}` directly. It is separate from `/api/overview` so the Core status poll is not delayed by systemd queries.

### `GET /api/stream` (SSE)

Spawns `bin/archctl watch --interval 1` and forwards each stdout line as:

```text
event: sample
data: {"ts":"2026-01-01T09:30:00+00:00","cpu":{...}}

```

A `: ping` comment is sent every 15 seconds. The child is killed when the client disconnects. There is one child per client, capped at four concurrent streams. Browser clients must use `fetch()` with a `ReadableStream` so they can send the token header; `EventSource` cannot send custom headers.

### `GET /api/packages/search?q=<query>&aur=0|1`

`q` is required, at most 80 characters (else `400`). `aur=1` passes `--aur`. Returns the CLI `packages search` data plus `warnings`.

### `GET /api/packages/info?name=<pkg>`

`name` must match `^[A-Za-z0-9@._+-]{1,80}$` (else `400`). Returns `packages info` data plus `warnings`.

### `GET /api/packages/overview`

Runs in parallel:

| Key | CLI call | Timeout |
|---|---|---|
| `updates` | `updates` (cache only, never `--refresh`) | 70 s |
| `orphans` | `packages list --orphans` | 20 s |
| `foreign` | `packages list --foreign` | 20 s |
| `recent` | `packages list --recent 12` | 20 s |
| `history` | `packages history --limit 8` | 20 s |
| `installed` | `packages installed` | 15 s |
| `audit` | `packages audit` | 25 s |

The first uncached audit call contacts `security.archlinux.org` from the CLI, then uses a 12 hour cache. Response:

```json
{
  "updates": {},
  "orphans": {},
  "foreign": {},
  "recent": {},
  "history": {},
  "installed": {"totals": {}, "clusters": [], "installed": []},
  "audit": {
    "available": true,
    "feed": {"source": "cache"},
    "counts": {},
    "vulnerable": [],
    "unfixed": [],
    "links": {}
  },
  "warnings": []
}
```

If one part fails, its value is `null` and a warning is added. `audit` also fails softly offline: `available: false`, `feed.source: "unavailable"`, empty lists and a warning when there is no cache; `feed.source: "stale-cache"` with a warning when an expired cache is served. Only official repository packages are covered, not AUR or foreign packages. The installed shape and audit fields are documented in the [CLI reference](cli.md).

### `GET /api/packages/graph?focus=<pkg>&depth=0..3`

Calls `bin/archctl --json packages graph` with a 20 second timeout. `focus` is optional and must match `^[A-Za-z0-9@._+-]{1,80}$` (else `400 invalid_focus`). `depth` is optional, an integer from 0 to 3, default 1 (else `400 invalid_depth`). With `focus`, the CLI receives `--focus <pkg> --depth N`. Returns the graph data plus `warnings`.

### `GET /api/storage[?deep=1][&fresh=1]`

Quick scan by default: `archctl storage`, 20 second CLI timeout, 60 second server cache. `deep=1` runs `archctl storage --deep` with a 150 second timeout and 300 second cache. Quick and deep have separate caches and in-flight slots, so a deep scan never blocks the quick view and polling never starts a deep scan. `fresh=1` skips the response cache for that request (the QUICK SCAN button). Returns storage data plus `warnings`, including `journals` and `journals.suggestions`. The server never executes the suggested commands.

### `GET /api/security`

Runs `bin/archctl --json security` and returns the data unchanged plus top-level `warnings`. No server-side logic and no extra network. Fields are in the [CLI reference](cli.md#archctl-security-alias-opsec).

### `GET /api/network`

Runs `network status` and `network connections` in parallel. Each connection row gets a `geo` object when its `remote_addr` is a public IP, resolved with local GeoIP (`geoip-lite`, cached per IP). The server builds `peers` from connections with geo, grouped by city and country (falling back to country), excluding loopback, private and unresolved addresses:

```json
{
  "status": {"vpn": {"active": true}, "leak": {"verdict": "ok"}},
  "connections": {"connections": [], "counts": {}},
  "peers": [
    {"key": "geo:example,xx", "label": "EXAMPLE, XX", "lat": 0.0, "lon": 0.0, "count": 3, "kind": "out", "ports": ["443/tcp"]}
  ],
  "exit": {"lat": 0.0, "lon": 0.0, "label": "Example City"},
  "unmapped_count": 4,
  "warnings": []
}
```

`peers[].kind` is `out` if any grouped connection is outbound, otherwise `in`. `ports` holds up to four `port/proto` strings sorted by frequency. `exit` is the egress location: when `status.vpn.endpoint_ip` is present, the server requests `https://ipinfo.io/json` with a 3.5 second timeout and uses its `loc` and `city || region || country`; that answer is cached for 60 seconds per endpoint IP. If the request fails, it falls back to local GeoIP on the endpoint IP. `exit` is `null` when there is no WireGuard endpoint or no lookup succeeds. It is never queried when the VPN is off.

### `GET /api/hyprland`

Returns `archctl hyprland summary` data plus warnings, including `clients[]` with `has_rule` and `rule_lines`, and `config.windowrules[]` and `config.binds[]` with `editable` and `editable_reason`. The UI does no rule matching itself.

### `GET /api/containers`

Returns `archctl containers` data plus warnings.

### `GET /api/routines`

Returns:

```json
{
  "routines": [],
  "reports": [],
  "cron": {
    "jobs": [
      {
        "id": "…", "name": "arch-c2-health", "schedule": "0 9 * * *",
        "script": "arch-c2-health.sh", "no_agent": true, "enabled": true,
        "last_run": null, "next_run": null, "state": "active",
        "profile": "default", "togglable": true
      }
    ],
    "available": true,
    "source": "hermes-cron",
    "warnings": []
  },
  "warnings": []
}
```

`routines` comes from `archctl routines list`; `reports` from `archctl routines reports --limit 12`. `cron.jobs` reads every Hermes cron store it finds:

- `$HERMES_HOME/cron/jobs.json` (default `~/.hermes`), labelled `profile: "default"`.
- Host profiles under `$HERMES_HOME/profiles/*/cron/jobs.json`, labelled `profile: "<name>"`.
- Pod stores, labelled `profile: "pod:<name>"`. The pods directory is `ARCH_C2_PODS_DIR` when set, else `$HERMES_ROOT/pods`, else a sibling `pods` directory when `HERMES_HOME` (after resolving symlinks) is named `host`.

Every job has `profile` and `togglable`. Pod stores are read-only (`togglable: false`). Profiles and pods without a cron store are skipped silently. A missing, unreadable or invalid default store adds a warning; `available` is false only when no store could be read. Unknown formats do not crash the handler.

### `POST /api/action`

Body is JSON `{action, ...args}` and the token header is required. Unknown actions return `400 {"error": "unknown_action"}`. The allowlist:

- `{"action": "routine.run", "id": "health"}` runs `routines run <id>`. The id must match `^[a-z0-9-]{1,32}$` and exist in `routines/*.json`.
- `{"action": "hyprland.verify"}` runs `hyprland verify`.
- `{"action": "hyprland.reload", "confirm": true}` runs `hyprland reload`; `confirm` must be `true` (`400 confirm_required` otherwise).
- `{"action": "hyprland.windowrule.add", "address": "0x…", "float": true, "pin": true, "center": true, "size": {"w": 950, "h": 700}, "opacity": {"active": 0.9, "inactive": 0.6}, "name": "app-2"}` runs `hyprland windowrule add` with argv flags. Validation: `address` matches `^0x[0-9a-fA-F]{1,32}$`; `float`, `pin`, `center` are booleans; `size.w` and `size.h` are integers 50–10000; opacity values are 0–1; `name` matches `^[a-z0-9-]{1,32}$`; at least one property is required. The CLI looks up class and title from the compositor, so no regex, path or class comes from the client.
- `{"action": "hyprland.bind.set", "line": 123, "expect_raw": "hl.bind(…)", "mods": "SUPER", "key": "K", "dispatcher": "window.kill", "arg": ""}` runs `hyprland bind set --line=… --expect-raw=… --mods=… --key=… --dispatcher=… --arg=…`. Validation: `line` integer 1–100000; `expect_raw` 1–2000 printable characters with no control characters; `mods` matches `^[A-Za-z0-9_ +:.-]{0,64}$`; `key` matches `^[A-Za-z0-9_ +:.-]{1,32}$`; `dispatcher` matches `^[a-z][a-z0-9_.]{0,39}$`; `arg` is at most 1000 printable characters with no control characters. The `--flag=value` form keeps dash-leading values as one argv item.
- `{"action": "hyprland.windowrule.set", "line": 123, "expect_raw": "hl.window_rule({…})", "patch": {"name": "app-2", "class": "^App$", "float": true, "pin": null, "center": true, "size": [950, 700], "opacity": [0.9, 0.6]}}` runs `hyprland windowrule set --line=… --expect-raw=… --patch=<json>`. Validation: `line` integer 1–100000; `expect_raw` 1–2000 printable characters; `patch` is a plain object with at least one allowed key (`name`, `class`, `title`, `float`, `pin`, `center`, `size`, `opacity`); `name` matches `^[a-z0-9-]{1,32}$`; `class` and `title` are 1–200 printable characters; `float`, `pin`, `center` are booleans; `size` is `[w, h]` integers 50–10000 or `null`; `opacity` is `[active, inactive]` numbers 0–1 or `null`. The CLI refuses non-editable or stale rules and never reloads Hyprland.
- `{"action": "cleanup.plan"}` runs `cleanup plan`.
- `{"action": "cleanup.run", "confirm": true, "ids": ["cache.pnpm_store"]}` runs `cleanup run --yes` with optional `--id` arguments. `confirm` must be `true`. `ids` is optional, an array of 1–20 strings matching `^[a-z][a-z0-9_.]{1,40}$` (`400 invalid_ids` or `invalid_id`). With no ids, only the safe defaults run. The CLI stays authoritative: as a non-root user, root items, `cache.hermes` and unknown ids return rows in `result.data.results[]` with `status: "refused"`, an error and a copyable root command. The server never invokes sudo. The UI requires an inline confirmation and posts `cleanup.plan` plus refetches `/api/storage` after a run.
- `{"action": "containers.control", "engine": "podman", "container": "app", "op": "pause"}` runs `containers control --engine podman --container app --op pause`. Validation before any CLI call (`400`): engine in `docker|podman` (`invalid_engine`), container matching `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` or a 64-character hex id (`invalid_container`), op in `start|stop|restart|pause|unpause` (`invalid_op`). Server timeout 60 seconds. The CLI re-reads the engine's container list and refuses a container not present there. Success is `ok && result.ok && result.data.ok === true`. Refusals and non-zero engine exits return HTTP 200 with `result.data.ok: false`, an error, exit code and redacted stderr. Stop and restart need a second click in the UI, and the list is refetched afterward.
- `{"action": "bluetooth.repair", "addr": "AA:BB:CC:DD:EE:FF", "confirm": true}` runs `network bluetooth repair --addr …`. Validation: `addr` matches `^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$` (`invalid_addr`) and `confirm === true` (`confirm_required`). Server timeout 120 seconds. The CLI re-reads `bluetoothctl info` and refuses unless the device is paired audio without a classic bond. The device must be in pairing mode; the old bond is removed first. The Core panel puts the button on the `bluetooth.audio_bearer` finding, arms an inline confirmation for 30 seconds, then refetches `/api/overview`.
- `{"action": "cron.toggle", "id": "<job id>", "paused": true}` runs `hermes cron pause|resume <id>`. `id` must match `^[A-Za-z0-9_-]{1,80}$` and be present among discovered Hermes cron records in any home; `paused` is a boolean. If the job is already in the requested state, it returns HTTP 200 with `data.changed: false` and spawns nothing. Unknown ids return `400 unknown_cron_job`. Pod jobs return `400 cron_job_read_only` before spawning. A concurrent toggle of the same id returns `409 cron_toggle_busy`. A missing or non-executable Hermes binary returns `502 hermes_unavailable`. The binary resolves from `HERMES_BIN` (absolute path, must exist and be executable), then `hermes` on `PATH`, then `~/.local/bin/hermes` and `<HERMES_HOME>/hermes-agent/.hermes/bin/hermes`. The child environment points `HERMES_HOME` at the job's own store. The server builds its own envelope; failed spawns or exits return HTTP 200 with `ok: false`, an error of type `hermes_cron_failed`, `hermes_timeout` or `hermes_spawn_failed`, and `data.changed: false`. The server never edits `jobs.json`.
- `{"action": "network.speedtest"}` runs `network speedtest` with a 120 second timeout. Metrics are `null` with warnings on network failure, still HTTP 200.
- `{"action": "refresh"}` takes no arguments. It drops the server response caches (`overview`, quick and deep storage, `services`), then runs `updates --refresh` with a 90 second timeout. Returns `{ok, result}`. The UI's `r` key awaits this, then refreshes `/api/overview`.

Normal response: `{ok: <cliEnvelope.ok>, result: <cliEnvelope>}`, with a 60 second default timeout (120 for `bluetooth.repair` and `network.speedtest`, 90 for `refresh`). Every CLI call uses `execFile` with an argv array, never a shell string. For the Hyprland editors and `containers.control`, the CLI can refuse with envelope `ok: true` and `result.data.ok: false`; clients must treat success as `ok && result.ok && result.data.ok`. Neither Hyprland editor reloads the compositor; `windowrule.add` applies requested properties to the target window live via `hyprctl dispatch` and reports per-property `applied.*.live`.

## Static files

The server serves `web/dist`. Any non-`/api` path falls back to `index.html` with the token meta tag injected. `/assets/*` is served with correct MIME types and immutable caching; missing files return 404. If `web/dist/index.html` does not exist, every page request returns `503` with `web not built: cd web && pnpm build`.

## CLI mapping

The server runs `<repo>/bin/archctl --json <argv>` with `execFile` (no shell), parses the JSON envelope, and passes through CLI `warnings`. CLI field names are authoritative; TypeScript shapes live in `web/src/lib/types.ts`.
