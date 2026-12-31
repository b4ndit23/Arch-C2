# Architecture

ARCH·C2 has three layers and one contract. The CLI collects data and returns JSON. The server exposes that JSON over loopback. The dashboard renders it without computing system facts of its own.

```text
bin/archctl ──► server/index.ts ──► web/ (React 19 + Tailwind 4)
Python stdlib    Node 26 TS           8 tabs, braille map
JSON envelope    127.0.0.1:8787       SSE live metrics
```

## Layers

1. **CLI (`bin/archctl`)**: Python 3 with the standard library only, so it runs on a fresh Arch install with no pip packages. Handlers live in `lib/archc2/commands/`: `system`, `packages`, `storage`, `cleanup`, `network`, `security`, `hyprland`, `containers`, `routines`, `overview`. Every command returns the same envelope: `ok`, `command`, `version`, `generated_at`, `duration_ms`, `data`, `findings[]`, `warnings[]`, `error`. See [CLI reference](cli.md).
2. **Server (`server/index.ts`)**: Node 26 running TypeScript directly, bound to `127.0.0.1:8787`. It calls `bin/archctl --json` with `execFile` (never a shell string), adds GeoIP to network connections, streams `archctl watch` over SSE, serves `web/dist`, and exposes the allowlisted `POST /api/action`. Host and Origin guards plus a per-process token protect every API call. See [HTTP API](api.md).
3. **Dashboard (`web/`)**: Vite 7, React 19, Tailwind 4. The dithercn components are vendored as source under `web/src/components/dithercn` and `web/src/lib/dither`, with no CDN. It includes a halftone background, gauges and charts, a canvas braille world map, and eight tabs: CORE, NETWORK, PACKAGES, HYPRLAND, HYGIENE, HARDENING, ROUTINES, CONTAINERS. The server serves the built `web/dist`.

## Data flow

- `GET /api/overview` runs `archctl status` and `archctl health` in parallel (3 second server cache).
- The Core tab opens `GET /api/stream`, which spawns `archctl watch --interval 1` and forwards each NDJSON sample as an SSE event.
- Each other tab calls its own route. Routes either pass CLI data through or add narrowly scoped enrichment: GeoIP for `/api/network`, token injection for `index.html`.
- Actions post to `/api/action`. The server validates the shape, maps the action to an argv array, runs it with a timeout, and returns the CLI envelope.

## Invariants

- **The UI never computes system facts.** The server never invents numbers. Every displayed value comes from an `archctl` JSON field. The browser only filters, sorts and draws.
- **Add a probe by adding an archctl command**, then a route, then a panel. Do not duplicate probing logic in TypeScript or in the browser.
- **Writes are allowlisted.** The CLI writes state only under `~/.local/state/arch-c2/`, except allowlisted cleanup runners, guarded Hyprland config edits, container lifecycle commands, the guided Bluetooth repair and optional Hermes cron pause/resume. The server never runs a shell and never invokes `sudo`.
- **Hyprland edits are guarded.** A backup is taken first, a temporary candidate must pass `Hyprland --verify-config -c`, then the file is replaced atomically. Edits never reload the compositor; a reload is a separate confirmed action.
- **Cleanup is bounded.** Only the fixed allowlist exists in code: `trash.old`, `cache.thumbnails`, `cache.pnpm_store`, `cache.hermes`, `pkg.pacman_cache`, `log.journal`, `log.journal_user`, `pkg.orphans`. `cache.hermes` is report-only. Root items run only when archctl itself runs as root, with fixed argv. Symlinks are never followed.
- **Secrets stay out of output.** Environment values, WireGuard configs, tokens and key material are excluded or passed through `core.redact()`. File contents of sensitive paths are stat-ed, not read. The API token is generated per process and never logged.
- **Monitoring works without Hermes.** Routines are plain JSON definitions executed by `archctl routines run`. If Hermes is installed, the ROUTINES tab also lists Hermes cron jobs and can pause or resume host jobs through the `hermes cron` CLI. Pod cron stores are read-only.

## State and caches

`$ARCH_C2_STATE` defaults to `$XDG_STATE_HOME/arch-c2` or `~/.local/state/arch-c2`:

| Path | Contents |
|---|---|
| `cache/` | Update cache (600 s CLI), audit feed cache (12 h), connection rate snapshot, storage deep cache (900 s CLI) |
| `reports/<routine>/` | Routine reports as JSON, pruned to each routine's `keep` count |
| `backups/` | `hyprland.lua.<UTC>.bak` copies made by the guarded editors (directory 0700) |

Server-side response caches live in memory only: overview 3 s, quick storage 60 s, deep storage 300 s, services 45 s. The `refresh` action drops these and forces a fresh `archctl updates --refresh`.

## Extension points

- **New CLI command**: add a handler in `lib/archc2/commands/<module>.py`, register it with `@core.command("name", help="...")`, return `{data, findings, warnings, text}`, and add tests.
- **New API route**: add a `GET` handler in `server/index.ts` that calls `runArchctl([...])` and returns the data with warnings merged, or passthrough.
- **New action**: add a `case` in `handleAction` with strict input validation and a fixed argv array. Add an `http` error code for invalid input; the CLI remains the authority for refusals.
- **New panel**: add a component under `web/src/panels/`, a tab entry in `web/src/App.tsx`, and API helpers in `web/src/lib/api.ts`. Keep system logic on the CLI side.

## Repository layout

| Path | Role |
|---|---|
| `bin/archctl` | CLI launcher |
| `lib/archc2/core.py`, `lib/archc2/cli.py` | Command registry, envelope, subprocess runner, redaction, cache helpers |
| `lib/archc2/commands/*.py` | Probe and action modules |
| `server/index.ts` | HTTP API, SSE, GeoIP, static files, action endpoint, cron integration |
| `web/` | Dashboard source, built to `web/dist` |
| `routines/*.json` | Routine definitions |
| `scripts/hermes/*.sh` | Optional cron wrappers for the built-in routines |
| `scripts/systemd/arch-c2.service` | Sample user unit |
| `tests/` | CLI unit tests and server smoke test |
| `docs/` | This documentation |
| `mkdocs.yml` | Documentation site, published to the `gh-pages` branch with `mkdocs gh-deploy` |
