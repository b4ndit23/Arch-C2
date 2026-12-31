---
layout: default
title: Usage
---

# Usage

Open <http://127.0.0.1:8787> once the server is running. The header shows the health score, link state and the route to the data source.

## Keys

| Key | Action |
|---|---|
| `1`–`8` | Jump to a tab |
| `h` / `l` or `←` / `→` | Previous / next tab |
| `r` | Refresh all data, drop server caches and force a new `updates` snapshot |

Keys are ignored while focus is in an input, textarea or select.

## Tabs

### 1. CORE

Host summary, hardware specs, CPU, memory, swap and disk gauges, the live metrics stream (CPU, memory, network rates), failed systemd units, enabled boot units with memory use, audio devices and Bluetooth state. The Bluetooth repair button appears on the Core finding when an audio device is paired LE-only.

### 2. NETWORK

Interfaces with addresses, MAC and MAC policy, default route and VPN state, DNS posture and leak verdict, listening sockets and exposure counts, the connection table with process names and per-socket rates, and the braille world map. The map draws arcs from the host to remote peers using local GeoIP; the EXIT marker is the egress location, resolved through `ipinfo.io` when a WireGuard endpoint is known and local GeoIP otherwise. SPEED TEST runs a download, upload and latency probe against `speed.cloudflare.com` and shows the result inline. The tab also lists Wi-Fi and Bluetooth devices.

### 3. PACKAGES

Update counts, orphans, foreign packages, recent installs and transaction history. Search official repositories or the AUR, open package details, and inspect the installed footprint by size cluster (donut and table). The dependency graph supports focusing on one package with a depth from 0 to 3. The audit section matches installed packages against the Arch Linux Security Tracker feed: vulnerable packages with a fixed version lower than installed, plus informational entries with no fixed version. AUR packages are not covered by the tracker. The audit reuses a cached feed (12 hour TTL); run `bin/archctl packages audit --refresh` to update it immediately.

### 4. HYPRLAND

Monitors, workspaces, active window and client list from the running compositor, plus the parsed `~/.config/hypr/hyprland.lua`: window rules, keybinds, exec-once entries and environment entries. Actions:

- **VERIFY CONFIG** runs `Hyprland --verify-config -c` headless.
- **RELOAD** asks for a second click, then calls `hyprctl reload`.
- **Window rule add** creates a rule for a client address with optional float, pin, center, size and opacity, then verifies and writes the file.
- **Window rule set** edits an existing `hl.window_rule` line after checking its current raw text.
- **Bind set** rewrites a single-line `hl.bind` call with new modifiers, key, dispatcher and argument.

The editors back up the config under `~/.local/state/arch-c2/backups/`, verify a temporary candidate and replace the file atomically. They never reload Hyprland; a reload is a separate, explicit action. Non-editable lines are refused with a reason.

### 5. HYGIENE

Disk usage, cache sizes, journal and `/var/log` scans, and the cleanup plan. QUICK SCAN fetches a fresh storage snapshot. DEEP SCAN walks the home directory for the largest directories and files over 200 MB; it can take a minute or more and runs only when pressed. PLAN CLEANUP builds the cleanup list with byte counts and exact commands. RUN SELECTED applies selected automated items after an inline confirmation. Root items and manual-only items never run from the UI; select them to review, then copy the row's `sudo … archctl cleanup run --yes --id …` command and run it yourself.

### 6. HARDENING

Security self-scan: posture score, firewall, SSH configuration, VPN, failed logins, MAC/LSM state, exposed port count, findings grouped by severity, hardening sysctl checks, sensitive path permissions, shell rc lint, PATH and environment risks, and SUID/SGID inventory. Secret values are never rendered; rc snippets are redacted. The CVE detail lives in the PACKAGES tab and the listening socket view in the NETWORK tab.

### 7. ROUTINES

Routine definitions with RUN NOW, saved reports with a per-report findings view, and the cron table. The cron table reads every Hermes cron store it finds when Hermes is installed: the default `$HERMES_HOME`, host profiles under `$HERMES_HOME/profiles/*` and pod stores (read-only). Host jobs can be paused and resumed with the switch. The server calls `hermes cron pause|resume <id>` with `HERMES_HOME` pointed at the job's store and re-reads the table; it never edits `jobs.json` directly.

### 8. CONTAINERS

Docker and Podman engines, container state, image, ports and creation time. Lifecycle buttons: start, pause, unpause, stop, restart. Stop and restart need a second click. The CLI re-checks that the container exists on the selected engine before running `[docker|podman, op, identifier]` with no shell. There are no remove, recreate, kill or exec controls. "Reset" means restart.

## Common CLI workflows

Run `bin/archctl` from the repo root, or put `bin/` on `PATH`. All commands accept `--json`; non-TTY output is JSON automatically.

```sh
# snapshot and health
bin/archctl status --json | jq .data.health
bin/archctl health --json | jq '.data.findings[] | {severity, id, title, fix}'

# storage and cleanup
bin/archctl storage --deep --json | jq .data.top_dirs
bin/archctl cleanup plan --json | jq '.data.items[] | {id, bytes, safe, requires_root, command}'
bin/archctl cleanup run --yes --id cache.thumbnails

# packages
bin/archctl packages search firefox --json
bin/archctl packages info bash --json
bin/archctl packages installed --json | jq .data.totals
bin/archctl packages audit --refresh --json | jq '.data.counts'

# network and security
bin/archctl network status --json | jq .data.leak
bin/archctl network connections --json
bin/archctl security --json | jq '.data.counts'

# containers
bin/archctl containers --json
bin/archctl containers control --engine podman --container my-app --op restart

# routines
bin/archctl routines list --json
bin/archctl routines run health
bin/archctl routines reports --limit 5 --json
```

Use `bin/archctl guide` for the full command list, and [CLI reference](cli.md) for shapes and fields.

## Routines

`routines/*.json` define the built-in checks:

| Id | Schedule | Command | Keeps |
|---|---|---|---|
| `health` | `0 9 * * *` | `health` | 30 reports |
| `hygiene` | `0 10 * * 0` | `cleanup plan` | 12 reports |
| `security` | `30 10 * * 0` | `security` | 12 reports |

The schedules are cron suggestions for whatever runner you use; ARCH·C2 does not schedule anything itself.

`archctl routines run <id>` runs the command, writes a JSON report to `~/.local/state/arch-c2/reports/<id>/<timestamp>.json`, prunes older reports beyond the `keep` count, and prints a summary. `--quiet` prints nothing on success and one line on stderr on failure.

### Optional: Hermes cron integration

If you use Hermes, the wrappers in `scripts/hermes/arch-c2-{health,hygiene,security}.sh` can be registered as cron jobs. Each wrapper resolves the repo from its own location and runs `bin/archctl routines run <id> --quiet`. Reports land in the same state directory and appear in the ROUTINES tab. The dashboard and CLI do not require Hermes; without it the cron table is simply empty.

## Cleanup safety

The allowlist is closed. `cleanup plan` is read-only and reports only these items:

| Id | What it covers | Root | Automated |
|---|---|---|---|
| `trash.old` | Trash entries older than 30 days | No | Yes |
| `cache.thumbnails` | `~/.cache/thumbnails` | No | Yes |
| `cache.pnpm_store` | pnpm store, via `pnpm store prune` | No | Yes, only with `--id` |
| `cache.hermes` | Hermes cache size | No | No, manual command only |
| `pkg.pacman_cache` | Pacman package cache, via `paccache -rk2` | Yes | Manual `sudo` command |
| `log.journal` | System journal, vacuum to 500 MB | Yes | Manual `sudo` command |
| `log.journal_user` | User journal files | Yes | Manual `sudo` command |
| `pkg.orphans` | Orphaned packages, via `pacman -Rns` | Yes | Manual `sudo` command |

Rules enforced by the CLI:

- `cleanup run --yes` with no `--id` applies only `trash.old` and `cache.thumbnails`.
- With `--id`, non-root automated runners are `trash.old`, `cache.thumbnails` and `cache.pnpm_store`. `cache.hermes` and unknown ids are refused.
- Root items are refused for a normal user with the exact `sudo <repo>/bin/archctl cleanup run --yes --id <id>` command. When archctl itself runs as root, those items execute fixed-argv runners only: `/usr/sbin/paccache -rk2`, `journalctl --vacuum-size=500M` for both journal items, and `/usr/sbin/pacman -Rns --noconfirm` with validated orphan names.
- archctl never spawns `sudo`, never invokes a shell, never follows symlinks and never removes anything outside the allowlisted roots. Freed bytes are measured before and after; a journal vacuum that fails with permission denied (even with exit code 0) or a non-zero exit is reported as skipped, not applied.
