---
layout: default
title: Security
---

# Security

ARCH·C2 is a single-user tool that runs on the same machine as the person using it. The threat model is narrow: the dashboard and CLI must not become a privilege-escalation or secret-leak surface, and the self-scan checks must report facts honestly without requiring root.

## Controls

| Surface | Control |
|---|---|
| Network | The server binds `127.0.0.1:8787` only (`ARCH_C2_PORT` can change the port). No `0.0.0.0`, no IPv6 listen, no TLS (plain HTTP on loopback). No CORS headers. `Host` must be `127.0.0.1`, `localhost`, `::1` or the machine's hostname, which guards against DNS rebinding. An `Origin` header, when present, must be `http://<allowed-host>:<port>` on the same port. |
| Auth | A per-process 256-bit random token delivered to the page as `<meta name="arch-c2-token">` and required as `x-arch-c2-token` on every `/api/*` route except `/api/session` and `/api/health`. It is never accepted in the query string and never logged. SSE uses `fetch()` with a `ReadableStream` so the token stays in a header. |
| Actions | `POST /api/action` allows only a fixed set: `routine.run`, `hyprland.verify`, `hyprland.reload`, `hyprland.windowrule.add`, `hyprland.windowrule.set`, `hyprland.bind.set`, `cleanup.plan`, `cleanup.run`, `containers.control`, `bluetooth.repair`, `cron.toggle`, `network.speedtest` and `refresh`. Destructive actions require `confirm: true`. Routine ids must exist in `routines/*.json`. Hyprland editor actions accept an address (`^0x[0-9a-fA-F]+$`), booleans, bounded numbers, safe names and validated bind or patch strings, never paths or regexes from the client to match windows. `containers.control` accepts only engine `docker` or `podman`, a container name or 64-hex id, and op `start`, `stop`, `restart`, `pause` or `unpause`; anything else is rejected with 400 before archctl runs. `cron.toggle` accepts only a job id matching `^[A-Za-z0-9_-]{1,80}$` that exists in a discovered Hermes cron store, plus a boolean `paused`; pod jobs return `400 cron_job_read_only`. `bluetooth.repair` accepts only a MAC address matching `^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$` and `confirm: true`. All CLI calls use `execFile` argv arrays, never shell strings, with a 60 second default timeout (20 seconds for `hermes cron`, 120 for `bluetooth.repair` and `network.speedtest`, 90 for `refresh`). |
| Containers | `containers` is read-only. `containers control` is lifecycle-only. The CLI re-validates engine, container and op, re-reads that engine's `ps -a` list, and refuses a container absent from that engine or an ambiguous id prefix before any mutating verb. It then runs exactly `[docker|podman, op, identifier]` with argv only, no shell, 30 second timeout. Output and stderr pass through `core.redact()` and are capped at 2000 characters. There are no remove, recreate, exec, kill, run or create verbs; reset in the UI maps to restart. A missing engine binary or stopped daemon gives a structured refusal (`data.ok: false`), not a crash. Stop and restart need a second click, buttons disable while in flight, and `/api/containers` is refetched after every action. |
| Bluetooth | `network bluetooth` is read-only. `network bluetooth repair` is the only mutating Bluetooth path. It runs argv-only `bluetoothctl` commands (`disconnect`, `remove`, `--timeout 15 scan bredr`, `pair`, `trust`, `connect`) for a paired audio device that has no classic (BR/EDR) bond, re-checked from `bluetoothctl info` before anything runs. It refuses every other device. It deletes and recreates that device's bond, so the device must be in pairing mode and the UI requires an inline arm-and-confirm click. It changes nothing else: no rfkill, adapter power, config files or services. |
| Hermes cron | `cron.toggle` spawns `hermes cron pause|resume <id>` with `execFile` and the server environment plus `HERMES_HOME` set to the job's own store (default home or host profile). The Hermes binary resolves from `HERMES_BIN` (absolute, executable), then `PATH`, then known install locations; a missing or non-executable binary returns `502 hermes_unavailable`. Per-job in-memory mutex returns `409 cron_toggle_busy`; unknown ids return `400 unknown_cron_job`; pod jobs return `400 cron_job_read_only` before spawning; a job already in the requested state spawns nothing (`changed: false`). The server never writes `cron/jobs.json`; each store stays authoritative and the UI re-reads it. |
| CLI writes | State goes under `~/.local/state/arch-c2/` (`cache/`, `reports/`, `backups/`). Exceptions: allowlisted cleanup runners, `hyprland reload`, the guided Bluetooth repair, container lifecycle verbs on existing containers, the guarded Hyprland editors, and `hermes cron pause|resume` for host cron jobs. The dashboard, server and CLI never invoke `sudo` and never prompt (`stdin` is never read). Root cleanup items run fixed-argv commands only when the user manually invokes the printed `sudo <repo>/bin/archctl cleanup run --yes --id ...` command; archctl never spawns `sudo`. |
| Secrets | `security` reports counts, permissions and listening ports, never file contents of `~/.ssh/*`, WireGuard configs, environment variables or tokens. Sensitive paths (`~/.netrc`, `~/.gnupg`, `~/.npmrc`, `~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, `~/.config/gh/hosts.yml`, `/etc/shadow`, `/etc/sudoers`) are stat-ed only. Shell rc files are read for static lint; hardcoded secret assignments are shown as `NAME=***`, snippets pass through `core.redact()`, and environment or PATH values are never rendered. Free text such as logs and messages passes through `core.redact()`. |
| Self-scan probes | `security` is read-only: no sudo, no writes, no network. The CVE section reuses the `packages audit` cache only and never fetches; refresh it with `archctl packages audit --refresh`. A missing or stale cache degrades to `available: false` or a stale-cache warning, with no fabricated vulnerabilities. `/proc/sys` checks only read. Warnings for `fs.suid_dumpable`, `kernel.core_pattern` and `net.ipv4.ip_forward` are recommendations with context (systemd-coredump, containers, VPN gateways). The SUID inventory is a bounded `find` (2.5 second timeout, depth 3 on `/usr/lib` and `/opt`); timeout gives `available: false`. LSM telemetry is best effort: SELinux is normally absent on Arch, AppArmor profile counts need root (`null` plus warning when unreadable), and no LSM present is an `info` finding, never a fake critical. High and Critical CVEs map to `crit`, Medium and Low to `warn`, Unknown to `info`. |
| Cleanup | Allowlist only. Non-root automated fixed-argv runners: `trash.old` (older than 30 days), `cache.thumbnails` and `cache.pnpm_store` (`pnpm store prune`). Root items (`pkg.pacman_cache`, `log.journal`, `log.journal_user`, `pkg.orphans`) are refused for a normal user with the exact copyable `sudo <repo>/bin/archctl cleanup run --yes --id <id>` command. When archctl itself runs as root, those items run fixed-argv runners only: `/usr/sbin/paccache -rk2`, `journalctl --vacuum-size=500M`, `/usr/sbin/pacman -Rns --noconfirm` with validated non-empty orphan names. No shell. `log.journal_user` needs root because user journal files live under root-owned `/var/log/journal`; a non-root vacuum gets permission denied and frees nothing, so a zero-freed journal run is reported as skipped with a warning, not applied. `cache.hermes` stays report-only and manual. Path containment checks and `os.lstat` prevent symlink traversal. Unknown or unsafe ids are refused. |
| Hyprland | The config is read-only by default. Edits exist only through `hyprland windowrule add`, `hyprland windowrule set` and `hyprland bind set`: allowlisted argv, a backup copy first under `~/.local/state/arch-c2/backups/` in a 0700 directory, a candidate written to a temp file and checked with `Hyprland --verify-config -c <temp>`, and an atomic `os.replace` only on exit 0. Symlinked configs and a missing `Hyprland` binary are refused. Nothing auto-reloads; the user presses Reload. `windowrule add` looks up class and title from `hyprctl -j clients` and applies requested properties live with address-scoped `hyprctl dispatch`. `windowrule set` and `bind set` require `--line` and `--expect-raw` to detect stale edits. `hyprland reload` runs only on explicit request; `hyprland verify` runs `Hyprland --verify-config -c` headless. |
| GeoIP | Connections are enriched with the local `geoip-lite` database, no request per connection. The single server-side outbound request is `https://ipinfo.io/json` (3.5 second timeout, 60 second cache) to label the VPN exit location when `network status` reports a WireGuard endpoint IP; it is skipped when the VPN is off. The CLI contacts `security.archlinux.org` for the package audit and `speed.cloudflare.com` for speed tests only when those commands run. |

## Deliberately out of scope

- Remote access or exposing the dashboard beyond localhost.
- Multi-user or hostile-local-root scenarios. A same-UID process can read token-bearing pages or state files by design.
- Malicious browser extensions reading the page.
- Package install or remove buttons and anything else requiring root. The one exception is the explicitly user-invoked `sudo .../bin/archctl cleanup run --yes --id <root-id>` fixed-argv path. The server and UI never invoke sudo, and no automatic root service runs it.
- Memory scanning, `/proc/*/mem` inspection, live canary tokens, packet capture, active vulnerability scanning or proof-of-concept execution. The self-scan is passive and read-only.
- AUR or foreign CVE coverage. The Arch Linux Security Tracker indexes official repositories only. Memory and LSM telemetry stays at sysfs and sysctl facts, with no auditd or BPF tracing.
- Container remove, recreate, kill or exec. Container controls are lifecycle only, and reset means restart.

## Verifying the guards

```sh
# unauthorized without a token -> 401
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8787/api/overview

# bad Host header -> 403
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: evil.test' http://127.0.0.1:8787/api/session

# bad Origin on an action -> 403
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  -H 'Origin: http://evil.test' -H 'Content-Type: application/json' \
  -d '{"action":"hyprland.verify"}' http://127.0.0.1:8787/api/action

# session bootstrap -> 200 with token, version and hostname
curl -s http://127.0.0.1:8787/api/session | python3 -c \
  'import json,sys; d=json.load(sys.stdin); print(bool(d["token"]), d["version"], d["hostname"])'
```

`tests/server-smoke.sh` automates the basic checks against a temporary server and fixture Hermes homes.
