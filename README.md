# ARCH·C2

A local dashboard and CLI for an Arch Linux workstation running Hyprland with a Lua config. It watches system health, disk usage, packages, network connections, security posture, scheduled routines and containers. Most of it is read-only; the few actions that change the system are allowlisted and confirmed in the UI.

Everything runs on loopback. The server binds `127.0.0.1:8787`, checks the Host and Origin headers, and requires a per-process token for API calls.

## Layers

| Layer | What it does |
|---|---|
| `bin/archctl` | Python 3 CLI, standard library only. Every command returns the same JSON envelope, so the dashboard, shell scripts and any automation read the same data. |
| `server/index.ts` | Node 26 server on `127.0.0.1:8787`. Serves the UI and JSON API, streams `archctl watch` over SSE, enriches connections with local GeoIP, and exposes an allowlisted action endpoint. |
| `web/` | React 19, Vite and Tailwind 4 dashboard with vendored dithercn components: halftone background, braille world map and eight tabs. |

The CLI is the source of truth. The server and UI only display its JSON, and every number comes from an `archctl` field.

## Tabs

| # | Tab | Shows |
|---|---|---|
| 1 | CORE | Host and hardware summary, CPU/memory/disk gauges, live metrics stream, failed services, boot units, audio devices and Bluetooth repair. |
| 2 | NETWORK | Interfaces, VPN and DNS leak check, listening sockets, connection table, GeoIP map, speed test and Bluetooth devices. |
| 3 | PACKAGES | Updates, orphans, foreign and recent packages, history, official/AUR search, installed footprint clusters, dependency graph and CVE audit. |
| 4 | HYPRLAND | Monitors, workspaces, clients, parsed Lua config, config verify, guarded window rule and keybind editors, and a confirmed reload. |
| 5 | HYGIENE | Disk and cache scan (quick or deep), cleanup plan and allowlisted cleanup runs. |
| 6 | HARDENING | Security self-scan: exposure, firewall, SSH, VPN, failed logins, CVEs, LSM, sensitive file permissions, shell rc lint, PATH/env, sysctl hardening and SUID inventory. |
| 7 | ROUTINES | Routine definitions, run now, saved reports and the cron schedule table. |
| 8 | CONTAINERS | Docker and Podman containers with lifecycle controls (start, stop, restart, pause, unpause). |

## Quick start

Requirements: Arch Linux (for the systemd unit and the probes), Python 3.11+, Node 26+, pnpm.

```sh
git clone https://github.com/b4ndit23/Arch-C2.git ~/arch-c2
cd ~/arch-c2
pnpm install
pnpm --dir web install
pnpm --dir web build
node server/index.ts
```

Open <http://127.0.0.1:8787>. The server prints its URL; press Ctrl+C to stop it. If `web/dist` is missing it answers `503 web not built`.

Keys: `1`–`8` switch tabs, `h`/`l` or the arrow keys cycle tabs, `r` refreshes data and forces a new update check.

## systemd user unit

A sample unit lives in `scripts/systemd/arch-c2.service`. It assumes the repo is at `~/arch-c2`; edit the `%h/arch-c2` paths if your clone is elsewhere.

```sh
mkdir -p ~/.config/systemd/user
cp scripts/systemd/arch-c2.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now arch-c2.service
systemctl --user status arch-c2.service
journalctl --user -u arch-c2.service -f
```

After changing server code, restart the unit. After changing anything under `web/`, rebuild with `pnpm --dir web build` and reload the page.

## What it will not do

- No automatic `sudo`: the tool never invokes it or prompts. Root cleanup items print a manual command for you to run in a terminal, and there are no package install or remove buttons.
- No writes outside `~/.local/state/arch-c2/` except allowlisted cleanup items, Hyprland config edits through the guarded editors, container lifecycle commands, the guided Bluetooth repair and optional Hermes cron pause/resume.
- Cleanup runs only allowlisted items. The default run touches trash entries older than 30 days and the thumbnail cache. Other items run only when selected by id, or print a manual command.
- Hyprland config edits are backed up, checked with `Hyprland --verify-config` and replaced atomically. The tools never reload Hyprland by themselves.
- Nothing listens on anything but loopback. The page makes no external requests. The server's only outbound request is the optional `ipinfo.io` lookup for the VPN exit label; the CLI contacts `security.archlinux.org` for the package audit and `speed.cloudflare.com` for speed tests.

## Docs

Full documentation: <https://b4ndit23.github.io/Arch-C2/>

| Page | Contents |
|---|---|
| [`docs/install.md`](docs/install.md) | Requirements, build, run, systemd, first checks, upgrade and uninstall |
| [`docs/usage.md`](docs/usage.md) | Dashboard tour, keys, CLI workflows, routines and cleanup safety |
| [`docs/cli.md`](docs/cli.md) | CLI contract: commands, envelope, JSON shapes and finding ids |
| [`docs/api.md`](docs/api.md) | HTTP API, SSE stream and action allowlist |
| [`docs/architecture.md`](docs/architecture.md) | How the CLI, server and UI fit together |
| [`docs/security.md`](docs/security.md) | Threat model, token, guards, actions and what is never read |
| [`docs/operations.md`](docs/operations.md) | Service, logs, rebuild, routines, cleanup and recovery |

## Optional: Hermes cron integration

`routines/*.json` define scheduled checks. The wrappers in `scripts/hermes/` run one routine through `bin/archctl routines run <id> --quiet` and write a report under `~/.local/state/arch-c2/reports/<id>/`. If you use Hermes cron, add those wrappers as jobs; the ROUTINES tab reads the Hermes cron store when present and can pause or resume host jobs. The CLI and dashboard work without Hermes.

## License

GPL-3.0. See [LICENSE](LICENSE).
