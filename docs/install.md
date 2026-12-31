---
layout: default
title: Install
---

# Install

## Requirements

- Arch Linux with systemd user units. The probes call Arch tools such as `pacman`, `systemctl`, `journalctl`, `ip`, `ss`, `df`, `du` and `ps`.
- Python 3.11 or newer. `bin/archctl` uses the standard library only, with no pip packages.
- Node 26 or newer. The server runs TypeScript directly with `node server/index.ts`.
- pnpm for the root dependency (`geoip-lite`) and the web build.

Optional tools are used when installed and skipped with a warning when missing: `lscpu`, `lspci`, `pactl`, `bluetoothctl`, `nmcli`, `resolvectl`, `ethtool`, `hyprctl`, `Hyprland`, `docker` or `podman`, `checkupdates` (pacman-contrib), `yay`, `vercmp`. The dashboard still loads without them, with partial data and warnings.

## Get the code and build

```sh
git clone https://github.com/b4ndit23/Arch-C2.git ~/arch-c2
cd ~/arch-c2
pnpm install
pnpm --dir web install
pnpm --dir web build
```

The root install pulls in `geoip-lite`. The web build writes `web/dist`, which the server serves. The server returns `503 web not built` until that directory exists.

## Run

```sh
node server/index.ts
```

The server listens on `127.0.0.1:8787` and prints the URL on startup. Set `ARCH_C2_PORT` to use another port; the Host and Origin guards follow it. Open <http://127.0.0.1:8787> and check the header status indicator.

For UI work, run the API server and the Vite dev server in two terminals:

```sh
node server/index.ts
pnpm --dir web dev
```

Vite serves the UI on port 5173 and proxies `/api` to `127.0.0.1:8787`.

## Run as a user service

The sample unit is [`scripts/systemd/arch-c2.service`](https://github.com/b4ndit23/Arch-C2/blob/main/scripts/systemd/arch-c2.service). It uses `%h/arch-c2` for the working directory and `ExecStart`, which assumes the clone is at `~/arch-c2`. Edit those paths if you cloned elsewhere. It starts Node through `/usr/bin/env node`, so Node must be on the service's `PATH` (the usual `/usr/bin/node` works).

```sh
mkdir -p ~/.config/systemd/user
cp scripts/systemd/arch-c2.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now arch-c2.service
systemctl --user status arch-c2.service
```

Logs:

```sh
journalctl --user -u arch-c2.service -f
```

The API token is generated per process and never logged. Restart the unit after server changes; CLI changes take effect on the next request:

```sh
systemctl --user restart arch-c2.service
```

## First checks

```sh
# server is up
curl -s http://127.0.0.1:8787/api/health

# session bootstrap returns a token and the hostname
curl -s http://127.0.0.1:8787/api/session

# CLI works on its own
bin/archctl status --json | jq .data.health
bin/archctl guide

# optional: server contract smoke test (starts a temporary server on port 18787)
bash tests/server-smoke.sh
```

The smoke test uses fixture Hermes cron directories and never touches your real `HERMES_HOME`.

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `ARCH_C2_PORT` | server | Listen port. Default `8787`. Must be an integer from 1 to 65535. |
| `ARCH_C2_STATE` | CLI | State directory. Default `$XDG_STATE_HOME/arch-c2` or `~/.local/state/arch-c2`. |
| `HERMES_HOME` | server, CLI | Hermes home used to find cron stores and the Hermes cache. Default `~/.hermes`. |
| `HERMES_BIN` | server | Absolute path to the `hermes` binary used for cron pause/resume. |
| `ARCH_C2_PODS_DIR`, `HERMES_ROOT` | server | Override Hermes pod discovery for the cron table. |
| `HYPRLAND_INSTANCE_SIGNATURE` | CLI | Hyprland instance. Autodetected from `$XDG_RUNTIME_DIR/hypr` when unset. |

## Upgrade

```sh
cd ~/arch-c2
git pull
pnpm install
pnpm --dir web install
pnpm --dir web build
systemctl --user restart arch-c2.service
```

Caches under `~/.local/state/arch-c2/cache/` refresh on their own TTLs. Press `r` or run `bin/archctl updates --refresh` to force new update data. The audit feed updates when `bin/archctl packages audit --refresh` runs, or after its 12 hour TTL.

## Uninstall

```sh
systemctl --user disable --now arch-c2.service
rm ~/.config/systemd/user/arch-c2.service
systemctl --user daemon-reload
rm -rf ~/arch-c2
rm -rf ~/.local/state/arch-c2   # optional: cached data and routine reports
```

If you registered Hermes cron jobs for the routines, remove them as well.
