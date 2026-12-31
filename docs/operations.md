# Operations

This page covers running ARCH·C2 as a service, rebuilding after changes, state and caches, routine reports, backups, and the docs site.

## User service

The sample unit is [`scripts/systemd/arch-c2.service`](https://github.com/b4ndit23/Arch-C2/blob/main/scripts/systemd/arch-c2.service). It assumes the clone is at `~/arch-c2` and uses `%h/arch-c2` for paths. Edit those paths if your clone lives elsewhere.

```sh
mkdir -p ~/.config/systemd/user
cp scripts/systemd/arch-c2.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now arch-c2.service

systemctl --user status arch-c2.service
journalctl --user -u arch-c2.service -f
systemctl --user restart arch-c2.service
systemctl --user disable --now arch-c2.service
```

Open <http://127.0.0.1:8787>. The page gets a per-process token from `/api/session`; API calls send it as `x-arch-c2-token`, never in a URL.

For a manual run:

```sh
cd ~/arch-c2
node server/index.ts
```

Set `ARCH_C2_PORT` to listen on another port. The Host and Origin guards follow the configured port.

## What to restart after a change

| Change | Action |
|---|---|
| `web/` source | `pnpm --dir web build`, then reload the page. The running server reads `web/dist` from disk. |
| `server/index.ts` | Restart the user service (or stop and restart the manual process). |
| `lib/archc2/` or `bin/archctl` | Nothing for direct CLI use. The server starts a fresh CLI process per request, so the next request uses the new code. |
| `routines/*.json` | Nothing. List and run read the files on each call. |
| `docs/`, `mkdocs.yml` | Rebuild locally and republish with `mkdocs gh-deploy` (see Documentation site). |

## Logs and state

The server logs startup and errors to stderr, which goes to the user journal under systemd. The API token is never logged. CLI commands print JSON or human text; the server captures stdout and stderr and puts failures into its JSON errors.

State lives in `$ARCH_C2_STATE`, default `$XDG_STATE_HOME/arch-c2` or `~/.local/state/arch-c2`:

| Path | Contents | Safe to delete? |
|---|---|---|
| `cache/` | Update and audit feed caches, connection rate snapshot, storage deep cache | Yes; data refetches on demand |
| `reports/<routine>/` | Routine reports | Yes; reports rebuild on the next run |
| `backups/` | Hyprland config backups from the guarded editors | Keep recent copies; old ones can be pruned by hand |

To reset everything, stop the service, remove `~/.local/state/arch-c2`, and start it again.

Caches refresh on their own schedule: updates every 600 seconds in the CLI (press `r` or run `archctl updates --refresh` to force one), the security audit feed every 12 hours (`archctl packages audit --refresh`), and deep storage scans every 900 seconds. The server caches overview for 3 seconds, services for 45 seconds, quick storage for 60 seconds and deep storage for 300 seconds. `POST /api/action {"action": "refresh"}` clears the server caches and refreshes updates.

## Routines

`routines/*.json` define checks that can run on a schedule:

| Id | Name | Suggested schedule | Command | Keep |
|---|---|---|---|---|
| `health` | Arch health check | `0 9 * * *` | `health` | 30 |
| `hygiene` | Weekly hygiene plan | `0 10 * * 0` | `cleanup plan` | 12 |
| `security` | Weekly security sweep | `30 10 * * 0` | `security` | 12 |

Schedules are cron expressions for whatever runner you use. ARCH·C2 itself does not schedule anything; a routine runs only when `archctl routines run <id>` is called from the dashboard, a shell or a cron job. Reports are written to `~/.local/state/arch-c2/reports/<id>/<timestamp>.json`, and each run prunes reports beyond that routine's `keep` count.

```sh
bin/archctl routines list
bin/archctl routines run health
bin/archctl routines reports --limit 5
```

### Optional: Hermes cron integration

If you use Hermes, register the wrappers in `scripts/hermes/arch-c2-{health,hygiene,security}.sh` as cron jobs. They run `bin/archctl routines run <id> --quiet`; on success nothing is printed, on failure one line goes to stderr. The ROUTINES tab then reads the Hermes cron stores it finds (default home, host profiles, and read-only pod stores) alongside saved reports. Pausing or resuming a host job calls `hermes cron pause|resume <id>` with `HERMES_HOME` pointed at that job's store. The dashboard and CLI work without Hermes; the cron table is empty when no store exists.

## Cleanup runbook

`cleanup plan` is read-only and lists only allowlisted items with byte counts and commands. From the dashboard or CLI:

- Normal user, safe items: `bin/archctl cleanup run --yes` handles `trash.old` older than 30 days and `cache.thumbnails`.
- Normal user, selected non-root item: `bin/archctl cleanup run --yes --id cache.pnpm_store` runs `pnpm store prune`.
- Root items (`pkg.pacman_cache`, `log.journal`, `log.journal_user`, `pkg.orphans`) are refused for a normal user and print the exact command to run: `sudo <repo>/bin/archctl cleanup run --yes --id <id>`. When archctl itself runs as root it uses fixed-argv runners only; it never invokes a shell or `sudo`.
- `cache.hermes` is report-only. The plan prints a manual command for your Hermes stack and never runs it automatically.
- The dashboard keeps root and manual-only items out of RUN SELECTED. Each row shows its copyable command; run that command in a terminal. Stop and check what each item frees before running root cleanups. Journal vacuum and package cache removal are not reversible.

Details and field shapes are in [Usage](usage.md#cleanup-safety) and the [CLI reference](cli.md).

## Hyprland backups and recovery

Before editing `~/.config/hypr/hyprland.lua`, the guarded editors copy it to `~/.local/state/arch-c2/backups/hyprland.lua.<UTC>.bak` (directory mode 0700). To roll back:

```sh
ls -lt ~/.local/state/arch-c2/backups/
cp ~/.local/state/arch-c2/backups/hyprland.lua.<UTC>.bak ~/.config/hypr/hyprland.lua
bin/archctl hyprland verify --json | jq .data.ok
```

Then press RELOAD in the Hyprland tab or run `bin/archctl hyprland reload --json`. Backups are not pruned automatically; remove old copies when you no longer need them. Do not edit the config while an edit is in flight, and do not remove the backup directory permissions.

## Monitoring ARCH·C2 itself

```sh
curl -s http://127.0.0.1:8787/api/health
curl -s http://127.0.0.1:8787/api/session
bin/archctl status --json | jq .data.health

# server contract smoke test (starts a temporary server on port 18787)
bash tests/server-smoke.sh
```

The smoke test uses fixture Hermes cron directories and does not touch your real `HERMES_HOME`.

## Troubleshooting

| Symptom | Check |
|---|---|
| Page shows `503 web not built` | Run `pnpm --dir web install` then `pnpm --dir web build`. Confirm `web/dist/index.html` exists. |
| API calls return `401 unauthorized` | The page or script is missing the per-process token. Restarting the server invalidates old tokens; reload the page. |
| `403 forbidden_host` | You are using a hostname or IP not in the allowlist. Use `127.0.0.1`, `localhost`, `::1` or the machine's hostname on the configured port. Reverse proxies and port forwards are not supported. |
| Server exits on startup | `node server/index.ts` prints the error. Check that `bin/archctl` exists, `web/` was installed, and the port is free. |
| A panel shows warnings | The underlying tool is missing or a probe timed out. Run the matching `archctl` command with `--json` to see `warnings`. |
| Updates stay stale | Press `r`, or run `bin/archctl updates --refresh`. Check `checkupdates` is installed (`pacman-contrib`) and mirrors are reachable. |
| Deep scan takes a long time | It walks the home directory and runs only when pressed (35 second `du` budget, 90 second file find budget). Partial results come with warnings and are not cached. |
| Hyprland tab says not running | `HYPRLAND_INSTANCE_SIGNATURE` is missing and no instance directory exists in `$XDG_RUNTIME_DIR/hypr`. Open the dashboard from the Hyprland session. |
| Containers tab is empty | Docker or Podman is not installed or its daemon is stopped. The panel never starts engines. |
| Cron table is empty | No Hermes cron store was found. Set `HERMES_HOME`, `HERMES_BIN` or `ARCH_C2_PODS_DIR` as needed. |
| Docs build fails | Run the strict build and fix warnings; MkDocs treats warnings as errors. |

## Documentation site

The site uses MkDocs Material (`mkdocs-material==9.8.3`), configured in `mkdocs.yml` with sources in `docs/`. Deployment is manual: `mkdocs gh-deploy` builds the site and force-pushes it to the `gh-pages` branch, which GitHub Pages serves.

One-time setup on GitHub: open **Settings → Pages** and set **Build and deployment → Source** to **Deploy from a branch**, branch `gh-pages`, folder `/ (root)`.

Install MkDocs locally (`.venv/` is ignored by git):

```sh
python3 -m venv .venv
.venv/bin/pip install mkdocs-material==9.8.3
```

Preview while editing:

```sh
.venv/bin/mkdocs serve
```

Publish:

```sh
.venv/bin/mkdocs gh-deploy --strict --force
```

That rebuilds `site/` (also ignored), commits it to `gh-pages` and pushes. The site is at <https://b4ndit23.github.io/Arch-C2/>. Re-run the publish command after changing anything in `docs/` or `mkdocs.yml`.
