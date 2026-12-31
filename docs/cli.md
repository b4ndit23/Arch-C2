---
layout: default
title: CLI reference
---

# CLI reference

`bin/archctl` is the source of truth for every probe, finding and allowlisted action. The server and dashboard display its JSON. Run it directly for scripts, cron jobs or debugging.

## Invocation

```text
bin/archctl [--json|--compact] [--no-color] <command> [args]
```

- `--json`, or stdout not a TTY, prints one JSON envelope. A TTY gets short human text. `--compact` prints single-line JSON.
- Exit codes: `0` success (warnings allowed), `1` error envelope, `2` usage error.
- Every command has its own timeout and degrades gracefully: missing tools and failed probes go into `warnings`, and partial data still returns `ok: true` where possible.
- No `sudo`, no prompts, stdin is never read. Writes stay under `~/.local/state/arch-c2/` except allowlisted cleanup, `hyprland reload`, the guarded Hyprland editors, `containers control`, and `network bluetooth repair`.
- Secret values are never printed. Environment values, keys, tokens and WireGuard configs are excluded or passed through redaction.

## Envelope

```json
{
  "ok": true,
  "command": "packages.search",
  "version": "0.1.0",
  "generated_at": "2026-01-01T09:30:00+00:00",
  "duration_ms": 240,
  "data": {},
  "findings": [
    {
      "id": "storage.pacman_cache",
      "severity": "warn",
      "category": "storage",
      "title": "Pacman cache is 3.2 GiB",
      "detail": "...",
      "fix": "sudo paccache -rk2",
      "evidence": {}
    }
  ],
  "warnings": [],
  "error": null
}
```

- `severity` is `crit`, `warn`, `info` or `ok`. `id` is stable and dot-namespaced. `fix` is a command or `""`.
- Byte fields are integer bytes. Percent fields are 0–100 floats. Times are ISO-8601 local time or epoch where named.

## Module map

| File | Commands |
|---|---|
| `commands/system.py` | `metrics`, `watch`, `updates`, `processes`, `services`, `logs` |
| `commands/packages.py` | `packages search`, `packages info`, `packages list`, `packages history`, `packages installed`, `packages graph`, `packages audit` |
| `commands/storage.py` | `storage` |
| `commands/cleanup.py` | `cleanup plan`, `cleanup run` |
| `commands/network.py` | `network status`, `network connections`, `network wifi`, `network bluetooth`, `network bluetooth repair`, `network speedtest` |
| `commands/security.py` | `security` (alias `opsec`) |
| `commands/hyprland.py` | `hyprland summary`, `hyprland verify`, `hyprland reload`, `hyprland windowrule add`, `hyprland windowrule set`, `hyprland bind set` |
| `commands/containers.py` | `containers`, `containers control` |
| `commands/routines.py` | `routines list`, `routines run`, `routines reports` |
| `commands/overview.py` | `status`, `health` (alias `doctor`) |

## Commands

### `archctl guide`

Human command list. With `--json`: `{version, envelope, commands: [{name, help, group}]}`.

### `archctl status`

Fast snapshot, target under 2 seconds. `data` (abridged):

```json
{
  "host": {
    "hostname": "workstation", "user": "alice", "kernel": "6.12.1-arch1-1",
    "os": "Arch Linux", "arch": "x86_64", "uptime_s": 86400, "timezone": "UTC"
  },
  "load": {"one": 0.5, "five": 0.4, "fifteen": 0.3, "cores": 8},
  "cpu": {"percent": 12.3, "per_core": [4.1, 8.2, 10.0], "model": "Example CPU", "temp_c": 45},
  "memory": {"total": 16777216000, "used": 6291456000, "available": 10485760000, "percent": 37.5},
  "swap": {"total": 8589934592, "used": 0, "percent": 0.0},
  "disks": [{"mount": "/", "fs": "btrfs", "total": 512110190592, "used": 214748364800, "percent": 41.9}],
  "net": {"rx_bps": 1000, "tx_bps": 500, "default_iface": "wg0", "vpn_active": true},
  "services": {
    "failed_system": 0, "failed_user": 0,
    "failed_units": [{"unit": "foo.service", "scope": "system", "description": "Foo", "sub": "failed"}]
  },
  "packages": {"installed": 1680, "orphans": 0, "foreign": 0},
  "updates": {"official": 0, "aur": 0, "checked_at": "2026-01-01T09:00:00+00:00"},
  "hyprland": {"running": true, "monitors": 2, "workspaces": 3, "active_window": "Firefox", "config_errors": 0},
  "containers": {"engine": "docker", "running": 0, "total": 0},
  "specs": {
    "cpu_model": "Example CPU @ 2.00GHz", "cpu_vendor": "ExampleVendor",
    "physical_cores": 4, "logical_threads": 8,
    "gpus": ["Example Vendor Example GPU"],
    "board": {
      "vendor": "Example", "product": "ExampleBoard", "board": "ExampleBoard",
      "bios_version": "1.0", "bios_date": "01/02/2024"
    },
    "disk_count": 1, "disk_total": 512110190592
  },
  "users": {
    "current": "alice", "is_admin": true, "admin_group": "wheel",
    "sessions": [{"user": "alice", "tty": "tty1", "login_at": "2026-01-01T08:00:00", "remote": null}],
    "accounts": [{"name": "root", "home": "/root", "shell": "/usr/bin/bash", "admin": false}],
    "account_count": 4, "accounts_truncated": false
  },
  "audio": {
    "available": true, "server_name": "PulseAudio (on PipeWire 1.0.0)", "server_version": "15.0.0",
    "default_sink": {"name": "alsa_output.pci-0000_00_1f.3.hdmi-stereo", "description": "Built-in Audio Digital Stereo (HDMI)", "volume_percent": 20, "mute": false},
    "default_source": {"name": "alsa_input.pci-0000_00_1f.3.analog-stereo", "description": "Built-in Audio Analog Stereo", "volume_percent": 59, "mute": false},
    "sink_count": 1, "source_count": 2, "pipewire": true, "wireplumber": true
  },
  "bluetooth": {"powered": false, "discoverable": false, "connected": [], "connected_count": 0, "paired_count": 2},
  "health": {"score": 92, "crit": 0, "warn": 2, "info": 4}
}
```

- `specs`: CPU model, core counts and threads from `lscpu` (fallback `/proc/cpuinfo`), GPU names from `lspci -mm` (vendor and device only), DMI strings from `/sys/class/dmi/id/` (`null` when unreadable), disk count and bytes from `/sys/block/*/size` × 512 excluding virtual devices (`loop`, `ram`, `zram`, `sr`, `dm-`, `md`, `fd`, `nbd`).
- `users`: current user, `who` sessions (`login_at` ISO local; handles ISO and C-locale dates), login-shell accounts from `/etc/passwd` (excludes `nologin`, `false`, `sync`, `halt`, `shutdown`, `git-shell`; capped at 40, with the full `account_count` and `accounts_truncated`). `is_admin` means membership in `wheel`. Password fields are never exposed.
- `audio`: `pactl --format json info`, `list sinks` and `list sources`. Default devices match by `*_name`, channel volumes are averaged and clamped to 0–100. Missing `pactl` or no server gives `available: false` plus warnings. `pipewire` and `wireplumber` reflect process presence.
- `bluetooth`: reuses the `network bluetooth` probe.
- A failed probe only adds to `warnings`; other blocks still fill in.

### `archctl health` (alias `doctor`)

`data`: `{score, counts: {crit, warn, info, ok}, findings: [Finding]}`. The health score covers machine health only: storage, services, packages and orphans, updates, Hyprland and metrics. It does not run the security sweep; `archctl security` has its own score. Score = `100 - 25*crit - 8*warn - 1*info`, floored at 0. The top-level envelope `findings` mirrors `data.findings`. Repeated findings with the same `id` are merged; within a severity, non-socket findings come first.

### `archctl metrics` and `archctl watch [--interval 1] [--count N]`

`metrics.data` and each line of `watch` share this shape:

```json
{
  "ts": "2026-01-01T09:30:00+00:00",
  "cpu": {"percent": 12.3, "per_core": [4.1, 8.2]},
  "memory": {"total": 0, "used": 0, "available": 0, "percent": 0},
  "swap": {"total": 0, "used": 0, "percent": 0},
  "load": {"one": 0.5, "five": 0.4, "fifteen": 0.3},
  "net": {"rx_bps": 0, "tx_bps": 0, "iface": "wg0"},
  "disks": [{"mount": "/", "percent": 0, "used": 0, "total": 0}],
  "temp_c": 45
}
```

`watch` prints raw JSON samples, not envelopes, one per line, until killed. `--count N` stops after N samples. Network rates are `/proc/net/dev` deltas over the interval for the default interface, or the aggregate non-loopback sum when there is no default.

### `archctl updates [--refresh]`

Caches the update list for 600 seconds; `--refresh` bypasses the cache. `data`:

```json
{
  "official": {"count": 0, "packages": [{"name": "pkg", "current": "1.0", "new": "1.1"}]},
  "aur": {"count": 0, "packages": [{"name": "pkg", "current": "1.0", "new": "1.1"}]},
  "last_sync": "2026-01-01T08:00:00+00:00",
  "last_upgrade": "2025-12-30T18:00:00+00:00",
  "reboot_required": false,
  "pacnew": ["/etc/example.pacnew"],
  "checked_at": "2026-01-01T09:00:00+00:00"
}
```

`checkupdates` (pacman-contrib, 45 second timeout) for official updates, `yay -Qua` (when `yay` is installed, 20 second timeout) for AUR. Exit code 1 with empty output means no updates, not an error. Missing tools or network failures add warnings and leave counts `null`. `reboot_required` compares `/proc/stat` boot time with `last_upgrade`. `pacnew` walks `/etc` to depth 4 for `*.pacnew`.

### `archctl processes [--top N]`

`data`: `{total, top: [{pid, user, cpu_pct, mem_pct, rss_kb, command}]}` from `ps -eo pid,user,pcpu,pmem,rss,comm,args --sort=-pcpu --no-headers`. Default N is 12. Command lines are truncated to 120 characters.

### `archctl services`

`data`: `{failed: [{unit, scope, active, sub, description}], timers: [{unit, scope, next, active}], boot: {units: [{unit, scope, state, description, memory_bytes}], count, total_memory_bytes}}`.

Failed units come from `systemctl [--user] --failed --no-legend --plain --full`, timers from `systemctl list-timers --all`. `boot` lists every enabled system and user unit with `ActiveState` and cgroup `MemoryCurrent`. `memory_bytes` is `null` for unset, unavailable, non-numeric or `UINT64_MAX`; template units (such as `getty@.service`) report `state: "template"` and null memory. Units sort by `memory_bytes` descending (nulls last), then by name. `total_memory_bytes` sums non-null charges. A slow or unavailable user manager yields an empty section plus a warning.

### `archctl logs [--limit N]`

`data`: `{boot_errors, recent: [{ts, unit, priority, message}]}` from `journalctl -p 3 -b --no-pager -o short-iso` (falls back to `--user` if the system journal is unreadable), newest first, default 25. Messages are truncated to 200 characters and redacted. `boot_errors` is the count of priority ≤ 3 lines since boot.

### `archctl packages search <query> [--aur]`

`data`: `{query, source: "official|aur", count, truncated, results: [{name, version, repo, installed, installed_version, description, popularity?, votes?}]}`.

- Official: `pacman -Ss` in the C locale with `--color never`, parsed into package stanzas. `installed` comes from the `[installed]` marker. Results are capped at 60 with `truncated: true` when more exist.
- AUR: `yay -Ss`, same parsing, with votes and popularity from the trailing token when present. Missing `yay`, no network or a 20 second timeout gives a warning and `results: []` with `ok: true`.
- The query is required.

### `archctl packages info <pkg>`

`data`: `{name, installed, local, sync, depends, optional_deps, required_by, files_count, description, url, size: {installed_bytes?, download_bytes?}, update_available}`. `local` is the parsed `pacman -Qi` block (or `null`), `sync` the `pacman -Si` block (or `null`). `files_count` is filled for installed packages. A package found nowhere still returns `ok: true` with `installed: false` and a warning.

### `archctl packages list [--orphans|--foreign|--explicit|--recent N]`

One mode per call, default `--orphans`. `data`: `{mode, count, packages: [...]}`.

- `orphans`: `pacman -Qtdq`, sorted, with versions from `pacman -Q`.
- `foreign`: `pacman -Qm` (AUR and other foreign packages).
- `explicit`: `pacman -Qqe`.
- `recent N` (default 15): parse `/var/log/pacman.log` actions `installed`, `upgraded`, `reinstalled` and `removed`, newest N as `{ts, action, name, version}`.

### `archctl packages history [--limit N]`

Groups contiguous ALPM lines in `/var/log/pacman.log` by timestamp, newest first. `data`: `{count, transactions: [{ts, action, packages: [{name, version, action}]}]}`, default 20.

### `archctl packages installed`

Installed footprint and deterministic size clusters. `data`: `{totals, clusters, installed}`.

- Sources: local database `/var/lib/pacman/local/*/desc` for name, version, size, groups, arch and install date; `pacman -Qe` / `pacman -Qd` for explicit versus dependency; sync database tarballs `/var/lib/pacman/sync/*.db` for repo mapping. Names missing from sync databases are checked with `pacman -Qm` and marked `aur`, otherwise `third_party`. If the local database cannot be read, falls back to `pacman -Qi` with a warning.
- `totals`: `{count, total_bytes, explicit, dependency, official, foreign, third_party, cluster_count, repos: {repo: count}}`. `official` covers core, extra and multilib; `foreign` counts AUR; `third_party` covers other sync repos.
- `installed`: every package as `{name, version, repo, bytes, explicit, groups, cluster}`, sorted by bytes descending then name.
- `clusters`: `{name, count, bytes, percent, packages, truncated}`, sorted by bytes, then count, then name. `percent` is the share of total installed bytes to two decimals. `packages` caps at 40 names; full membership is `installed[].cluster`.
- Cluster heuristic: packages are grouped by their first dash-separated token (`python-*` → `python`, `hyprland*` → `hyprland`). Any token group with two or more members becomes a family cluster labelled with the longest common dash-token prefix. A singleton token group becomes its own cluster when it is at least 10 MiB (10485760 bytes), labelled with the package name. Everything else goes into `other`. Every package belongs to exactly one cluster. Label collisions get `-2`, `-3` suffixes. No suffix stripping or semantic grouping is performed.

### `archctl packages audit [--refresh]`

Matches installed packages against the Arch Linux Security Tracker feed at `https://security.archlinux.org/issues/all.json`. Official repository packages only; AUR and foreign packages are not covered. `--refresh` ignores the cache and fetches again. `data`: `{generated_at, available, note, feed, counts, vulnerable, unfixed, links}`.

- The CLI fetches with `urllib`, 15 second timeout, `User-Agent: arch-c2/<version>` and a 32 MB cap. The parsed feed is cached under `$ARCH_C2_STATE/cache/packages_audit_feed.json` with a 12 hour TTL.
- On fetch failure, a fresh enough cache is used (`feed.source: "cache"`), otherwise stale cache (`"stale-cache"` plus a warning), otherwise `available: false`, `feed.source: "unavailable"`, a warning, and empty lists with `ok: true`.
- `feed`: `{url, source: "network|cache|stale-cache|unavailable", fetched_at, last_modified, cache_age_s, ttl_s, entries}`.
- `counts`: `{checked, matched, affected_packages, issues, unfixed_packages, unfixed_issues, tracker_entries, uncomparable}`.
- `vulnerable`: `[{package, installed, url, issues: [{id, cve, severity, type, affected, fixed, status, url}]}]`, sorted by highest severity then package; issues by severity then id. Severity rank is Critical, High, Medium, Low, Unknown. Issue and package URLs point at `security.archlinux.org`.
- `unfixed`: the same shape for entries with status `Vulnerable` and no fixed version. Informational only, never counted as vulnerable.
- `links`: `{tracker, package, issue}` URL templates.
- Match semantics: a package is vulnerable only when `vercmp(installed, fixed) < 0`. Entries with status `Not affected` are ignored. Entries without a fixed version are never flagged vulnerable: status `Vulnerable` goes to `unfixed`; other statuses are ignored. If `vercmp` is missing or fails for a pair, it counts in `uncomparable` and adds a warning.

### `archctl packages graph [--focus <pkg>] [--depth N]`

Installed dependency graph from the local pacman database, read-only and offline. `data`: `{generated_at, nodes: [{id, name, version, repo, bytes, explicit, cluster, depends, required_by}], edges: [{source, target, kind: "depends"}], clusters: [{name, count, bytes}], counts: {nodes, edges, unresolved_deps, truncated}, focus: {name, depth}|null}`.

- `nodes` use the same size, repo, explicit and cluster assignments as `packages installed`, sorted by name. `depends` is the installed out-degree, `required_by` the in-degree inside the returned graph.
- Edges come from local `%DEPENDS%` entries with version constraints stripped. A dependency resolves to the installed package with that name, or to the first installed provider from `%PROVIDES%` sorted by name. Unresolved dependencies are counted and skipped. Self-edges are dropped, one edge per pair, sorted by source then target.
- `--focus <pkg> --depth N` (0–3, default 1) returns the undirected ego subgraph within N hops plus every edge between returned nodes. An uninstalled focus returns `ok: true` with empty nodes and edges, a `focus` object and a warning.
- `clusters` summarizes the returned node set. `counts.truncated` is false unless a hard cap (at least 5000 nodes) is hit.

### `archctl storage [--deep]`

`data`: `{disks: [{mount, fstype, total, used, free, percent}], caches: {pacman_bytes, journal_bytes, trash_bytes, thumb_bytes, pip_cache_bytes, npm_cache_bytes, pnpm_store_bytes, hermes_cache_bytes}, journals: {system, user, logs, suggestions}, top_dirs: [{path, bytes, percent?}]|null, big_files: [{path, bytes}]|null, scanned_at, deep}`.

- `disks` come from `df -B1 -x tmpfs -x devtmpfs`, deduped, including `/` and `/home` when separate.
- `caches`: sizes for `/var/cache/pacman/pkg`, journal disk usage, Trash, thumbnails, pip, pnpm store, and the Hermes cache. The Hermes figure covers the largest existing cache directory among `<hermes_home>/cache` and `<hermes_home>/host/cache`; session directories are never walked. Missing paths count as 0 with a warning.
- `journals.system` and `journals.user`: `{bytes, available, dirs, writable, file_count, file_bytes, archived_count, oldest_mtime, newest_mtime, boots}`. `bytes` comes from `journalctl [--user] --disk-usage`; `caches.journal_bytes` equals the system value. Directory stats come from a depth-bounded, no-symlink scan of `/var/log/journal` and `/run/log/journal`; `file_bytes` is the apparent size sum. `boots` is the row count from `journalctl [--user] --list-boots`.
- `journals.logs`: `{dir, available, total_bytes, file_count, files, archives, unreadable, truncated}` from a bounded walk of `/var/log` (depth ≤ 4, 20k entries, 2 second budget, no symlink follow), excluding `/var/log/journal`. `files` is the top 12 by size. Archives are rotated or compressed names (`.gz`, `.xz`, `.zst`, `.bz2`, `.lz4`, `.z`, `.old`, `~`, `.N`).
- `journals.suggestions`: `[{id, scope, label, command, requires_root, plan_only, cleanup_id, executable}]` for journal vacuum options. `cleanup_id` maps to a `cleanup` allowlist id or `null`. `executable` is true only for non-root automated runners. `storage` never runs these commands.
- `--deep`: top 12 home subdirectories by size (`du -x --max-depth=1 -B1`, 35 second timeout) and top 12 files over 200 MB (`find -xdev -type f -size +200M`, 90 second timeout). Deep results are cached for 900 seconds. Timed-out or unavailable probes keep partial records with warnings and are never cached.

### `archctl cleanup plan`

Read-only. `data`: `{items: [{id, label, bytes, safe, requires_root, path, command}], total_safe_bytes, total_root_bytes}`. Only these ids exist:

| Id | Covers | Root | Notes |
|---|---|---|---|
| `trash.old` | Trash entries older than 30 days | No | Safe, automated |
| `cache.thumbnails` | `~/.cache/thumbnails` | No | Safe, automated |
| `cache.pnpm_store` | pnpm store | No | Not marked safe; automated only when selected by id |
| `cache.hermes` | Hermes cache | No | Report-only; prints a manual command, never automated |
| `pkg.pacman_cache` | Pacman package cache | Yes | Manual `sudo` command; runner `/usr/sbin/paccache -rk2` |
| `log.journal` | System journal | Yes | Manual `sudo` command; runner `journalctl --vacuum-size=500M` |
| `log.journal_user` | User journal files | Yes | Manual `sudo` command; runner uses the same journal vacuum |
| `pkg.orphans` | Orphaned packages | Yes | Manual `sudo` command; runner `/usr/sbin/pacman -Rns --noconfirm` with validated orphan names |

`bytes` comes from `journalctl --disk-usage` for journal items, otherwise `du -sx -B1`, or 0 when unknown.

### `archctl cleanup run [--yes] [--id ID ...]`

Without `--yes` this is a dry run: `data = {dry_run: true, applied: [], plan}` and nothing executes.

With `--yes` and no `--id`, only `safe: true` non-root items run: `trash.old` (older than 30 days) and `cache.thumbnails`.

With `--yes --id ID` (repeatable, duplicates removed):

- As a normal user, automated runners exist for `trash.old`, `cache.thumbnails` and `cache.pnpm_store` (`pnpm store prune`, 120 second timeout). Root items are refused with the exact manual command. `cache.hermes` is refused as having no automated runner. Unknown ids are refused.
- When archctl itself runs as root (`euid == 0`, after the user runs the printed `sudo ... archctl` command), root items run fixed-argv runners only: `/usr/sbin/paccache -rk2`, `journalctl --vacuum-size=500M`, `/usr/sbin/pacman -Rns --noconfirm <validated orphan names>`. No shell is used.

`data`: `{dry_run, applied: [{id, bytes_freed, ok, detail}], results: [{id, label, status: "applied|refused|skipped", bytes_before, bytes_after, freed_bytes, error, command}], plan}`. Freed bytes are measured before and after. A `journalctl` call that gets permission denied with exit code 0 is reported as skipped, not applied. archctl never spawns `sudo`, never uses a shell, never follows symlinks, and never removes anything outside the allowlist.

### `archctl network status`

`data`: `{interfaces, default_iface, vpn: {active, iface, dns, endpoint_ip}, dns, dns_posture, leak, wifi, bluetooth, counts: {listening, established}, rx_bps, tx_bps}`.

- `interfaces[]`: `{name, state, type, addresses, mac, mac_randomized, mac_permanent, mac_is_permanent, nm_uuid, mac_policy}`. `mac` is an uppercase colon MAC for non-loopback links or `null`. `mac_randomized` is the locally administered bit of the first octet. `mac_permanent` comes from `ethtool -P` when available. `nm_uuid` and `mac_policy` come from the active NetworkManager connection for wireless interfaces.
- `vpn`: active when the default interface name matches `proton`, `pvpn`, `wg`, `tun`, `tailscale`, `tap` or `mullvad`, or when DNS is `10.2.0.1`. `endpoint_ip` is the peer endpoint host of the active NetworkManager WireGuard connection when `nmcli` reports one.
- `dns_posture`: `{available, link, dns_over_tls, dnssec, links: [{name, dns_over_tls, dnssec}]}` parsed from `resolvectl status`. `dns_over_tls` is `yes`, `no`, `opportunistic` or `null`; `dnssec` is the lowercased setting string. The effective link is the one with `Default Route: yes`, else the default interface link, else the `Global` section.
- `leak`: `{vpn_active, egress: {dev, src, kind, probe}, dns: {kind, servers: [{server, dev, kind}]}, verdict}`. Interface kinds come from `ip -d -j link`: `vpn` for `wireguard`, `tun`, `vti`, `ip6tnl` and `ppp`; `blocked` for `dummy`; `physical` for `ethernet` and `wireless`; otherwise `unknown`. `egress` probes `ip route get 1.1.1.1`. DNS servers are collected from all `resolvectl status` sections, ignoring fallback servers, deduped; loopback servers are `stub`. `verdict` is decided in order: no VPN → `vpn-off`; physical egress or DNS leak → `leak`; blocked egress → `blocked`; VPN egress with ok or stub DNS → `ok`; otherwise `unknown`.
- `wifi`: `{connected, ssid, iface, signal}`. `bluetooth`: `{powered, connected: [{name, addr}]}`. Type values: `wireless`, `ethernet`, `loopback`, `tunnel`, `docker`, `bridge`, `other`. Missing tools add warnings.

### `archctl network connections`

`data`: `{connections: [{proto, local_addr, local_port, remote_addr, remote_port, state, pid, process, direction, bytes_sent, bytes_received, rx_bps, tx_bps}], counts: {total, in, out, listen, local}}`.

Parsed from `ss -H -tunapi` (TCP and UDP, numeric). Indented `-i` lines provide TCP byte counters, so `bytes_sent` and `bytes_received` are integers for TCP sockets with counters and `null` for UDP or sockets without counters. `rx_bps` and `tx_bps` are per-socket rates against the previous `network connections` call, cached under the `connections_rates` key and keyed by protocol, endpoints and pid. They are `null` on first call, without counters, when less than one second has passed, or after a counter reset. Process and pid come from the socket `users:` field. Unix sockets are skipped.

`direction`: `listen` for listening states; `local` when the remote address is loopback, wildcard or empty; `in` when the local port is also a listening port for the same protocol; otherwise `out`. No packet capture and no privileges are used.

### `archctl network wifi [--scan]`

`data`: `{connected, ssid, iface, signal, networks: [{ssid, signal, security, rate}]}` from `nmcli -t -f IN-USE,SSID,SIGNAL,SECURITY,RATE device wifi list --rescan no`. `--scan` uses `--rescan yes`, which may require authorization and adds a warning on failure. Duplicate SSIDs keep the strongest signal; `connected` means `IN-USE` is `*`.

### `archctl network bluetooth`

`data`: `{powered, devices: [{name, addr, connected, paired, audio, bredr_paired, bredr_connected, le_paired, le_connected}]}` from `bluetoothctl show`, `devices Paired`, `devices Connected` and `info <addr>` per paired device. `audio` is true for the Audio/Video class or an audio UUID. Bond flags are `null` when BlueZ omits the line. A missing service gives `powered: false` and a warning.

### `archctl network bluetooth repair --addr <AA:BB:CC:DD:EE:FF>`

Guided classic re-bond for an audio device that is paired LE-only. Refuses unless `bluetoothctl info` shows `Paired: yes`, `audio: true` and `bredr_paired: false`. Then runs argv-only: `disconnect`, `remove`, `--timeout 15 scan bredr`, `pair`, `trust`, `connect`. `data`: `{ok, addr, steps: [{argv, rc, error?}], verified: {bredr_paired, connected}, error?}`. Success means the envelope is ok and `data.ok` is true. The device must be in pairing mode; the existing bond is removed first, so a failed `pair` leaves it unpaired until you pair it again from Bluetooth settings.

### `archctl network speedtest`

User-triggered probe against `speed.cloudflare.com` using HTTPS via `urllib`, with `User-Agent: arch-c2/<version>`, no sudo and no local writes. `data`: `{download_mbps, upload_mbps, latency_ms, server, download_bytes, upload_bytes, duration_ms, checked_at}`. Mbps is `bytes * 8 / seconds / 1e6` with one decimal; latency is the median of three empty-body GETs. DNS, TLS, HTTP or timeout failures keep the envelope `ok: true` with a warning and null metrics.

### `archctl security` (alias `opsec`)

Read-only self-scan. `data`: `{score, counts, listening, firewall, ssh, vpn, updates, failed_logins, exposure, cve, mac, sensitive, hardening, findings}`. The CVE match runs alongside the other probes with a 5 second join timeout; the SUID scan is capped at 2.5 seconds. Failed probes degrade to `available: false` plus warnings. No sudo, no writes, no network.

- `listening[]`: `{proto, addr, port, process, exposed, scope: "loopback|lan|wildcard|public", risk: "critical|service|registered|ephemeral", critical}`. Loopback binds are not exposed. Risk classes: critical ports `22, 23, 445, 3389, 3306, 5432, 6379`; service ports below 1024; registered ports below 32768; the rest ephemeral. `critical` means a critical port on a wildcard or public scope.
- `exposure`: `{scopes, classes, matrix, counts: {loopback, lan, wildcard, public, total, exposed, critical}, class_counts, listeners, firewall: {active, backend}}`. `matrix` is listener counts by scope and class for the UI heatmap. All derived from `listening`.
- `cve`: `{available, offline, generated_at, note, note_aur, feed, counts: {checked, matched, vulnerable, vulnerable_issues, unfixed, unfixed_issues, tracker_entries, uncomparable}, vulnerable, unfixed, unfixed_total, links}`. Reuses the `packages audit` feed and cache read-only, never fetches. Run `archctl packages audit --refresh` to update the cache. With no cache, `available: false`, `offline: true`, empty lists and a warning. `unfixed` is capped at 12 entries with `unfixed_total`. AUR packages are not covered.
- `mac`: `{selinux: {available, enforcing, mode, source, detail}, apparmor: {available, enabled, enforcing, complain, profiles, source, detail}, active, note}`. SELinux reads `/sys/fs/selinux/enforce` then `getenforce`; AppArmor reads `/sys/module/apparmor/parameters/enabled`, `aa-status --json` when usable, else profile mode files. A `mac.lsm` finding is emitted in all three cases: `ok` when enforcement is active, `info` when AppArmor is enabled without enforcing profiles, and `info` when no LSM is enforcing.
- `sensitive`: `{note, checked, listed, paths, rc_lint, path_env, counts: {listed, present, paths_with_issues, path_issues, rc_issues, path_env_issues, risky_vars}}`.
  - `paths[]`: stat-only records `{path, kind, expected, exists, mode, uid, gid, user, group, owner_ok, group_writable, world_writable, group_readable, world_readable, size, mtime, age_days, issues: [{code, severity, text, fix}], covered_by?}` for `~/.ssh` (0700), SSH config, authorized_keys and known_hosts (not group/world writable), private keys (0600), `~/.gnupg` (0700), `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pgpass`, `~/.aws/credentials`, `~/.docker/config.json`, `~/.kube/config`, `~/.config/gh/hosts.yml` (0600), shell rc files (not group/world writable), `/etc/shadow` and `/etc/sudoers`. File contents are never read. SSH and private-key issues carry `covered_by: "ssh.perms"` so the `ssh.perms` finding is not duplicated.
  - `rc_lint`: `{files_checked, files, issues: [{path, line, rule, severity, snippet, detail, fix}], counts: {crit, warn}, warnings}`. Rules: `rc.secret` (literal `export NAME=...` for names matching token, secret, key, password, pass, API, auth and similar, when the value is not a variable or command substitution; snippet shown as `NAME=***`), `rc.remote_exec` (`curl|wget ... | sh`, `eval "$(curl ...)"`, `bash <(curl ...)`), `rc.chmod777`, `rc.sudo_alias`, `rc.env_hijack` (`LD_PRELOAD=`, `BASH_ENV=`), `rc.path_writable` (literal PATH entry that is group/world writable or foreign owned). Secret values are never returned.
  - `path_env`: `{note, entries: [{path, exists, is_dir, mode, uid, user, writable, foreign_owner, issues}], issues: [{path, severity, code, issue, fix}], risky_vars: [{name, present, severity, detail}], risky_issues}`. PATH and environment come from the archctl server process, not an interactive shell. Risky variables: `LD_PRELOAD`, `BASH_ENV`, `ENV` (warn), `LD_LIBRARY_PATH` (info), `ZDOTDIR` (info inside home, warn outside). Values are never rendered.
- `hardening`: `{note, checks: [{key, value, expected, status: "ok|warn|crit|info", detail, fix, missing?}], counts: {ok, warn, crit, info}, ld_so_preload, profile_d, suid}`. Checks read `/proc/sys`: `kernel.kptr_restrict >= 1`, `kernel.dmesg_restrict == 1`, `kernel.yama.ptrace_scope >= 1`, `kernel.unprivileged_bpf_disabled >= 1`, `kernel.perf_event_paranoid >= 2`, `kernel.randomize_va_space == 2`, `fs.protected_hardlinks`, `fs.protected_symlinks`, `fs.protected_fifos` all 1, `fs.suid_dumpable == 0`, `dev.tty.ldisc_autoload == 0`, `net.core.bpf_jit_harden >= 1`, `kernel.kexec_load_disabled == 1`, `kernel.sysrq` 0 or 176, `net.ipv4.ip_forward == 0`, `kernel.core_pattern` not a pipe handler, `kernel.unprivileged_userns_clone` (info only). Also checks `/etc/ld.so.preload` (non-empty is crit), `/tmp` and `/var/tmp` mount options (`noexec` missing is a warning), `/etc/profile.d` writable entries, and a bounded SUID/SGID inventory. `suid`: `{available, count, suid, sgid, world_writable, files, truncated, elapsed_ms, note}`; only world-writable entries are flagged. Unsupported sysctls report `status: "info"` with `missing: true`. Nothing is modified.
- Findings have stable ids:
  - `net.exposed_port` (warn; crit for a critical port on wildcard or public scope), one per non-loopback listener.
  - `net.no_firewall` (warn when no active ufw, firewalld or nftables service is detected).
  - `net.vpn_off` (warn when no VPN interface and no tunnel default route).
  - `net.dns_leak` (info when VPN is active and DNS is outside the tunnel).
  - `ssh.password_auth` (warn when sshd is active and PasswordAuthentication is not explicitly `no`), `ssh.root_login` (warn when PermitRootLogin is yes), `ssh.perms` (crit when SSH directory permissions allow group or other access, or a private key is looser than 0600), `ssh.authorized_keys` (info count).
  - `auth.failed_logins` (warn when more than 20 in the current boot).
  - `updates.pending` (warn when cached official updates are above zero; never fetches).
  - `pkg.foreign` (info when more than 20 AUR/foreign packages are installed).
  - `cve.vulnerable_package` (one per vulnerable package; crit for High and Critical issues, warn for Medium and Low, info for Unknown; fix `sudo pacman -Syu <pkg>`; evidence includes package, issues, CVEs and URLs).
  - `mac.lsm` (info for MAC active, AppArmor without enforcing profiles, or no LSM).
  - `sensitive.perms` (warn, crit when any critical path issue exists), `sensitive.owner` (warn), `sensitive.rc_secret` (crit), `sensitive.rc_remote_exec`, `sensitive.rc_chmod777`, `sensitive.rc_sudo_alias`, `sensitive.rc_env`, `sensitive.rc_path` (warn, with `file:line` and redacted snippet).
  - `env.path_writable`, `env.path_foreign`, `env.risky_var` (warn or info).
  - `hardening.sysctl` (warn, aggregated list of below-recommendation checks), `hardening.ld_preload` (crit), `hardening.mount_opts` (warn), `hardening.profile_d` (warn or crit), `hardening.suid_world_writable` (crit).
- Score = `100 - 25*crit - 8*warn - 1*info`, floored at 0. The envelope `findings` mirrors `data.findings`. Security findings are scored only here; `health` keeps its separate score. Private key contents and secret values are never read or printed.

### `archctl hyprland summary`

Autodetects the instance from `HYPRLAND_INSTANCE_SIGNATURE`, else the first directory in `$XDG_RUNTIME_DIR/hypr`. When Hyprland is not running: `data = {running: false, instance: null, monitors: [], workspaces: [], active_window: null, clients_count: 0, clients: [], config: {path, exists, ...}, errors: []}` with `ok: true`.

Running, it calls `hyprctl -j monitors`, `workspaces`, `activewindow` and `clients` with the instance environment:

- `monitors[]`: `{name, description, width, height, refresh_hz, x, y, workspace, scale}`.
- `workspaces[]`: `{id, name, monitor, windows}`; `active_window`: `{class, title, workspace}|null`.
- `clients[]`: `{address, class, title, workspace: {id, name}, floating, pinned, fullscreen, monitor, pid, x, y, width, height, mapped, has_rule, rule_lines}`. `has_rule` is true or false when a parsed rule's class/title regex compiles and matches, `null` when unknown. `rule_lines` lists line numbers of rules that definitely match, matching `config.windowrules[].line`.
- `config`: `{path, exists, mtime, size, binds, windowrules, exec_once, env}` for `~/.config/hypr/hyprland.lua`, parsed conservatively as text; the file is never executed. `binds[]`: `{keys, mods, dispatcher, arg, line, opts?, editable, editable_reason, raw}`. `windowrules[]`: `{raw, line, name, match, props, editable, editable_reason}`; non-`hl.window_rule` rules have empty `match` and `props`. `binds[].raw` is the stripped source line used as `--expect-raw`. `editable` is false for loop-generated, multi-call, option-table or hyprlang binds and rules, with a reason.
- `errors` holds hyprctl stderr hints. `verify` is a separate command.

### `archctl hyprland verify`

Runs `Hyprland --verify-config -c <lua>` headless. `data`: `{path, ok, exit_code, output, errors: [lines]}`. The envelope stays `ok: true` even when the config is invalid; check `data.ok`. Timeout 10 seconds. A missing binary adds a warning. On Hyprland 0.57 and newer `hyprland.lua` is the live config and `hyprland.conf` is ignored.

### `archctl hyprland reload`

Requires a running instance. Calls `hyprctl reload` with the instance environment, then reads `hyprctl -j configerrors`. `data`: `{reloaded, inherited_errors: [lines]}`. If Hyprland is not running, `reloaded: false` plus a warning. This is the only command that re-applies the live config; the editor commands never call it.

### `archctl hyprland windowrule add --address <0x...> [--float] [--pin] [--center] [--size WxH] [--opacity A B] [--name NAME]`

Looks up the client by address in `hyprctl -j clients`, renders an `hl.window_rule({...})` call matching the exact class, and inserts it in the window rules section after the last active rule block. Then runs the guarded writer.

Options: `--float`, `--pin`, `--center`, `--size WxH` (50–10000 px per side), `--opacity ACTIVE INACTIVE` (0–1), `--name NAME` (`[a-z0-9-]{1,32}`, unique auto-name when omitted). At least one property is required. Refuses a symlinked config, missing `Hyprland`, an unknown or empty-class client, or a verify failure.

The guarded writer copies the config to `~/.local/state/arch-c2/backups/hyprland.lua.<UTC>.bak` in a 0700 directory, writes a temporary candidate in the same directory, requires `Hyprland --verify-config -c <temp>` to exit 0, then replaces the file atomically. The original is left untouched on any failure.

After a successful write, requested properties are applied to that window now with address-scoped `hyprctl dispatch` calls, without reloading Hyprland. Properties Hyprland cannot apply live report `live: false` with a note; a failed dispatch is never reported as applied.

`data`: `{ok, error, file, backup, verified, changed, verify_errors, applied: {live, requested, notes, note, reload_required, float?, pin?, center?, size?, opacity?}, rule?: {name, line, match, props, raw}, client?}`. Envelope `ok: true`; `data.ok: false` means refused and nothing was written.

### `archctl hyprland windowrule set --line N --expect-raw RAW --patch JSON`

Edits one existing `hl.window_rule({...})` call using the same guarded writer. Never reloads Hyprland.

`--patch` is a JSON object with at least one key. Allowed keys: `name` (`^[a-z0-9-]{1,32}$`), `class` and `title` (1–200 printable characters, regex strings), `float`, `pin` and `center` (booleans), `size` (`[w, h]` integers 50–10000, or `null` to remove), `opacity` (`[active, inactive]` numbers 0–1, or `null` to remove). Unknown keys, wrong types or an empty patch are refused.

`--line` is the 1-based line from `hyprland summary` `config.windowrules[].line`; `--expect-raw` is its `raw` or `sha256:<hex>`. A mismatch refuses with `stale: true` and `current_raw`, writing nothing. Only that call is rewritten; formatting and comments outside it are preserved. Rules that are not a single `hl.window_rule({...})` call are refused via `editable` and `editable_reason`.

`data`: `{ok, error, file, backup, verified, changed, verify_errors, applied: {live: false, reload_required: true, reloaded: false, note}, line, expect_raw, current_raw?, stale?, before?, after?, edited?, editable?, editable_reason?}`. `before` and `after` are rule summaries `{name, line, match, props, raw}`.

### `archctl hyprland bind set --line N --expect-raw RAW --mods M --key K --dispatcher D --arg ARG`

Rewrites one plain single-line `hl.bind(...)` call, preserving formatting and comments outside the call and reusing the existing options table. `--line` and `--expect-raw` follow the same rules as `windowrule set`, using `binds[].line` and `binds[].raw` or its SHA-256. A mismatch refuses with `stale: true` and writes nothing.

Generated Lua: `hl.bind("<mods> + <key>", hl.dsp.<dispatcher>(<arg>))`. For `exec_cmd` the argument is a double-quoted Lua string with proper escaping. Table arguments (`key=value, ...`) become `{ key = <value> }` with strings quoted and numbers or booleans bare. An empty argument becomes `()`. Supported dispatchers: `exec_cmd`, `focus`, `workspace.toggle_special`, `window.center`, `window.drag`, `window.float`, `window.fullscreen`, `window.kill`, `window.move`, `window.pin`, `window.resize`, `window.set_prop`, `window.swap`. Unsupported dispatchers or argument shapes are refused. Loop-generated, multi-call, option-table and hyprlang binds are non-editable.

Input bounds: mods and key `[A-Za-z0-9_ +:.-]`, dispatcher `[a-z][a-z0-9_.]*`, argument at most 1000 characters with no newlines or control characters.

`data`: `{ok, error, file, backup, verified, changed, verify_errors, applied: {live: false, reload_required: true, reloaded: false, note}, line, before?, after?, raw?, stale?, current_raw?, expect_raw?}`. The guarded writer is the same; changes apply only after an explicit reload.

### `archctl containers`

`data`: `{engines: [{name, running, version}], containers: [{engine, id, name, image, state, status, ports, created}]}`. Queries whichever of `docker` and `podman` exist with `ps -a --format '{% raw %}{{json .}}{% endraw %}'` and `--version`/`info` (4 second timeout). A stopped daemon reports `running: false`. It never starts an engine and never modifies containers.

### `archctl containers control --engine <docker|podman> --container <name-or-id> --op <start|stop|restart|pause|unpause>`

Validates the engine, the container identifier (`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` or a 64-character hex id) and the operation before touching any engine. Re-reads that engine's `ps -a` list as the authority and refuses containers that are absent or have ambiguous id prefixes. Then runs exactly `[engine_exe, op, identifier]` with argv only, no shell, 30 second timeout. Afterward it queries `inspect -f '{% raw %}{{.State.Status}}{% endraw %}'` (4 seconds, best effort; `state_after: null` when unavailable). The only verbs are start, stop, restart, pause and unpause; there is no remove, kill, exec, run or create.

`data`: `{ok, engine, container: {id, name, state_before}|null, op, exit_code, output, stderr, error, state_after}`. Success is envelope `ok: true` with `data.ok: true` and exit code 0. A non-zero engine exit stays envelope `ok: true` with `data.ok: false`, the engine exit code, redacted stderr and a one-line error. Refusals (bad arguments, missing engine binary, failed list, container absent) stay envelope `ok: true` with `data.ok: false`, null exit code, error and warnings. Treat success as `ok && data.ok`.

### `archctl routines list`

Reads `routines/*.json` from the repo. `data`: `{routines: [{id, name, description, schedule, command, save_report, keep}]}`, sorted by id.

### `archctl routines run <id> [--quiet]`

Runs the routine's command argv in-process with JSON output. `data`: `{routine, ok, report_path, score, counts, findings, saved_at}`. The envelope findings equal the routine findings. The report is written atomically to `$ARCH_C2_STATE/reports/<id>/<YYYYMMDD-HHMMSS>.json`:

```json
{
  "routine": "health",
  "name": "Arch health check",
  "saved_at": "2026-01-01T09:00:00+00:00",
  "ok": true,
  "score": 95,
  "counts": {"crit": 0, "warn": 2, "info": 4, "ok": 1},
  "findings": [],
  "warnings": [],
  "data": {}
}
```

The newest `keep` reports per routine are kept (default 30); older ones are pruned. `--quiet` prints nothing on success and one line to stderr on failure, with exit code 1. The report wrappers use it.

### `archctl routines reports [--limit N] [--id ID]`

Scans the report directory, newest first, default 12. `data`: `{count, reports: [{routine, id, name, saved_at, ok, score, counts, counts_summary: {crit, warn, info, ok}, summary, findings, path}]}`. `summary` is a one-line description of the outcome, such as `2 warnings, 4 info` or `would free 3.1 GiB`. `path` is absolute.

## Contributor notes

Handlers live in `lib/archc2/commands/<module>.py` and register with `core.command("name", help="...")`. A handler takes `(argv, opts)` and returns a dict with `data`, `findings`, `warnings` and optional `text`. Use `core.run()` for subprocesses (it never raises on timeout or missing binaries) and `core.redact()` for free text. Two reserved keys change dispatcher output: `_stream: true` for handlers that write their own lines (`watch`), and `_silent: true` to emit nothing with exit 0 (`routines run --quiet`). Global flags are stripped in `lib/archc2/cli.py` before the handler runs.
