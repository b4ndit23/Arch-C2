"""ARCH-C2 system commands: metrics, watch, updates, processes, services, logs.

Stdlib only. Every subprocess goes through ``core.run()`` so missing tools,
permission problems and timeouts degrade to ``warnings`` (envelope stays
``ok: true``) instead of raising.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import json
import os
import pwd
import re
import signal
import sys
import time
from pathlib import Path

from .. import core

# ---------------------------------------------------------------- constants

SAMPLE_WINDOW_S = 0.2          # CPU / net delta window for `metrics`
UPDATES_CACHE_TTL = 600        # seconds, per docs/cli.md
UPDATES_CACHE_KEY = "updates"
UPDATES_WARN_KEY = "updates_warnings"

_PSEUDO_SOURCES = {"none", "udev", "tmpfs", "devtmpfs", "efivarfs", "devfs", "proc", "sysfs"}
_PSEUDO_MOUNT_PREFIXES = ("/dev", "/run", "/sys", "/proc")

_PS_LINE_RE = re.compile(r"^\s*(\d+)\s+(\S+)\s+([\d.,]+)\s+([\d.,]+)\s+(\d+)\s+(.*)$")
_UPDATE_LINE_RE = re.compile(r"^(\S+)\s+(\S+)\s+->\s+(\S+)")
_JOURNAL_LINE_RE = re.compile(r"^(\S+)\s+(\S+)\s+([^\s:]+):\s?(.*)$")
_TIMER_UNIT_RE = re.compile(r"([A-Za-z0-9@_.:\-]+\.timer)\b")
_TIMER_NEXT_RE = re.compile(
    r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+"
)
_TIMER_NEXT_PARTS_RE = re.compile(
    r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)$"
)


# ---------------------------------------------------------------- small utils

def _read_text(path: str | Path) -> str | None:
    """Read a file as text; return None on any OS/permission error."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except Exception:
        return None


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected a positive integer, got {value!r}")
    if n < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return n


def _nonneg_int(value: str) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected a non-negative integer, got {value!r}")
    if n < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return n


def _positive_float(value: str) -> float:
    try:
        x = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}")
    if not x > 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return x


def _iso_from_epoch(ts: float) -> str | None:
    try:
        return _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).astimezone().isoformat(timespec="seconds")
    except Exception:
        return None


def _iso_from_pacman(ts: str) -> str | None:
    """Convert pacman.log stamp (2026-11-29T03:54:26+0100) to ISO-8601 local."""
    try:
        return _dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z").astimezone().isoformat(timespec="seconds")
    except Exception:
        return None


# ---------------------------------------------------------------- metrics core

def _read_cpu_times() -> dict | None:
    """Parse /proc/stat into {"total": (busy, total)|None, "cores": [(label, busy, total)]}."""
    text = _read_text("/proc/stat")
    if not text:
        return None
    total: tuple[int, int] | None = None
    cores: list[tuple[str, int, int]] = []
    for line in text.splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        vals: list[int] = []
        for tok in parts[1:11]:
            try:
                vals.append(int(tok))
            except ValueError:
                vals.append(0)
        if len(vals) < 8:
            vals.extend([0] * (8 - len(vals)))
        # idle + iowait count as idle; guest/guest_nice are already in user/nice.
        idle = vals[3] + vals[4]
        tot = sum(vals[:8])
        busy = tot - idle
        if parts[0] == "cpu":
            total = (busy, tot)
        else:
            cores.append((parts[0], busy, tot))
    if total is None and not cores:
        return None
    return {"total": total, "cores": cores}


def _pct(busy0: int, total0: int, busy1: int, total1: int) -> float:
    dt = total1 - total0
    if dt <= 0:
        return 0.0
    db = busy1 - busy0
    if db < 0:
        db = 0
    return round(max(0.0, min(100.0, 100.0 * db / dt)), 1)


def _cpu_usage(prev: dict | None, cur: dict | None) -> dict:
    out: dict = {"percent": 0.0, "per_core": []}
    if not cur:
        return out
    if prev:
        if prev.get("total") and cur.get("total"):
            out["percent"] = _pct(prev["total"][0], prev["total"][1], cur["total"][0], cur["total"][1])
        prev_cores = {c[0]: c for c in prev.get("cores", [])}
        for label, busy, tot in cur.get("cores", []):
            p = prev_cores.get(label)
            out["per_core"].append(_pct(p[1], p[2], busy, tot) if p else 0.0)
    else:
        out["per_core"] = [0.0 for _ in cur.get("cores", [])]
    return out


def _read_net_counters() -> dict | None:
    """Parse /proc/net/dev into {iface: (rx_bytes, tx_bytes)}."""
    text = _read_text("/proc/net/dev")
    if text is None:
        return None
    out: dict[str, tuple[int, int]] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        name = name.strip()
        vals = rest.split()
        if not name or len(vals) < 16:
            continue
        try:
            out[name] = (int(vals[0]), int(vals[8]))
        except ValueError:
            continue
    return out


def _default_iface() -> str | None:
    text = _read_text("/proc/net/route")
    if not text:
        return None
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 8:
            continue
        if parts[1] != "00000000":
            continue
        try:
            flags = int(parts[3], 16)
        except ValueError:
            flags = 0
        if flags & 0x1:  # RTF_UP
            return parts[0]
    return None


def _net_rates(prev: dict | None, cur: dict | None, dt: float) -> tuple[dict, str | None]:
    """Rates for the default route iface, else summed across non-lo interfaces."""
    cur_counters = cur or {}
    prev_counters = prev or {}
    if dt <= 0:
        dt = SAMPLE_WINDOW_S
    iface = _default_iface()
    warning: str | None = None
    rx = tx = 0
    label: str | None = None
    if cur is None:
        warning = "network counters unavailable (/proc/net/dev unreadable)"
    elif iface and iface in cur_counters:
        p = prev_counters.get(iface, (0, 0))
        c = cur_counters[iface]
        rx = max(0, c[0] - p[0])
        tx = max(0, c[1] - p[1])
        label = iface
        if rx == 0 and tx == 0:
            # Policy-routed tunnels (e.g. pvpnksintrf0) can sit on the default
            # route while their counters stay flat; report the busiest non-lo iface.
            best: tuple[int, str, tuple[int, int], tuple[int, int]] | None = None
            for name, cc in cur_counters.items():
                if name == "lo":
                    continue
                pp = prev_counters.get(name, (0, 0))
                d = max(0, cc[0] - pp[0]) + max(0, cc[1] - pp[1])
                if d > 0 and (best is None or d > best[0]):
                    best = (d, name, cc, pp)
            if best is not None:
                _, label, cc, pp = best
                rx = max(0, cc[0] - pp[0])
                tx = max(0, cc[1] - pp[1])
    else:
        for name, c in cur_counters.items():
            if name == "lo":
                continue
            p = prev_counters.get(name, (0, 0))
            rx += max(0, c[0] - p[0])
            tx += max(0, c[1] - p[1])
        warning = "no default route; net rates summed across non-loopback interfaces"
    return {
        "rx_bps": int(round(rx / dt)),
        "tx_bps": int(round(tx / dt)),
        "iface": label,
    }, warning


def _memory_swap() -> tuple[dict, dict]:
    text = _read_text("/proc/meminfo") or ""
    kv: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        parts = val.split()
        if not parts:
            continue
        try:
            kv[key.strip()] = int(parts[0]) * 1024  # kB -> bytes
        except ValueError:
            continue
    total = kv.get("MemTotal", 0)
    available = kv.get("MemAvailable", kv.get("MemFree", 0))
    used = max(0, total - available)
    memory = {
        "total": total,
        "used": used,
        "available": available,
        "percent": round(100.0 * used / total, 1) if total else 0.0,
    }
    stotal = kv.get("SwapTotal", 0)
    sfree = kv.get("SwapFree", 0)
    sused = max(0, stotal - sfree)
    swap = {
        "total": stotal,
        "used": sused,
        "percent": round(100.0 * sused / stotal, 1) if stotal else 0.0,
    }
    return memory, swap


def _loadavg() -> dict:
    text = _read_text("/proc/loadavg") or ""
    parts = text.split()
    try:
        return {"one": float(parts[0]), "five": float(parts[1]), "fifteen": float(parts[2])}
    except (IndexError, ValueError):
        return {"one": 0.0, "five": 0.0, "fifteen": 0.0}


def _disks() -> tuple[list[dict], list[str]]:
    """Real filesystems from df -B1 (tmpfs/devtmpfs/pseudo mounts skipped)."""
    r = core.run(["df", "-B1", "-x", "tmpfs", "-x", "devtmpfs"], timeout=5)
    if r.rc != 0:
        return [], [f"df failed (rc {r.rc}): {r.err_short or 'unavailable'}"]
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for line in r.lines[1:]:
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        source, total_s, used_s, _avail_s, pct_s, mount = parts
        mount = mount.strip()
        if source in _PSEUDO_SOURCES:
            continue
        if mount != "/" and mount.startswith(_PSEUDO_MOUNT_PREFIXES):
            continue
        try:
            total = int(total_s)
            used = int(used_s)
        except ValueError:
            continue
        try:
            percent = float(pct_s.rstrip("%"))
        except ValueError:
            percent = round(100.0 * used / total, 1) if total else 0.0
        key = (source, mount)
        if key in seen:
            continue
        seen.add(key)
        out.append({"mount": mount, "total": total, "used": used, "percent": percent})
    out.sort(key=lambda d: d["mount"])
    return out, []


def _temp_c() -> float | None:
    """First readable /sys/class/hwmon/hwmon*/temp1_input (millidegrees C)."""
    try:
        paths = sorted(glob.glob("/sys/class/hwmon/hwmon*/temp1_input"))
    except Exception:
        return None
    for path in paths:
        try:
            raw = Path(path).read_text().strip()
            milli = int(raw)
            return round(milli / 1000.0, 1)
        except Exception:
            continue
    return None


def _snapshot() -> dict:
    t = time.monotonic()
    cpu = _read_cpu_times()
    net = _read_net_counters()
    return {"t": t, "cpu": cpu, "net": net}


def _build_sample(prev: dict | None, cur: dict, dt: float) -> tuple[dict, list[str]]:
    warnings: list[str] = []
    prev = prev or {}
    cpu = _cpu_usage(prev.get("cpu"), cur.get("cpu"))
    if not cur.get("cpu"):
        warnings.append("cpu metrics unavailable (/proc/stat unreadable)")
    memory, swap = _memory_swap()
    if memory["total"] == 0:
        warnings.append("memory metrics unavailable (/proc/meminfo unreadable)")
    load = _loadavg()
    net, net_warn = _net_rates(prev.get("net"), cur.get("net"), dt)
    if net_warn:
        warnings.append(net_warn)
    disks, disk_warnings = _disks()
    warnings.extend(disk_warnings)
    sample = {
        "ts": core.now_iso(),
        "cpu": cpu,
        "memory": memory,
        "swap": swap,
        "load": load,
        "net": net,
        "disks": disks,
        "temp_c": _temp_c(),
    }
    return sample, warnings


def _metrics_text(s: dict) -> str:
    cpu = s["cpu"]
    mem = s["memory"]
    swap = s["swap"]
    load = s["load"]
    net = s["net"]
    cores = " ".join(f"{c:.0f}%" for c in cpu["per_core"])
    lines = [
        f"CPU    {cpu['percent']:.1f}%  cores: {cores or 'n/a'}",
        f"Memory {core.human_bytes(mem['used'])} / {core.human_bytes(mem['total'])} ({mem['percent']:.1f}%)",
        f"Swap   {core.human_bytes(swap['used'])} / {core.human_bytes(swap['total'])} ({swap['percent']:.1f}%)",
        f"Load   {load['one']:.2f} {load['five']:.2f} {load['fifteen']:.2f}",
        f"Net    {net['iface'] or 'sum(non-lo)'}: rx {core.human_rate(net['rx_bps'])}  tx {core.human_rate(net['tx_bps'])}",
    ]
    if s["temp_c"] is not None:
        lines.append(f"Temp   {s['temp_c']:.1f} °C")
    else:
        lines.append("Temp   n/a")
    for d in s["disks"]:
        lines.append(
            f"Disk   {d['mount']:<6} {d['percent']:.0f}%  {core.human_bytes(d['used'])} / {core.human_bytes(d['total'])}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------- metrics / watch

@core.command("metrics", help="One-shot CPU, memory, swap, load, network, disk and temperature metrics")
def cmd_metrics(argv: list[str], opts: dict) -> dict:
    parser = core.parser("metrics", "Snapshot of core system metrics")
    parser.parse_args(argv)
    first = _snapshot()
    time.sleep(SAMPLE_WINDOW_S)
    second = _snapshot()
    dt = second["t"] - first["t"]
    sample, warnings = _build_sample(first, second, dt)
    return core.result(sample, warnings=warnings, text=_metrics_text(sample))


class _WatchStop(Exception):
    """Raised from SIGINT/SIGTERM handlers to break `watch` cleanly."""


@core.command("watch", help="Stream raw JSON metrics samples (NDJSON) every --interval seconds")
def cmd_watch(argv: list[str], opts: dict) -> dict:
    parser = core.parser("watch", "Stream raw JSON metrics samples, one per line")
    parser.add_argument("--interval", type=_positive_float, default=1.0, metavar="N",
                        help="seconds between samples (default 1)")
    parser.add_argument("--count", type=_positive_int, default=None, metavar="N",
                        help="stop after N samples (default: run until killed)")
    args = parser.parse_args(argv)

    def _stop(_signum, _frame):
        raise _WatchStop()

    previous_handlers: dict[int, object] = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            previous_handlers[sig] = signal.signal(sig, _stop)
        except (ValueError, OSError):
            pass  # not main thread or unsupported signal
    try:
        prev = _snapshot()
        emitted = 0
        while args.count is None or emitted < args.count:
            time.sleep(args.interval)  # first sample only after a full interval
            cur = _snapshot()
            dt = cur["t"] - prev["t"]
            sample, _warnings = _build_sample(prev, cur, dt)
            sys.stdout.write(json.dumps(sample, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stdout.flush()
            emitted += 1
            prev = cur
    except (KeyboardInterrupt, _WatchStop, BrokenPipeError):
        pass
    finally:
        for sig, old in previous_handlers.items():
            try:
                signal.signal(sig, old)
            except Exception:
                pass
    return {"_stream": True}


# ---------------------------------------------------------------- updates

def _parse_update_lines(output: str) -> list[dict]:
    pkgs: list[dict] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        m = _UPDATE_LINE_RE.match(line)
        if not m:
            continue
        pkgs.append({"name": m.group(1), "current": m.group(2), "new": m.group(3)})
    return pkgs


def _official_updates(warnings: list[str]) -> dict:
    if core.which("checkupdates") is None:
        warnings.append("checkupdates not found (install pacman-contrib); official updates unavailable")
        return {"count": None, "packages": []}
    r = core.run(["checkupdates"], timeout=45, env={"LC_ALL": "C"})
    if r.rc in (0, 2):
        # checkupdates exits 2 with no output when there are no updates.
        if r.rc == 2 and not r.out.strip():
            return {"count": 0, "packages": []}
        pkgs = _parse_update_lines(r.out)
        if r.out.strip() and not pkgs:
            warnings.append("could not parse checkupdates output")
            return {"count": None, "packages": []}
        return {"count": len(pkgs), "packages": pkgs}
    warnings.append(f"checkupdates failed (rc {r.rc}): {r.err_short or 'no output'}")
    return {"count": None, "packages": []}


def _aur_updates(warnings: list[str]) -> dict:
    if core.which("yay") is None:
        warnings.append("yay not found; AUR updates unavailable")
        return {"count": None, "packages": []}
    r = core.run(["yay", "-Qua"], timeout=20, env={"LC_ALL": "C"})
    if r.rc != 0:
        if r.rc == 124:
            warnings.append("yay -Qua timed out after 20s; AUR updates unavailable")
        elif r.rc == 1 and not r.out.strip() and not r.err.strip():
            # yay exits 1 with no output when there is nothing to upgrade
            # (same convention as pacman -Qu).
            return {"count": 0, "packages": []}
        else:
            warnings.append(f"yay -Qua failed (rc {r.rc}): {r.err_short or 'network or AUR error'}")
        return {"count": None, "packages": []}
    pkgs = _parse_update_lines(r.out)
    if r.out.strip() and not pkgs:
        warnings.append("could not parse yay -Qua output")
        return {"count": None, "packages": []}
    return {"count": len(pkgs), "packages": pkgs}


def _pacnew_scan() -> list[str]:
    """/etc maxdepth 4 *.pacnew, ignoring permission errors and symlinked dirs."""
    found: list[str] = []
    root = "/etc"

    def _ignore(_err) -> None:
        return None

    try:
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, onerror=_ignore, followlinks=False):
            rel = os.path.relpath(dirpath, root)
            depth = 0 if rel == "." else rel.count(os.sep) + 1
            if depth >= 4:
                dirnames[:] = []
                continue
            if depth == 3:
                dirnames[:] = []
            for fn in filenames:
                if fn.endswith(".pacnew"):
                    found.append(os.path.join(dirpath, fn))
    except Exception:
        pass
    return sorted(found)


def _last_sync(warnings: list[str]) -> str | None:
    best: float | None = None
    for path in glob.glob("/var/lib/pacman/sync/*.db"):
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            continue
        if best is None or mtime > best:
            best = mtime
    if best is None:
        warnings.append("no readable pacman sync databases in /var/lib/pacman/sync")
        return None
    return _iso_from_epoch(best)


def _last_upgrade() -> tuple[str | None, str | None]:
    """Last `[ALPM] upgraded` timestamp from /var/log/pacman.log as ISO local."""
    path = "/var/log/pacman.log"
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, "cannot read /var/log/pacman.log; last upgrade unknown"
    marker = "[ALPM] upgraded "
    raw_ts: str | None = None
    for line in reversed(text.splitlines()):
        if marker in line and line.startswith("[") and "]" in line:
            raw_ts = line[1:line.index("]")]
            break
    if raw_ts is None:
        return None, None
    iso = _iso_from_pacman(raw_ts)
    if iso is None:
        return None, f"could not parse last upgrade timestamp {raw_ts!r}"
    return iso, None


def _boot_time() -> int | None:
    text = _read_text("/proc/stat") or ""
    for line in text.splitlines():
        if line.startswith("btime "):
            parts = line.split()
            try:
                return int(parts[1])
            except (IndexError, ValueError):
                return None
    return None


def _reboot_required(last_upgrade_iso: str | None) -> bool:
    release = os.uname().release
    if not os.path.isdir(f"/usr/lib/modules/{release}"):
        return True
    if last_upgrade_iso:
        try:
            upgraded = _dt.datetime.fromisoformat(last_upgrade_iso).timestamp()
            boot = _boot_time()
            if boot is not None and upgraded > boot:
                return True
        except Exception:
            pass
    return False


def _updates_compute() -> tuple[dict, list[str]]:
    warnings: list[str] = []
    official = _official_updates(warnings)
    aur = _aur_updates(warnings)
    pacnew = _pacnew_scan()
    last_sync = _last_sync(warnings)
    last_upgrade, lu_warning = _last_upgrade()
    if lu_warning:
        warnings.append(lu_warning)
    data = {
        "official": official,
        "aur": aur,
        "last_sync": last_sync,
        "last_upgrade": last_upgrade,
        "reboot_required": _reboot_required(last_upgrade),
        "pacnew": pacnew,
        "checked_at": core.now_iso(),
    }
    return data, warnings


def _updates_text(data: dict) -> str:
    off = data["official"]["count"]
    aur = data["aur"]["count"]
    def _count(v):
        return "n/a" if v is None else str(v)
    lines = [
        f"Updates  official {_count(off)} · aur {_count(aur)}  (checked {data['checked_at']})",
        f"Last sync {data['last_sync'] or 'n/a'} · last upgrade {data['last_upgrade'] or 'n/a'}"
        f" · reboot required: {'yes' if data['reboot_required'] else 'no'}",
        f"Pacnew   {len(data['pacnew'])} file(s)",
    ]
    for p in data["pacnew"][:10]:
        lines.append(f"  {p}")
    if len(data["pacnew"]) > 10:
        lines.append(f"  … {len(data['pacnew']) - 10} more")
    return "\n".join(lines)


@core.command("updates", help="Pending official/AUR updates, sync/upgrade times, pacnew files (cached 600 s)")
def cmd_updates(argv: list[str], opts: dict) -> dict:
    parser = core.parser("updates", "Pending package updates (cached for 600 s)")
    parser.add_argument("--refresh", action="store_true", help="bypass the 600 s cache")
    args = parser.parse_args(argv)

    data = None
    warnings: list[str] = []
    if not args.refresh:
        cached = core.cache_get(UPDATES_CACHE_KEY, UPDATES_CACHE_TTL)
        required = {"official", "aur", "last_sync", "last_upgrade", "reboot_required", "pacnew", "checked_at"}
        if isinstance(cached, dict) and required.issubset(cached):
            data = cached
            cached_warnings = core.cache_get(UPDATES_WARN_KEY, UPDATES_CACHE_TTL)
            if isinstance(cached_warnings, list):
                warnings = [str(w) for w in cached_warnings]
    if data is None:
        data, warnings = _updates_compute()
        core.cache_put(UPDATES_CACHE_KEY, data)
        core.cache_put(UPDATES_WARN_KEY, warnings)
    return core.result(data, warnings=warnings, text=_updates_text(data))


# ---------------------------------------------------------------- processes

def _split_comm_args(rest: str) -> str:
    """Drop the ps `comm` column from the tail (pid..rss already stripped).

    procps pads `comm` to 14 columns + a separator; a 15-char comm overflows by
    one. comm is at most 15 chars (TASK_COMM_LEN - 1), so slicing around index
    14/15 is reliable even when comm contains spaces ("Isolated Web Co").
    """
    rest = rest.rstrip()
    if len(rest) <= 14:
        return rest.strip()
    i = 14 if rest[14] == " " else 15
    while i < len(rest) and rest[i] == " ":
        i += 1
    args = rest[i:]
    return args if args.strip() else rest.strip()


def _processes_text(data: dict) -> str:
    lines = [f"{'PID':>7} {'USER':<10} {'CPU%':>5} {'MEM%':>5} {'RSS':>9}  COMMAND"]
    for p in data["top"]:
        lines.append(
            f"{p['pid']:>7} {p['user']:<10} {p['cpu_pct']:>5.1f} {p['mem_pct']:>5.1f} "
            f"{core.human_bytes(p['rss_kb'] * 1024):>9}  {p['command']}"
        )
    lines.append(f"{data['total']} processes total, showing {len(data['top'])} by CPU")
    return "\n".join(lines)


@core.command("processes", help="Top processes by CPU usage")
def cmd_processes(argv: list[str], opts: dict) -> dict:
    parser = core.parser("processes", "Snapshot of running processes sorted by CPU")
    parser.add_argument("--top", type=_positive_int, default=12, metavar="N",
                        help="number of processes to return (default 12)")
    args = parser.parse_args(argv)
    warnings: list[str] = []
    r = core.run(
        ["ps", "-eo", "pid,user,pcpu,pmem,rss,comm,args", "--sort=-pcpu", "--no-headers"],
        timeout=5,
    )
    if r.rc != 0:
        warnings.append(f"ps failed (rc {r.rc}): {r.err_short or 'unavailable'}")
        data = {"total": 0, "top": []}
        return core.result(data, warnings=warnings, text="processes unavailable")
    rows: list[dict] = []
    for line in r.lines:
        m = _PS_LINE_RE.match(line)
        if not m:
            continue
        try:
            pid = int(m.group(1))
            cpu_pct = float(m.group(3))
            mem_pct = float(m.group(4))
            rss_kb = int(m.group(5))
        except ValueError:
            continue
        command = _split_comm_args(m.group(6))[:120]
        rows.append({
            "pid": pid,
            "user": m.group(2),
            "cpu_pct": cpu_pct,
            "mem_pct": mem_pct,
            "rss_kb": rss_kb,
            "command": command,
        })
    data = {"total": len(rows), "top": rows[: args.top]}
    return core.result(data, warnings=warnings, text=_processes_text(data))


# ---------------------------------------------------------------- services

def _parse_systemctl_units(output: str) -> list[dict]:
    rows: list[dict] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith(("Legend:", "LOAD", "ACTIVE", "SUB", "To show")):
            continue
        if "loaded units listed" in line:
            continue
        line = line.lstrip("●*• ").strip()
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        unit, load, active, sub = parts[:4]
        description = parts[4].strip() if len(parts) > 4 else ""
        if unit == "UNIT" or ("." not in unit and "@" not in unit):
            continue
        rows.append({"unit": unit, "load": load, "active": active, "sub": sub, "description": description})
    return rows


def _failed_units(scope: str, warnings: list[str]) -> list[dict]:
    argv = ["systemctl"] + (["--user"] if scope == "user" else []) + ["--failed", "--plain", "--no-pager"]
    r = core.run(argv, timeout=5)
    if r.rc != 0:
        err = r.err_short or f"rc {r.rc}"
        if scope == "user":
            warnings.append(f"user systemd manager unavailable: {err}")
        else:
            warnings.append(f"systemctl --failed failed: {err}")
    rows: list[dict] = []
    if r.out.strip():
        for row in _parse_systemctl_units(r.out):
            rows.append({
                "unit": row["unit"],
                "scope": scope,
                "active": row["active"],
                "sub": row["sub"],
                "description": row["description"],
            })
    return rows


def _timer_active_map() -> dict[str, str]:
    r = core.run(["systemctl", "list-units", "--all", "--type=timer", "--plain", "--no-pager"], timeout=5)
    if r.rc != 0:
        return {}
    return {row["unit"]: row["active"] for row in _parse_systemctl_units(r.out) if row["unit"].endswith(".timer")}


def _timer_next_iso(raw: str) -> str | None:
    """`Wed 2026-12-23 00:00:00 CET` -> local ISO-8601 (None for n/a / -)."""
    if not raw or raw in ("n/a", "-"):
        return None
    m = _TIMER_NEXT_PARTS_RE.match(raw)
    if not m:
        return raw if _TIMER_NEXT_RE.match(raw) else None
    try:
        naive = _dt.datetime.strptime(f"{m.group(1)}T{m.group(2)}", "%Y-%m-%dT%H:%M:%S")
        return naive.astimezone().isoformat(timespec="seconds")
    except Exception:
        return raw


def _parse_list_timers(output: str, active_map: dict[str, str]) -> list[dict]:
    timers: list[dict] = []
    for raw in output.splitlines():
        s = raw.strip()
        if not s or s.startswith("NEXT") or "timers listed" in s:
            continue
        if s.startswith("n/a") or s.startswith("-"):
            nxt: str | None = None
            parts = s.split(None, 1)
            after = parts[1] if len(parts) > 1 else ""
        else:
            m = _TIMER_NEXT_RE.match(s)
            if not m:
                continue
            nxt = _timer_next_iso(m.group(0))
            after = s[m.end():]
        um = _TIMER_UNIT_RE.search(after)
        if not um:
            continue
        unit = um.group(1)
        activates = after[um.end():].strip() or None
        active = active_map.get(unit)
        if active is None:
            active = "active" if nxt else "inactive"
        timers.append({
            "unit": unit,
            "scope": "system",
            "next": nxt,
            "active": active,
            "activates": activates,
        })
    return timers


def _parse_enabled_units(output: str) -> list[str]:
    """Parse `systemctl list-unit-files --state=enabled --no-legend --plain`."""
    units: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith("UNIT"):
            continue
        parts = line.split()
        if not parts:
            continue
        unit = parts[0]
        state = parts[1] if len(parts) > 1 else ""
        if state and state != "enabled":
            continue
        if "." not in unit and "@" not in unit:
            continue
        if unit not in units:
            units.append(unit)
    return units


def _parse_show_blocks(output: str) -> list[dict[str, str]]:
    """Parse `systemctl show -p ...` into one dict per blank-line separated block."""
    blocks: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for raw in output.splitlines():
        if not raw.strip():
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        if "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        key = key.strip()
        if key:
            cur[key] = value.strip()
    if cur:
        blocks.append(cur)
    return blocks


def _parse_memory_bytes(raw: object) -> int | None:
    """MemoryCurrent -> bytes; `[not set]`, non-numeric and UINT64_MAX are null."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or not re.fullmatch(r"\d+", text):
        return None
    try:
        value = int(text)
    except ValueError:
        return None
    if value >= (1 << 64) - 1:
        return None
    return value


def _enabled_unit_names(scope: str, warnings: list[str]) -> list[str]:
    argv = ["systemctl"] + (["--user"] if scope == "user" else []) + [
        "list-unit-files", "--state=enabled", "--no-legend", "--plain",
    ]
    r = core.run(argv, timeout=5)
    if r.rc != 0:
        err = r.err_short or f"rc {r.rc}"
        if scope == "user":
            warnings.append(f"user systemd manager unavailable: {err}")
        else:
            warnings.append(f"systemctl list-unit-files failed: {err}")
    return _parse_enabled_units(r.out)


def _show_unit_blocks(scope: str, unit_names: list[str], warnings: list[str]) -> list[dict[str, str]]:
    if not unit_names:
        return []
    argv = ["systemctl"] + (["--user"] if scope == "user" else []) + [
        "show", *unit_names,
        "-p", "Id", "-p", "Description", "-p", "ActiveState", "-p", "MemoryCurrent",
    ]
    r = core.run(argv, timeout=8)
    if r.rc != 0:
        err = r.err_short or f"rc {r.rc}"
        if scope == "user":
            warnings.append(f"systemctl --user show failed: {err}")
        else:
            warnings.append(f"systemctl show failed: {err}")
    return _parse_show_blocks(r.out)


def _boot_services(warnings: list[str]) -> dict:
    """Every enabled system + user unit with current state and cgroup memory charge."""
    units: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for scope in ("system", "user"):
        names = _enabled_unit_names(scope, warnings)
        # `systemctl show getty@.service` is invalid (systemd wants an instance);
        # templates have no own ActiveState/MemoryCurrent, so list them as such.
        show_names = [name for name in names if "@." not in name]
        blocks = _show_unit_blocks(scope, show_names, warnings)
        by_id = {str(b.get("Id")): b for b in blocks if b.get("Id")}
        show_index = {name: i for i, name in enumerate(show_names)}
        for name in names:
            key = (scope, name)
            if key in seen:
                continue
            seen.add(key)
            if "@." in name:
                units.append({
                    "unit": name,
                    "scope": scope,
                    "state": "template",
                    "description": "",
                    "memory_bytes": None,
                })
                continue
            block = by_id.get(name)
            if block is None and len(blocks) == len(show_names):
                block = blocks[show_index[name]]
            block = block or {}
            units.append({
                "unit": name,
                "scope": scope,
                "state": str(block.get("ActiveState") or "unknown"),
                "description": str(block.get("Description") or ""),
                "memory_bytes": _parse_memory_bytes(block.get("MemoryCurrent")),
            })
    units.sort(key=lambda u: (
        u["memory_bytes"] is None,
        -(u["memory_bytes"] or 0),
        u["unit"],
    ))
    total = sum(u["memory_bytes"] for u in units if isinstance(u["memory_bytes"], int))
    return {"units": units, "count": len(units), "total_memory_bytes": total}


def _services_text(data: dict) -> str:
    lines = []
    if data["failed"]:
        lines.append(f"Failed units ({len(data['failed'])}):")
        for u in data["failed"]:
            lines.append(f"  [{u['scope']}] {u['unit']}  {u['active']}/{u['sub']}  {u['description']}")
    else:
        lines.append("Failed units: none")
    lines.append(f"Timers ({len(data['timers'])}):")
    for t in data["timers"]:
        lines.append(f"  {t['unit']:<34} {t['active']:<9} next {t['next'] or 'n/a'}")
    boot = data.get("boot") or {}
    boot_units = boot.get("units") or []
    lines.append(
        f"Boot services ({boot.get('count', len(boot_units))} enabled, "
        f"{core.human_bytes(boot.get('total_memory_bytes', 0))} charged):"
    )
    for u in boot_units:
        mem = core.human_bytes(u.get("memory_bytes"))
        lines.append(
            f"  [{u['scope']}] {u['unit']:<40} {u['state']:<10} {mem:>10}  {u['description']}"
        )
    if not boot_units:
        lines.append("  (none)")
    return "\n".join(lines)


@core.command("services", help="Failed systemd units, timers, and enabled boot services (system + user)")
def cmd_services(argv: list[str], opts: dict) -> dict:
    parser = core.parser("services", "Failed systemd units, timers and enabled boot services")
    parser.parse_args(argv)
    warnings: list[str] = []
    failed: list[dict] = []
    failed.extend(_failed_units("system", warnings))
    failed.extend(_failed_units("user", warnings))
    timers: list[dict] = []
    r = core.run(["systemctl", "list-timers", "--all", "--no-pager"], timeout=5)
    if r.rc != 0:
        warnings.append(f"systemctl list-timers failed (rc {r.rc}): {r.err_short or 'unavailable'}")
    elif r.out.strip():
        timers = _parse_list_timers(r.out, _timer_active_map())
    boot = _boot_services(warnings)
    data = {"failed": failed, "timers": timers, "boot": boot}
    return core.result(data, warnings=warnings, text=_services_text(data))


# ---------------------------------------------------------------- logs

def _parse_journal(output: str, limit: int) -> tuple[int, list[dict]]:
    entries: list[tuple[str, str, str]] = []
    for raw in output.splitlines():
        m = _JOURNAL_LINE_RE.match(raw)
        if not m:
            continue
        ts, _host, ident, msg = m.groups()
        unit = ident.split("[", 1)[0]
        entries.append((ts, unit, msg))
    boot_errors = len(entries)
    tail = entries[-limit:] if limit > 0 else []
    redact = getattr(core, "redact", None)
    recent: list[dict] = []
    for ts, unit, msg in reversed(tail):
        if callable(redact):
            try:
                msg = redact(msg)
            except Exception:
                pass
        recent.append({"ts": ts, "unit": unit, "priority": "err", "message": msg[:200]})
    return boot_errors, recent


def _logs_text(data: dict, source: str) -> str:
    lines = [f"Boot errors: {data['boot_errors']} (source: {source} journal) — {len(data['recent'])} most recent:"]
    for e in data["recent"]:
        lines.append(f"  {e['ts']} {e['unit']}: {e['message'][:120]}")
    return "\n".join(lines)


@core.command("logs", help="Recent boot errors from the journal (newest first, redacted)")
def cmd_logs(argv: list[str], opts: dict) -> dict:
    parser = core.parser("logs", "Recent boot errors from journalctl")
    parser.add_argument("--limit", type=_nonneg_int, default=25, metavar="N",
                        help="number of recent entries to return (default 25)")
    args = parser.parse_args(argv)
    warnings: list[str] = []
    base = ["-p", "3", "-b", "--no-pager", "-o", "short-iso"]
    r = core.run(["journalctl"] + base, timeout=10)
    source = "system"
    if r.rc != 0:
        system_err = r.err_short or f"rc {r.rc}"
        r_user = core.run(["journalctl", "--user"] + base, timeout=10)
        if r_user.rc == 0:
            r = r_user
            source = "user"
            warnings.append(f"system journal unreadable ({system_err}); showing user journal")
        else:
            user_err = r_user.err_short or f"rc {r_user.rc}"
            warnings.append(f"journalctl failed: system: {system_err}; user: {user_err}")
            data = {"boot_errors": 0, "recent": []}
            return core.result(data, warnings=warnings, text="logs unavailable")
    boot_errors, recent = _parse_journal(r.out, args.limit)
    data = {"boot_errors": boot_errors, "recent": recent}
    return core.result(data, warnings=warnings, text=_logs_text(data, source))


# ---------------------------------------------------------------- status detail blocks
#
# Used by `archctl status` (overview.py) to add: specs (CPU/GPU/DMI/block
# devices), users (who + /etc/passwd + wheel admin flag), audio (pactl over
# PipeWire/PulseAudio) and a compact Bluetooth summary. Pure parsing helpers
# are kept side-effect free so tests can feed temp samples; collectors degrade
# to warnings instead of raising.

_ACCOUNT_LIMIT = 40
_NON_LOGIN_SHELLS = {"nologin", "false", "sync", "halt", "shutdown", "git-shell"}
_DMI_FIELDS: tuple[tuple[str, str], ...] = (
    ("sys_vendor", "vendor"),
    ("product_name", "product"),
    ("board_name", "board"),
    ("bios_version", "bios_version"),
    ("bios_date", "bios_date"),
)
_VIRTUAL_BLOCK_PREFIXES = ("loop", "ram", "zram", "sr", "dm-", "md", "fd", "nbd")
_GPU_CLASS_TOKENS = ("vga compatible controller", "3d controller", "display controller")
_LSPCI_MM_RE = re.compile(r'^(\S+)\s+"([^"]*)"\s+"([^"]*)"\s+"([^"]*)"')


def _parse_lscpu(text: str) -> dict:
    """Parse `lscpu` key/value output into {model, vendor, physical_cores, logical_threads}."""
    kv: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        kv[key.strip()] = val.strip()

    def as_int(key: str) -> int | None:
        raw = kv.get(key, "")
        try:
            return int(raw.split()[0])
        except (IndexError, ValueError):
            return None

    model = kv.get("Model name") or kv.get("Model") or ""
    vendor = kv.get("Vendor ID") or None
    sockets = as_int("Socket(s)")
    cores_per_socket = as_int("Core(s) per socket")
    threads_per_core = as_int("Thread(s) per core")
    cpus = as_int("CPU(s)")
    physical: int | None = None
    if cores_per_socket is not None and sockets is not None:
        physical = cores_per_socket * sockets
    elif cpus is not None and threads_per_core:
        physical = cpus // threads_per_core
    logical = cpus
    if logical is None and physical is not None and threads_per_core:
        logical = physical * threads_per_core
    if physical is None and logical is not None:
        physical = logical
    return {
        "model": model,
        "vendor": vendor,
        "physical_cores": physical,
        "logical_threads": logical,
    }


def _parse_cpuinfo(text: str) -> dict:
    """Fallback CPU model + topology from /proc/cpuinfo (used when lscpu is unavailable)."""
    model = ""
    vendors: list[str] = []
    logical = 0
    physical_keys: set[tuple[str, str]] = set()
    physical_ids: set[str] = set()
    cores_field: int | None = None
    cur_phys: str | None = None
    cur_core: str | None = None

    def flush() -> None:
        nonlocal cur_phys, cur_core
        if cur_phys is not None and cur_core is not None:
            physical_keys.add((cur_phys, cur_core))
        cur_phys = None
        cur_core = None

    for line in text.splitlines():
        if not line.strip():
            flush()
            continue
        if ":" not in line:
            continue
        key, val = (p.strip() for p in line.split(":", 1))
        k = key.lower()
        if k == "processor":
            logical += 1
        elif k in ("model name", "hardware") and not model:
            model = val
        elif k == "vendor_id" and val and val not in vendors:
            vendors.append(val)
        elif k == "physical id" and val:
            physical_ids.add(val)
            cur_phys = val
        elif k == "core id" and val:
            cur_core = val
        elif k == "cpu cores" and cores_field is None:
            try:
                cores_field = int(val)
            except ValueError:
                pass
    flush()

    physical: int | None
    if physical_keys:
        physical = len(physical_keys)
    elif cores_field and cores_field > 0:
        physical = cores_field * max(1, len(physical_ids))
    else:
        physical = logical or None
    return {
        "model": model,
        "vendor": vendors[0] if vendors else None,
        "physical_cores": physical,
        "logical_threads": logical or None,
    }


def _parse_lspci_gpus(text: str) -> list[str]:
    """Extract GPU display names from `lspci -mm` output (vendor + device)."""
    gpus: list[str] = []
    for line in text.splitlines():
        m = _LSPCI_MM_RE.match(line.strip())
        if not m:
            continue
        _slot, cls, vendor, device = m.groups()
        if not any(tok in cls.lower() for tok in _GPU_CLASS_TOKENS):
            continue
        name = " ".join(p for p in (vendor.strip(), device.strip()) if p) or cls.strip()
        gpus.append(name)
    return gpus


def _block_devices() -> tuple[int, int]:
    """Physical block device count + total capacity in bytes from /sys/block.

    Virtual devices (loop, ram, zram, dm-*, md, fd, nbd, optical sr*) are
    skipped so dm/LUKS mappings are not counted on top of their physical disk.
    """
    try:
        names = sorted(os.listdir("/sys/block"))
    except OSError:
        return 0, 0
    count = 0
    total = 0
    for name in names:
        if name.startswith(_VIRTUAL_BLOCK_PREFIXES):
            continue
        raw = _read_text(f"/sys/block/{name}/size")
        try:
            sectors = int((raw or "").strip())
        except ValueError:
            continue
        if sectors <= 0:
            continue
        count += 1
        total += sectors * 512
    return count, total


def collect_specs(warnings: list[str]) -> dict:
    """CPU/GPU/DMI/block-device facts for `status.specs`. Never raises."""
    lscpu_out: str | None = None
    if core.which("lscpu") is None:
        warnings.append("lscpu not available; CPU topology derived from /proc/cpuinfo")
    else:
        r = core.run(["lscpu"], timeout=3)
        if r.rc == 0 and r.out.strip():
            lscpu_out = r.out
        else:
            warnings.append(f"lscpu failed (rc {r.rc}): {r.err_short or 'unavailable'}; using /proc/cpuinfo")

    if lscpu_out is not None:
        topo = _parse_lscpu(lscpu_out)
    else:
        topo = _parse_cpuinfo(_read_text("/proc/cpuinfo") or "")
        if not topo["model"] and not topo["logical_threads"]:
            warnings.append("/proc/cpuinfo empty or unreadable; CPU specs unavailable")

    gpus: list[str] = []
    if core.which("lspci") is None:
        warnings.append("lspci not available; GPU names unavailable")
    else:
        r = core.run(["lspci", "-mm"], timeout=3)
        if r.rc == 0:
            gpus = _parse_lspci_gpus(r.out)
        else:
            warnings.append(f"lspci -mm failed (rc {r.rc}): {r.err_short or 'unavailable'}")

    board: dict[str, str | None] = {}
    missing_dmi: list[str] = []
    for sysfs_name, key in _DMI_FIELDS:
        raw = _read_text(f"/sys/class/dmi/id/{sysfs_name}")
        val = raw.strip() if raw is not None else ""
        board[key] = val or None
        if not val:
            missing_dmi.append(sysfs_name)
    if missing_dmi:
        warnings.append("DMI info unavailable: " + ", ".join(missing_dmi))

    disk_count, disk_total = _block_devices()
    if disk_count == 0:
        warnings.append("no physical block devices found in /sys/block")

    return {
        "cpu_model": topo.get("model") or None,
        "cpu_vendor": topo.get("vendor") or None,
        "physical_cores": topo.get("physical_cores"),
        "logical_threads": topo.get("logical_threads"),
        "gpus": gpus,
        "board": board,
        "disk_count": disk_count or None,
        "disk_total": disk_total or None,
    }


def _is_login_shell(shell: str) -> bool:
    """True for interactive login shells; excludes nologin/false/sync/halt/shutdown/git-shell."""
    name = (shell or "").strip().rsplit("/", 1)[-1].lower()
    if not name or name in _NON_LOGIN_SHELLS:
        return False
    return "nologin" not in name


def _parse_wheel(group_text: str, group_name: str = "wheel") -> tuple[int | None, set[str]]:
    """Return (gid, members) for the admin group from /etc/group text."""
    gid: int | None = None
    members: set[str] = set()
    for line in group_text.splitlines():
        parts = line.strip().split(":")
        if len(parts) < 4 or parts[0] != group_name:
            continue
        try:
            gid = int(parts[2])
        except ValueError:
            gid = None
        members = {m.strip() for m in parts[3].split(",") if m.strip()}
        break
    return gid, members


def _parse_passwd_accounts(passwd_text: str, group_text: str = "",
                           limit: int = _ACCOUNT_LIMIT, group_name: str = "wheel") -> dict:
    """Login-shell accounts from /etc/passwd, with admin-group flag from /etc/group.

    The password field is parsed only to be skipped — hashes never leave this
    function. The account list is capped at `limit`; `account_count` reports
    the full number of matching accounts.
    """
    wheel_gid, wheel_members = _parse_wheel(group_text, group_name)
    accounts: list[dict] = []
    total = 0
    for line in passwd_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 7:
            continue
        name, _pw, _uid, gid_s, _gecos, home, shell = fields[:7]
        if not name or not _is_login_shell(shell):
            continue
        try:
            gid = int(gid_s)
        except ValueError:
            gid = None
        admin = name in wheel_members or (wheel_gid is not None and gid == wheel_gid)
        total += 1
        if len(accounts) < limit:
            accounts.append({"name": name, "home": home, "shell": shell, "admin": admin})
    return {
        "accounts": accounts,
        "account_count": total,
        "accounts_truncated": total > len(accounts),
    }


_WHO_ISO_RE = re.compile(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})(?::(\d{2}))?")
_WHO_CTIME_RE = re.compile(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2})(?::(\d{2}))?\b")
_WHO_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}


def _parse_who(text: str, now: _dt.datetime | None = None) -> list[dict]:
    """Parse `who` output into [{user, tty, login_at (ISO local), remote}].

    Handles both ISO timestamps (`2026-12-22 18:44`, en_GB locale) and the
    POSIX/C-locale form (`Dec 22 18:44`), where the year is inferred relative
    to `now` (default: current local time).
    """
    now = now or _dt.datetime.now()
    sessions: list[dict] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        head = line.split(None, 2)
        if len(head) < 3:
            continue
        user, tty, rest = head[0], head[1], head[2]
        remote: str | None = None
        m_remote = re.search(r"\(([^()]*)\)\s*$", rest)
        if m_remote:
            remote = m_remote.group(1).strip() or None
            rest = rest[:m_remote.start()].strip()

        parsed_dt: _dt.datetime | None = None
        m = _WHO_ISO_RE.search(rest)
        if m:
            stamp = f"{m.group(1)}T{m.group(2)}" + (f":{m.group(3)}" if m.group(3) else "")
            try:
                parsed_dt = _dt.datetime.fromisoformat(stamp)
            except ValueError:
                parsed_dt = None
        if parsed_dt is None:
            mc = _WHO_CTIME_RE.search(rest)
            if mc:
                month = _WHO_MONTHS.get(mc.group(1))
                try:
                    if month is not None:
                        hh, mm = (int(x) for x in mc.group(3).split(":"))
                        parsed_dt = _dt.datetime(now.year, month, int(mc.group(2)), hh, mm,
                                                 int(mc.group(4) or 0))
                        if parsed_dt > now + _dt.timedelta(days=1):
                            parsed_dt = parsed_dt.replace(year=now.year - 1)
                except ValueError:
                    parsed_dt = None

        login_at = parsed_dt.isoformat(timespec="seconds") if parsed_dt is not None else rest
        sessions.append({"user": user, "tty": tty, "login_at": login_at, "remote": remote})
    return sessions


def _current_user() -> str:
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return os.environ.get("USER", "")


def collect_users(warnings: list[str]) -> dict:
    """Current user, `who` sessions, login-shell accounts and wheel-admin flag."""
    current = _current_user()

    sessions: list[dict] = []
    if core.which("who") is None:
        warnings.append("who not available; login sessions unavailable")
    else:
        r = core.run(["who"], timeout=3)
        if r.rc == 0:
            sessions = _parse_who(r.out)
        else:
            warnings.append(f"who failed (rc {r.rc}): {r.err_short or 'unavailable'}")

    passwd_text = _read_text("/etc/passwd")
    if passwd_text is None:
        warnings.append("/etc/passwd unreadable; login-shell accounts unavailable")
        passwd_text = ""
    group_text = _read_text("/etc/group")
    if group_text is None:
        warnings.append("/etc/group unreadable; admin (wheel) membership unknown")
        group_text = ""

    parsed = _parse_passwd_accounts(passwd_text, group_text)
    wheel_gid, wheel_members = _parse_wheel(group_text)
    is_admin = current in wheel_members
    if not is_admin and wheel_gid is not None:
        # Current user may fall outside the capped list: check primary gid directly.
        for line in passwd_text.splitlines():
            fields = line.split(":")
            if len(fields) >= 4 and fields[0] == current:
                try:
                    is_admin = int(fields[3]) == wheel_gid
                except ValueError:
                    pass
                break

    return {
        "current": current,
        "is_admin": bool(is_admin),
        "admin_group": "wheel",
        "sessions": sessions,
        "accounts": parsed["accounts"],
        "account_count": parsed["account_count"],
        "accounts_truncated": parsed["accounts_truncated"],
    }


def _pactl_volume_percent(volume) -> int | None:
    """Average channel volume from a pactl JSON `volume` object, clamped 0-100."""
    values: list[float] = []
    if isinstance(volume, dict):
        for chan in volume.values():
            if not isinstance(chan, dict):
                continue
            raw = chan.get("value_percent")
            if isinstance(raw, str):
                try:
                    values.append(float(raw.strip().rstrip("%")))
                except ValueError:
                    continue
            elif isinstance(raw, (int, float)):
                values.append(float(raw))
    elif isinstance(volume, (int, float)):
        values.append(float(volume))
    if not values:
        return None
    return int(round(max(0.0, min(100.0, sum(values) / len(values)))))


def _parse_pactl_json(text: str):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def _parse_pactl_info(text: str) -> dict:
    """Parse `pactl --format json info` into server + default device names."""
    data = _parse_pactl_json(text)
    if not isinstance(data, dict):
        return {}
    return {
        "server_name": data.get("server_name") or None,
        "server_version": data.get("server_version") or None,
        "default_sink_name": data.get("default_sink_name") or None,
        "default_source_name": data.get("default_source_name") or None,
    }


def _parse_pactl_devices(text: str) -> list[dict] | None:
    """Parse `pactl --format json list sinks|sources` into compact device dicts.

    Returns None when the JSON cannot be parsed (distinct from a valid empty list).
    """
    data = _parse_pactl_json(text)
    if not isinstance(data, list):
        return None
    devices: list[dict] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            continue
        props = entry.get("properties") if isinstance(entry.get("properties"), dict) else {}
        desc = entry.get("description") or props.get("device.description") or name
        devices.append({
            "name": name,
            "description": str(desc),
            "volume_percent": _pactl_volume_percent(entry.get("volume")),
            "mute": bool(entry.get("mute")),
        })
    return devices


def _pick_default_device(devices: list[dict], name: str | None) -> dict | None:
    if not name:
        return None
    for dev in devices:
        if dev.get("name") == name:
            return dev
    return None


def _proc_names() -> set[str]:
    """Process comm names from /proc (cheap, no subprocess)."""
    names: set[str] = set()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return names
    for entry in entries:
        if not entry.isdigit():
            continue
        raw = _read_text(f"/proc/{entry}/comm")
        if raw:
            names.add(raw.strip())
    return names


def collect_audio(warnings: list[str]) -> dict:
    """PipeWire/PulseAudio summary via `pactl --format json`; never raises."""
    procs = _proc_names()
    pipewire = "pipewire" in procs or "pipewire-pulse" in procs
    data: dict = {
        "available": False,
        "server_name": None,
        "server_version": None,
        "default_sink": None,
        "default_source": None,
        "sink_count": 0,
        "source_count": 0,
        "pipewire": pipewire,
        "wireplumber": "wireplumber" in procs,
    }
    if core.which("pactl") is None:
        warnings.append("pactl not available (pipewire-pulse/pulseaudio); audio status unavailable")
        return data

    info_r = core.run(["pactl", "--format", "json", "info"], timeout=3)
    if info_r.rc != 0:
        warnings.append(f"pactl info failed (rc {info_r.rc}): {info_r.err_short or 'audio server unavailable'}")
        return data
    info = _parse_pactl_info(info_r.out)
    if not info:
        warnings.append("pactl info returned unparseable output")
        return data

    sinks: list[dict] = []
    sources: list[dict] = []
    sinks_r = core.run(["pactl", "--format", "json", "list", "sinks"], timeout=3)
    if sinks_r.rc != 0:
        warnings.append(f"pactl list sinks failed (rc {sinks_r.rc}): {sinks_r.err_short or 'unavailable'}")
    else:
        parsed_sinks = _parse_pactl_devices(sinks_r.out)
        if parsed_sinks is None:
            warnings.append("pactl list sinks returned unparseable output")
        else:
            sinks = parsed_sinks
    sources_r = core.run(["pactl", "--format", "json", "list", "sources"], timeout=3)
    if sources_r.rc != 0:
        warnings.append(f"pactl list sources failed (rc {sources_r.rc}): {sources_r.err_short or 'unavailable'}")
    else:
        parsed_sources = _parse_pactl_devices(sources_r.out)
        if parsed_sources is None:
            warnings.append("pactl list sources returned unparseable output")
        else:
            sources = parsed_sources

    default_sink = _pick_default_device(sinks, info.get("default_sink_name"))
    default_source = _pick_default_device(sources, info.get("default_source_name"))
    if info.get("default_sink_name") and default_sink is None:
        warnings.append(f"default sink {info['default_sink_name']!r} not found in pactl list sinks")
    if info.get("default_source_name") and default_source is None:
        warnings.append(f"default source {info['default_source_name']!r} not found in pactl list sources")

    data.update({
        "available": True,
        "server_name": info.get("server_name"),
        "server_version": info.get("server_version"),
        "default_sink": default_sink,
        "default_source": default_source,
        "sink_count": len(sinks),
        "source_count": len(sources),
        "pipewire": pipewire,
        "wireplumber": "wireplumber" in procs,
    })
    return data


def collect_bluetooth(warnings: list[str]) -> dict:
    """Compact Bluetooth summary for `status`; delegates to network.bluetooth_info()."""
    from . import network

    info, w = network.bluetooth_info()
    warnings.extend(w)
    connected = [str(d.get("name")) for d in (info.get("connected") or [])
                 if isinstance(d, dict) and d.get("name")]
    return {
        "powered": bool(info.get("powered")),
        "discoverable": info.get("discoverable"),
        "connected": connected,
        "connected_count": int(info.get("connected_count") or len(connected)),
        "paired_count": int(info.get("paired_count") or 0),
    }
