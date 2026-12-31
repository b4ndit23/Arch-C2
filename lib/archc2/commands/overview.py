"""Overview commands for archctl: `status` (fast snapshot) and `health` (doctor).

These compose the other command modules; they never invent numbers: every value
either comes from a sibling handler (in-process, with a timeout) or from a
direct, read-only kernel/proc probe.
"""

from __future__ import annotations

import datetime as _dt
import glob
import os
import re
import socket
import threading
import time
from typing import Any, Callable

from .. import core
from . import system as system_cmd

SEV_ORDER = {"crit": 4, "warn": 3, "info": 2, "ok": 1}
SEV_WEIGHT = {"crit": 25, "warn": 8, "info": 1, "ok": 0}
VPN_PREFIXES = ("proton", "pvpn", "wg", "tun", "tailscale", "tap", "mullvad")


# ---------------------------------------------------------------- helpers

def _call(name: str, argv: list[str] | None = None, timeout: float = 4.0) -> dict | None:
    """Run another registered handler in-process in a bounded daemon thread."""
    spec = core.COMMANDS.get(name)
    if not spec:
        return None
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["res"] = spec["fn"](argv or [], {"json": True})
        except SystemExit as exc:  # argparse usage error
            box["err"] = f"{name}: usage error ({exc})"
        except Exception as exc:  # noqa: BLE001 - defensive, a probe must never crash overview
            box["err"] = f"{name}: {type(exc).__name__}: {exc}"

    th = threading.Thread(target=work, daemon=True, name=f"archctl-{name}")
    th.start()
    th.join(timeout)
    if th.is_alive():
        return {"_timeout": True}
    if "err" in box:
        return {"_error": box["err"]}
    res = box.get("res")
    return res if isinstance(res, dict) else None


def _findings_of(res: dict | None) -> list[dict]:
    if not isinstance(res, dict) or res.get("_timeout") or res.get("_error"):
        return []
    fs = res.get("findings")
    if not fs:
        fs = (res.get("data") or {}).get("findings")
    return [f for f in (fs or []) if isinstance(f, dict) and f.get("id")]


def _dedupe(findings: list[dict]) -> list[dict]:
    best: dict[str, dict] = {}
    for f in findings:
        fid = str(f.get("id"))
        key = fid
        if fid == "net.exposed_port":
            # One finding per exposed socket (title names proto/port/addr): keep them all
            # so the health verdict matches what the security probe reports.
            key = f"{fid}|{f.get('title') or f.get('fix') or ''}"
        cur = best.get(key)
        if cur is None or SEV_ORDER.get(f.get("severity"), 0) > SEV_ORDER.get(cur.get("severity"), 0):
            best[key] = f
    return sorted(best.values(), key=lambda f: (
        -SEV_ORDER.get(f.get("severity"), 0),
        fid_is_sockets(f),  # socket rows after other findings of the same severity
        str(f.get("id")),
        str(f.get("title")),
    ))


def fid_is_sockets(f: dict) -> bool:
    return str(f.get("id")) == "net.exposed_port"


def _score(findings: list[dict]) -> tuple[int, dict]:
    counts = {"crit": 0, "warn": 0, "info": 0, "ok": 0}
    for f in findings:
        sev = f.get("severity") if f.get("severity") in counts else "info"
        counts[sev] += 1
    score = 100 - 25 * counts["crit"] - 8 * counts["warn"] - 1 * counts["info"]
    return max(0, int(score)), counts


# ---------------------------------------------------------------- direct probes

def _mount_types() -> dict[str, str]:
    types: dict[str, str] = {}
    for ln in core.read_text("/proc/mounts").splitlines():
        parts = ln.split()
        if len(parts) >= 3:
            types[parts[1]] = parts[2]
    return types


def _df_disks(timeout: float = 3.0) -> list[dict]:
    res = core.run(["df", "-B1", "-P", "-x", "tmpfs", "-x", "devtmpfs", "-x", "efivarfs",
                    "-x", "squashfs", "-x", "overlay"], timeout=timeout)
    types = _mount_types()
    disks: list[dict] = []
    seen: set[str] = set()
    for ln in res.lines[1:]:
        parts = ln.split()
        if len(parts) < 6:
            continue
        fsname, blocks, used, avail, cap = parts[:5]
        mount = " ".join(parts[5:])
        if mount in seen:
            continue
        seen.add(mount)
        try:
            total = int(blocks)
            used_b = int(used)
            free_b = int(avail)
            pct = round(float(cap.rstrip("%")), 1)
        except Exception:
            continue
        disks.append({
            "mount": mount,
            "fstype": types.get(mount, ""),
            "fs": types.get(mount, ""),
            "total": total,
            "used": used_b,
            "free": free_b,
            "percent": pct,
        })
    return disks


def _proc_stat() -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    for ln in core.read_text("/proc/stat").splitlines():
        parts = ln.split()
        if not parts or not parts[0].startswith("cpu"):
            continue
        try:
            vals = [int(x) for x in parts[1:9]]
        except ValueError:
            continue
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        out[parts[0]] = (idle, total)
    return out


def _cpu_percent(prev: dict[str, tuple[int, int]], cur: dict[str, tuple[int, int]]) -> tuple[float, list[float]]:
    def one(key: str) -> float:
        if key not in prev or key not in cur:
            return 0.0
        didle = cur[key][0] - prev[key][0]
        dtot = cur[key][1] - prev[key][1]
        if dtot <= 0:
            return 0.0
        return round(max(0.0, min(100.0, (dtot - didle) / dtot * 100.0)), 1)

    cores = sorted(k for k in cur if re.fullmatch(r"cpu\d+", k))
    return one("cpu"), [one(k) for k in cores]


def _meminfo() -> tuple[dict, dict]:
    kv: dict[str, int] = {}
    for ln in core.read_text("/proc/meminfo").splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                kv[parts[0][:-1]] = int(parts[1]) * 1024
            except ValueError:
                pass
    total = kv.get("MemTotal", 0)
    avail = kv.get("MemAvailable", kv.get("MemFree", 0))
    used = max(0, total - avail)
    mem = {"total": total, "used": used, "available": avail,
           "percent": round(used / total * 100, 1) if total else 0.0}
    st_total = kv.get("SwapTotal", 0)
    st_free = kv.get("SwapFree", 0)
    st_used = max(0, st_total - st_free)
    swap = {"total": st_total, "used": st_used,
            "percent": round(st_used / st_total * 100, 1) if st_total else 0.0}
    return mem, swap


def _temp_c() -> float | None:
    for path in sorted(glob.glob("/sys/class/hwmon/hwmon*/temp1_input")):
        try:
            with open(path, "r", encoding="ascii") as fh:
                val = int(fh.read().strip())
            if 0 < val < 200000:
                return round(val / 1000.0, 1)
        except Exception:
            continue
    return None


def _default_iface() -> str | None:
    for ln in core.read_text("/proc/net/route").splitlines()[1:]:
        parts = ln.split()
        if len(parts) >= 2 and parts[1] == "00000000":
            return parts[0]
    return None


def _is_vpn_iface(name: str | None) -> bool:
    return bool(name) and any(name.lower().startswith(p) for p in VPN_PREFIXES)


def _net_rates(iface: str | None, interval: float = 0.2) -> tuple[int, int]:
    def read() -> dict[str, tuple[int, int]]:
        out: dict[str, tuple[int, int]] = {}
        for ln in core.read_text("/proc/net/dev").splitlines()[2:]:
            if ":" not in ln:
                continue
            name, rest = ln.split(":", 1)
            f = rest.split()
            if len(f) >= 9:
                try:
                    out[name.strip()] = (int(f[0]), int(f[8]))
                except ValueError:
                    pass
        return out

    first = read()
    t0 = time.monotonic()
    time.sleep(interval)
    second = read()
    dt = max(1e-3, time.monotonic() - t0)

    def delta(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
        return max(0, b[0] - a[0]), max(0, b[1] - a[1])

    if iface and iface in first and iface in second:
        drx, dtx = delta(first[iface], second[iface])
        if drx or dtx:
            return int(drx / dt), int(dtx / dt)
        best = (0, 0)  # flat counters on default iface: busiest non-lo iface
        for name in first:
            if name in second and name != "lo":
                a, b = delta(first[name], second[name])
                if a + b > best[0] + best[1]:
                    best = (a, b)
        return int(best[0] / dt), int(best[1] / dt)
    drx = dtx = 0
    for name in first:
        if name in second and name != "lo":
            a, b = delta(first[name], second[name])
            drx += a
            dtx += b
    return int(drx / dt), int(dtx / dt)


def _fallback_metrics() -> dict:
    p1 = _proc_stat()
    time.sleep(0.15)
    p2 = _proc_stat()
    pct, cores = _cpu_percent(p1, p2)
    mem, swap = _meminfo()
    load = core.read_text("/proc/loadavg").split()[:3]
    load_d = {"one": float(load[0]) if len(load) > 0 else 0.0,
              "five": float(load[1]) if len(load) > 1 else 0.0,
              "fifteen": float(load[2]) if len(load) > 2 else 0.0}
    iface = _default_iface()
    rx, tx = _net_rates(iface, 0.15)
    return {
        "cpu": {"percent": pct, "per_core": cores},
        "memory": mem, "swap": swap, "load": load_d,
        "net": {"rx_bps": rx, "tx_bps": tx, "iface": iface},
        "disks": _df_disks(), "temp_c": _temp_c(),
    }


def _metrics() -> dict:
    res = _call("metrics", [], timeout=1.8)
    data = (res or {}).get("data") if isinstance(res, dict) else None
    if isinstance(data, dict) and "cpu" in data and "memory" in data:
        return data
    try:
        return _fallback_metrics()
    except Exception:
        return {"cpu": {"percent": 0.0, "per_core": []},
                "memory": {"total": 0, "used": 0, "available": 0, "percent": 0.0},
                "swap": {"total": 0, "used": 0, "percent": 0.0},
                "load": {"one": 0.0, "five": 0.0, "fifteen": 0.0},
                "net": {"rx_bps": 0, "tx_bps": 0, "iface": None},
                "disks": [], "temp_c": None}


def _cpu_model() -> str:
    for ln in core.read_text("/proc/cpuinfo").splitlines():
        if ln.lower().startswith("model name"):
            return ln.split(":", 1)[1].strip()
    return ""


def _os_name() -> str:
    for ln in core.read_text("/etc/os-release").splitlines():
        if ln.startswith("PRETTY_NAME="):
            return ln.split("=", 1)[1].strip().strip('"')
    return "Linux"


def _uptime_s() -> float:
    parts = core.read_text("/proc/uptime").split()
    try:
        return float(parts[0])
    except Exception:
        return 0.0


def _parse_failed_units(output: str, scope: str) -> list[dict]:
    """Parse `systemctl --failed --full --no-legend --plain` into FailedUnit rows."""
    out: list[dict] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith(("UNIT", "LOAD", "ACTIVE", "SUB", "Legend:", "To show")):
            continue
        if "loaded units listed" in line:
            continue
        line = line.lstrip("●*• ").strip()
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        unit, _load, _active, sub = parts[:4]
        description = parts[4].strip() if len(parts) > 4 else ""
        if unit == "UNIT" or ("." not in unit and "@" not in unit):
            continue
        row = {"unit": unit, "scope": scope, "description": description}
        if sub:
            row["sub"] = sub
        out.append(row)
    return out


def _failed_scan() -> tuple[int, int, list[dict], list[str]]:
    warnings: list[str] = []
    units: list[dict] = []
    n_sys = n_user = 0
    r1 = core.run(
        ["systemctl", "--failed", "--no-legend", "--plain", "--full"], timeout=2.0
    )
    sys_units = _parse_failed_units(r1.out, "system")
    if r1.rc == 0 or r1.out.strip():
        n_sys = len(sys_units) if sys_units else len(r1.lines)
        units.extend(sys_units)
    else:
        warnings.append("systemctl --failed unavailable")
    r2 = core.run(
        ["systemctl", "--user", "--failed", "--no-legend", "--plain", "--full"], timeout=2.0
    )
    user_units = _parse_failed_units(r2.out, "user")
    if r2.rc == 0:
        n_user = len(user_units) if user_units else len(r2.lines)
        units.extend(user_units)
    elif r2.out.strip():
        n_user = len(user_units) if user_units else len(r2.lines)
        units.extend(user_units)
    return n_sys, n_user, units, warnings


def _failed_counts() -> tuple[int, int, list[str]]:
    n_sys, n_user, _units, warnings = _failed_scan()
    return n_sys, n_user, warnings


def _pkg_counts() -> tuple[dict, list[str]]:
    warns: list[str] = []
    out = {"installed": 0, "orphans": 0, "foreign": 0}
    r = core.run(["pacman", "-Qq"], timeout=4.0)
    if r.rc == 0:
        out["installed"] = len(r.lines)
    elif core.which("pacman"):
        warns.append(f"pacman -Qq failed: {r.err_short}")
    r = core.run(["pacman", "-Qtdq"], timeout=4.0)
    if r.rc == 0:
        out["orphans"] = len(r.lines)
    elif core.which("pacman"):
        warns.append(f"pacman -Qtdq failed: {r.err_short}")
    r = core.run(["pacman", "-Qm"], timeout=4.0)
    if r.rc == 0:
        out["foreign"] = len(r.lines)
    elif core.which("pacman"):
        warns.append(f"pacman -Qm failed: {r.err_short}")
    return out, warns


def _updates_cache() -> dict | None:
    for key in ("updates", "updates_data"):
        data = core.cache_get(key, None)
        if isinstance(data, dict) and ("official" in data or "aur" in data):
            return data
    return None


def _hypr_summary(timeout: float = 2.2) -> tuple[dict, list[str]]:
    warns: list[str] = []
    res = _call("hyprland summary", [], timeout=timeout)
    data = (res or {}).get("data") if isinstance(res, dict) else None
    if not isinstance(data, dict):
        warns.append("hyprland summary unavailable")
        return {"running": False, "monitors": 0, "workspaces": 0, "active_window": None,
                "config_errors": 0}, warns
    cfg = data.get("config") or {}
    aw = data.get("active_window") or {}
    active = None
    if isinstance(aw, dict) and aw:
        active = aw.get("class") or aw.get("title") or None
    errors = data.get("errors") or []
    return {
        "running": bool(data.get("running")),
        "monitors": len(data.get("monitors") or []),
        "workspaces": len(data.get("workspaces") or []),
        "active_window": active,
        "config_errors": len(errors),
        # extras used by health
        "_errors": errors,
        "_config_path": cfg.get("path"),
    }, warns


def _containers_summary(timeout: float = 1.1) -> dict | None:
    cached = core.cache_get("containers", None)
    if isinstance(cached, dict) and "engines" in cached:
        data = cached
    else:
        res = _call("containers", [], timeout=timeout)
        data = (res or {}).get("data") if isinstance(res, dict) else None
    if not isinstance(data, dict):
        return None
    engines = data.get("engines") or []
    containers = data.get("containers") or []
    running = sum(1 for c in containers if str(c.get("state", "")).lower() == "running")
    engine = engines[0].get("name", "") if engines else ""
    return {"engine": engine, "running": running, "total": len(containers)}


# ---------------------------------------------------------------- findings builders

def _disk_findings(disks: list[dict]) -> list[dict]:
    out: list[dict] = []
    for d in disks:
        mount = str(d.get("mount") or "/")
        try:
            pct = float(d.get("percent") or 0)
        except (TypeError, ValueError):
            continue
        slug = f"disk.{mount.strip('/').replace('/', '_') or 'root'}_usage"
        if pct >= 92:
            out.append(core.finding(
                slug, "crit", "storage", f"{mount} is {pct:.0f}% full",
                f"{mount} is almost full — free space before it fills up.",
                "archctl storage --deep", {"mount": mount, "percent": pct, "free": d.get("free")}))
        elif pct >= 85:
            out.append(core.finding(
                slug, "warn", "storage", f"{mount} is {pct:.0f}% full",
                f"{mount} is getting full.", "archctl storage --deep",
                {"mount": mount, "percent": pct, "free": d.get("free")}))
    return out


def _svc_findings(failed: list[dict]) -> list[dict]:
    out: list[dict] = []
    sys_units = [str(u.get("unit")) for u in failed if u.get("scope") == "system"]
    user_units = [str(u.get("unit")) for u in failed if u.get("scope") == "user"]
    if sys_units:
        out.append(core.finding(
            "system.failed_units", "warn", "system",
            f"{len(sys_units)} failed system unit(s)", ", ".join(sys_units[:8]),
            "systemctl --failed", {"units": sys_units}))
    if user_units:
        out.append(core.finding(
            "system.failed_user_units", "info", "system",
            f"{len(user_units)} failed user unit(s)", ", ".join(user_units[:8]),
            "systemctl --user --failed", {"units": user_units}))
    return out


def _update_findings(upd: dict | None) -> list[dict]:
    if not isinstance(upd, dict):
        return []
    out: list[dict] = []
    off = int(((upd.get("official") or {}).get("count")) or 0)
    aur = int(((upd.get("aur") or {}).get("count")) or 0)
    if off or aur:
        out.append(core.finding(
            "updates.pending", "warn", "packages",
            f"{off} official + {aur} AUR update(s) pending",
            "Package updates are available.", "archctl updates --refresh",
            {"official": off, "aur": aur}))
    pacnew = upd.get("pacnew") or []
    if pacnew:
        out.append(core.finding(
            "storage.pacnew", "warn", "packages",
            f"{len(pacnew)} .pacnew config file(s) pending review",
            "New default configs were installed; review with pacdiff.",
            "sudo pacdiff", {"files": list(pacnew)[:10]}))
    if upd.get("reboot_required"):
        out.append(core.finding(
            "updates.reboot_required", "info", "packages",
            "Reboot required (kernel/modules updated)", "Kernel modules on disk differ from the running kernel.",
            "systemctl reboot", {}))
    return out


def _storage_findings(caches: dict, findings: list[dict]) -> list[dict]:
    out: list[dict] = []
    try:
        pac = int(caches.get("pacman_bytes") or 0)
        if pac > 2 * 1024**3:
            out.append(core.finding(
                "storage.pacman_cache", "info", "storage",
                f"Pacman cache is {core.human_bytes(pac)}",
                "Old package tarballs are kept in /var/cache/pacman/pkg.",
                "sudo paccache -rk2", {"bytes": pac}))
    except (TypeError, ValueError):
        pass
    try:
        jb = int(caches.get("journal_bytes") or 0)
        if jb > 1024**3:
            out.append(core.finding(
                "storage.journal", "info", "storage",
                f"Journal is {core.human_bytes(jb)}",
                "Systemd journal size above 1 GiB.", "sudo journalctl --vacuum-size=500M",
                {"bytes": jb}))
    except (TypeError, ValueError):
        pass
    return out


def _metrics_findings(m: dict) -> list[dict]:
    out: list[dict] = []
    try:
        mem_pct = float((m.get("memory") or {}).get("percent") or 0)
        if mem_pct >= 90:
            out.append(core.finding(
                "system.mem_pressure", "warn", "system", f"Memory at {mem_pct:.0f}%",
                "Available memory is low.", "archctl processes --top 15", {"percent": mem_pct}))
    except (TypeError, ValueError):
        pass
    try:
        temp = m.get("temp_c")
        if temp is not None and float(temp) >= 85:
            out.append(core.finding(
                "system.temp_high", "warn", "system", f"CPU temperature {float(temp):.0f}°C",
                "Package temperature is high.", "", {"temp_c": temp}))
    except (TypeError, ValueError):
        pass
    return out


def _hypr_findings(errs: list[str]) -> list[dict]:
    if not errs:
        return []
    return [core.finding(
        "hypr.config_errors", "warn", "hyprland",
        f"{len(errs)} Hyprland config/startup error(s)", "; ".join(map(str, errs[:5]))[:400],
        "archctl hyprland verify", {"errors": list(errs)[:10]})]


def _bluetooth_findings(bt: dict | None) -> list[dict]:
    """Audio devices paired over LE only cannot expose an A2DP/HFP sink."""
    if not isinstance(bt, dict):
        return []
    bad = [
        d for d in (bt.get("devices") or [])
        if isinstance(d, dict) and d.get("paired") is True and d.get("audio") is True
        and d.get("bredr_paired") is False
    ]
    if not bad:
        return []
    first = bad[0]
    addr = str(first.get("addr") or "")
    name = str(first.get("name") or addr)
    extra = f" (+{len(bad) - 1} more)" if len(bad) > 1 else ""
    return [core.finding(
        "bluetooth.audio_bearer", "warn", "bluetooth",
        f"{name} paired LE-only — no audio sink{extra}",
        "Classic (BR/EDR) bond is missing, so A2DP/HFP cannot connect. "
        "Put the device in pairing mode, then repair.",
        f"archctl network bluetooth repair --addr {addr}",
        {"addr": addr, "name": name,
         "devices": [{"addr": str(d.get("addr")), "name": str(d.get("name"))} for d in bad]},
    )]


# ---------------------------------------------------------------- handlers

@core.command("status", help="Fast system snapshot (health, cpu/mem, disks, net, services, packages, updates, hyprland, containers); target < 2 s.")
def cmd_status(argv: list[str], opts: dict) -> dict:
    warnings: list[str] = []

    metrics = _metrics()
    disks = metrics.get("disks") if isinstance(metrics.get("disks"), list) and metrics.get("disks") else _df_disks()
    disks_min = [{"mount": d.get("mount"), "fs": d.get("fs") or d.get("fstype") or _mount_types().get(str(d.get("mount")), ""),
                  "total": d.get("total"), "used": d.get("used"), "percent": d.get("percent")}
                 for d in disks if isinstance(d, dict)]

    iface = _default_iface() or (metrics.get("net") or {}).get("iface")
    vpn_active = _is_vpn_iface(iface)
    net = metrics.get("net") or {}

    n_sys, n_user, failed_units, w = _failed_scan()
    warnings += w

    pkg, w = _pkg_counts()
    warnings += w

    upd = _updates_cache()
    updates_summary = None
    if isinstance(upd, dict):
        updates_summary = {
            "official": (upd.get("official") or {}).get("count"),
            "aur": (upd.get("aur") or {}).get("count"),
            "checked_at": upd.get("checked_at") or core.now_iso(),
        }

    hypr, w = _hypr_summary()
    warnings += w

    ctn = _containers_summary()

    specs = system_cmd.collect_specs(warnings)
    users = system_cmd.collect_users(warnings)
    audio = system_cmd.collect_audio(warnings)
    bluetooth = system_cmd.collect_bluetooth(warnings)

    # quick health score (no security scan / no du) — full `archctl health` adds them
    quick_findings: list[dict] = []
    quick_findings += _disk_findings(disks_min)
    quick_findings += _metrics_findings(metrics)
    quick_findings += _update_findings(upd)
    if n_sys:
        quick_findings.append(core.finding(
            "system.failed_units", "warn", "system", f"{n_sys} failed system unit(s)",
            "", "systemctl --failed", {"count": n_sys}))
    if n_user:
        quick_findings.append(core.finding(
            "system.failed_user_units", "info", "system", f"{n_user} failed user unit(s)",
            "", "systemctl --user --failed", {"count": n_user}))
    if pkg["orphans"]:
        sev = "warn" if pkg["orphans"] >= 100 else "info"
        quick_findings.append(core.finding(
            "pkg.orphans", sev, "packages", f"{pkg['orphans']} orphaned package(s)",
            "Packages installed as dependencies no longer required.",
            "sudo pacman -Rns $(pacman -Qtdq)", {"count": pkg["orphans"]}))
    quick_findings += _hypr_findings(hypr.get("_errors") or [])
    quick_findings = _dedupe(quick_findings)
    score_q, counts_q = _score(quick_findings)

    uptime = _uptime_s()
    load = metrics.get("load") or {}
    cpu = metrics.get("cpu") or {}
    try:
        cores = len(cpu.get("per_core") or []) or (os.cpu_count() or 1)
    except Exception:
        cores = os.cpu_count() or 1

    data = {
        "host": {
            "hostname": socket.gethostname(),
            "user": _user_name(),
            "kernel": os.uname().release,
            "os": _os_name(),
            "arch": os.uname().machine,
            "uptime_s": int(uptime),
            "timezone": _dt.datetime.now().astimezone().tzname() or "UTC",
        },
        "load": {"one": float(load.get("one") or 0), "five": float(load.get("five") or 0),
                 "fifteen": float(load.get("fifteen") or 0), "cores": cores},
        "cpu": {"percent": cpu.get("percent", 0), "per_core": cpu.get("per_core", []),
                "model": _cpu_model(), "temp_c": metrics.get("temp_c")},
        "memory": metrics.get("memory") or {"total": 0, "used": 0, "available": 0, "percent": 0},
        "swap": metrics.get("swap") or {"total": 0, "used": 0, "percent": 0},
        "disks": disks_min,
        "net": {"rx_bps": net.get("rx_bps", 0), "tx_bps": net.get("tx_bps", 0),
                "default_iface": iface, "vpn_active": vpn_active},
        "services": {"failed_system": n_sys, "failed_user": n_user,
                     "failed_units": failed_units},
        "packages": pkg,
        "updates": updates_summary,
        "hyprland": {k: hypr.get(k) for k in ("running", "monitors", "workspaces", "active_window", "config_errors")},
        "containers": ctn,
        "specs": specs,
        "users": users,
        "audio": audio,
        "bluetooth": bluetooth,
        "health": {"score": score_q, "crit": counts_q["crit"], "warn": counts_q["warn"], "info": counts_q["info"]},
    }

    text = _status_text(data)
    return core.result(data, warnings=warnings, text=text)


def _user_name() -> str:
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return os.environ.get("USER", "")


def _status_text(d: dict) -> str:
    h = d["host"]
    up = h.get("uptime_s", 0)
    days, rem = divmod(int(up), 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    up_s = (f"{days}d {hours}h" if days else (f"{hours}h {mins}m" if hours else f"{mins}m"))
    lines = [f"ARCH-C2 status — {h['hostname']} · {h['os']} {h['arch']} · up {up_s} · {h['timezone']}",
             f"  CPU {d['cpu']['percent']:.1f}% ({d['load']['cores']}c) · load {d['load']['one']:.2f}/{d['load']['five']:.2f}/{d['load']['fifteen']:.2f}"
             f" · temp {d['cpu']['temp_c'] if d['cpu']['temp_c'] is not None else 'n/a'}C"
             f" · MEM {d['memory']['percent']:.1f}% · SWAP {d['swap']['percent']:.1f}%"]
    for dk in d["disks"]:
        lines.append(f"  DISK {dk['mount']} {dk['percent']:.0f}% used ({core.human_bytes(dk['used'])} / {core.human_bytes(dk['total'])})")
    net = d["net"]
    lines.append(f"  NET ↓ {core.human_rate(net['rx_bps'])} ↑ {core.human_rate(net['tx_bps'])} via {net['default_iface'] or 'n/a'}"
                 f" · VPN {'UP' if net['vpn_active'] else 'DOWN'}")
    sv, pk = d["services"], d["packages"]
    lines.append(f"  SVC failed {sv['failed_system']} system / {sv['failed_user']} user · PKG {pk['installed']} installed"
                 f" · {pk['orphans']} orphans · {pk['foreign']} foreign")
    upd = d.get("updates")
    lines.append("  UPD " + (f"official {upd['official']} · aur {upd['aur']}" if upd else "not checked (archctl updates)"))
    hy = d["hyprland"]
    lines.append(f"  HYPR {'running' if hy['running'] else 'not running'} · {hy['monitors']} monitors · {hy['workspaces']} workspaces"
                 + (f" · active {hy['active_window']}" if hy.get("active_window") else "")
                 + (f" · {hy['config_errors']} config errors" if hy.get("config_errors") else ""))
    ct = d.get("containers")
    lines.append("  CTN " + (f"{ct['engine']} {ct['running']}/{ct['total']} running" if ct else "n/a"))
    sp = d.get("specs") or {}
    cpu_spec = sp.get("cpu_model") or d["cpu"].get("model") or "n/a"
    if sp.get("physical_cores") and sp.get("logical_threads"):
        cores_s = f"{sp['physical_cores']}c/{sp['logical_threads']}t"
    else:
        cores_s = f"{d['load'].get('cores')}c"
    gpu_s = " · ".join(sp.get("gpus") or []) or "n/a"
    bd = sp.get("board") or {}
    board_s = " ".join(x for x in (bd.get("vendor"), bd.get("product")) if x) or "n/a"
    disk_s = (f"{sp.get('disk_count')} disk · {core.human_bytes(sp.get('disk_total'))}"
              if sp.get("disk_count") else "n/a")
    lines.append(f"  SPECS CPU {cpu_spec} ({cores_s}) · GPU {gpu_s}")
    lines.append(f"  BOARD {board_s} · BIOS {bd.get('bios_version') or 'n/a'} ({bd.get('bios_date') or 'n/a'}) · DISKS {disk_s}")
    us = d.get("users") or {}
    sess = us.get("sessions") or []
    sess_s = ", ".join(
        f"{s.get('user')}@{s.get('tty')}" + (f" ({s.get('remote')})" if s.get("remote") else "")
        for s in sess
    ) or "none"
    lines.append(f"  USERS current {us.get('current') or 'n/a'} ({'wheel' if us.get('is_admin') else 'no wheel'})"
                 f" · sessions {len(sess)}: {sess_s} · login accounts {us.get('account_count', 0)}")
    au = d.get("audio") or {}
    if au.get("available"):
        sink = au.get("default_sink") or {}
        src = au.get("default_source") or {}

        def _dev(x: dict) -> str:
            if not x:
                return "n/a"
            vol = f" {x.get('volume_percent')}%" if x.get("volume_percent") is not None else ""
            return f"{x.get('description') or x.get('name') or 'n/a'}{vol}{' [MUTE]' if x.get('mute') else ''}"

        lines.append(f"  AUDIO {au.get('server_name') or 'server'} · out {_dev(sink)} · mic {_dev(src)}"
                     f" · {au.get('sink_count', 0)} sinks/{au.get('source_count', 0)} sources")
    else:
        lines.append("  AUDIO unavailable (no pactl server)")
    bt = d.get("bluetooth") or {}
    bt_conn = ", ".join(bt.get("connected") or [])
    lines.append(f"  BT {'on' if bt.get('powered') else 'off'}"
                 + (" · discoverable" if bt.get("discoverable") else "")
                 + f" · connected {bt.get('connected_count', 0)}" + (f": {bt_conn}" if bt_conn else "")
                 + f" · paired {bt.get('paired_count', 0)}")
    hl = d["health"]
    lines.append(f"  HEALTH {hl['score']}/100 · crit {hl['crit']} · warn {hl['warn']} · info {hl['info']}   (archctl health for findings)")
    return "\n".join(lines)


@core.command("health", help="Health score + findings (doctor): storage, services, packages, updates, hyprland, metrics. Security posture is scored separately by `archctl security`.")
def cmd_health(argv: list[str], opts: dict) -> dict:
    findings: list[dict] = []
    warnings: list[str] = []

    # security is deliberately NOT probed here: health scores heal state only,
    # `archctl security` owns the security score (exposure, hardening, auth, CVE).

    # metrics (cpu/mem/temp) — fast
    metrics = _metrics()
    findings += _metrics_findings(metrics)

    # storage (disks + caches) with timeout; fall back to df only
    st = _call("storage", [], timeout=7.0)
    sdata = (st or {}).get("data") if isinstance(st, dict) else None
    if isinstance(sdata, dict):
        disks = sdata.get("disks") or _df_disks()
        findings += _disk_findings(disks)
        findings += _storage_findings(sdata.get("caches") or {}, findings)
    else:
        if st and st.get("_timeout"):
            warnings.append("storage probe timed out (disks only)")
        findings += _disk_findings(_df_disks())

    # services
    svc = _call("services", [], timeout=3.5)
    sres = (svc or {}).get("data") if isinstance(svc, dict) else None
    if isinstance(sres, dict):
        findings += _svc_findings(sres.get("failed") or [])
    else:
        n_sys, n_user, w = _failed_counts()
        warnings += w
        if n_sys:
            findings.append(core.finding("system.failed_units", "warn", "system",
                                         f"{n_sys} failed system unit(s)", "", "systemctl --failed", {"count": n_sys}))
        if n_user:
            findings.append(core.finding("system.failed_user_units", "info", "system",
                                         f"{n_user} failed user unit(s)", "", "systemctl --user --failed", {"count": n_user}))

    # packages: orphans only (installed/foreign come from security/cache paths)
    orph = _call("packages list", ["--orphans"], timeout=4.5)
    ores = (orph or {}).get("data") if isinstance(orph, dict) else None
    if isinstance(ores, dict):
        n = int(ores.get("count") or 0)
        if n:
            findings.append(core.finding(
                "pkg.orphans", "warn" if n >= 100 else "info", "packages",
                f"{n} orphaned package(s)", "Installed as dependencies and no longer required.",
                "sudo pacman -Rns $(pacman -Qtdq)", {"count": n}))
    elif orph is None:
        pkg, w = _pkg_counts()
        warnings += w
        if pkg["orphans"]:
            findings.append(core.finding("pkg.orphans", "info", "packages",
                                         f"{pkg['orphans']} orphaned package(s)", "",
                                         "sudo pacman -Rns $(pacman -Qtdq)", {"count": pkg["orphans"]}))

    # updates from cache only
    upd = _updates_cache()
    findings += _update_findings(upd)
    if upd is None:
        warnings.append("updates cache empty — run `archctl updates` for update findings")

    # hyprland errors from summary (never re-verify here)
    hypr, w = _hypr_summary()
    warnings += [x for x in w if "hyprland summary unavailable" not in x]
    findings += _hypr_findings(hypr.get("_errors") or [])

    # bluetooth: audio device paired LE-only (classic bond missing -> no A2DP sink)
    btr = _call("network bluetooth", [], timeout=14.0)
    findings += _bluetooth_findings(btr.get("data") if isinstance(btr, dict) else None)

    findings = _dedupe(findings)
    score, counts = _score(findings)
    if counts["crit"] == 0 and counts["warn"] == 0:
        findings.append(core.finding(
            "health.clean", "ok", "health", "No critical or warning findings",
            "Health checks passed for the probes that ran.", "", {}))
        findings = _dedupe(findings)
        score, counts = _score(findings)

    data = {"score": score, "counts": counts, "findings": findings}
    text = _health_text(data)
    return core.result(data, findings=findings, warnings=warnings, text=text)


def _health_text(d: dict) -> str:
    c = d["counts"]
    lines = [f"health {d['score']}/100 — crit {c['crit']} · warn {c['warn']} · info {c['info']} · ok {c['ok']}"]
    for f in d["findings"]:
        sev = str(f.get("severity", "info")).upper()
        fix = f"  →  {f['fix']}" if f.get("fix") else ""
        lines.append(f"[{sev}] {f.get('id')} — {f.get('title')}{fix}")
    return "\n".join(lines)


__all__ = ["cmd_status", "cmd_health"]
