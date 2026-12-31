"""archctl storage — disk usage, cache sizes, and optional deep scan.

Read-only, stdlib only. The --deep result (top-level dirs under $HOME and files
larger than 200 MiB) is cached for 900 s under the versioned core cache key
``storage_deep_v2`` so a plain ``archctl storage`` stays fast while still
showing the last complete deep snapshot when one is available. Deep scans that
time out or miss a tool are reported with warnings and are never cached, so a
partial snapshot cannot masquerade as a complete one.
"""

from __future__ import annotations

import os
import re
import shlex
import stat as statmod
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from .. import core

DEEP_TTL_S = 900
DEEP_CACHE_KEY = "storage_deep_v2"
DEEP_TOP_N = 12
BIG_FILE_MIN_BYTES = 200 * 1024 * 1024
BIG_FILE_SIZE_ARG = f"+{BIG_FILE_MIN_BYTES // (1024 * 1024)}M"
# The full-home find can take ~33 s; generous timeouts keep results
# deterministic while staying inside the server's 150 s deep request budget.
DEEP_DU_TIMEOUT = 35.0
DEEP_FIND_TIMEOUT = 90.0
DEEP_BUDGET_S = 130.0
CACHE_DU_TIMEOUT = 8.0
EXCLUDE_FSTYPES = ("tmpfs", "devtmpfs", "efivarfs", "overlay")

JOURNAL_ROOTS = ("/var/log/journal", "/run/log/journal")
JOURNAL_SCAN_MAX_DEPTH = 3
LOG_DIR = Path("/var/log")
LOG_TOP_N = 12
LOG_MAX_DEPTH = 4
LOG_MAX_ENTRIES = 20000
LOG_SCAN_BUDGET_S = 2.0
LOG_EXCLUDE_DIRS = ("journal",)
LOG_ARCHIVE_SUFFIXES = (".gz", ".xz", ".zst", ".bz2", ".lz4", ".z", ".old", "~")

_UNIT_MULT = {
    "": 1,
    "B": 1,
    "K": 1024,
    "M": 1024 ** 2,
    "G": 1024 ** 3,
    "T": 1024 ** 4,
    "P": 1024 ** 5,
    "E": 1024 ** 6,
}


# ---------------------------------------------------------------- du / journal helpers


def _parse_du_line(line: str) -> tuple[int, str] | None:
    """Parse one `du -B1` output line (`<bytes>\\t<path>`) -> (bytes, path)."""
    line = line.rstrip("\n")
    if not line.strip():
        return None
    if "\t" in line:
        head, path = line.split("\t", 1)
    else:
        parts = line.split(None, 1)
        if len(parts) != 2:
            return None
        head, path = parts
    try:
        return int(head.strip()), path
    except (TypeError, ValueError):
        return None


def du_single(path: str | Path, timeout: float = CACHE_DU_TIMEOUT) -> tuple[int, bool, str]:
    """Return (bytes, ok, error) for one path via `du -sx -B1`.

    A missing path is not an error (returns 0, True, ""). Symlinks are not
    followed (GNU du's default, no -L/-H). On timeout/failure the parsed
    partial total (if any) is returned with ok=False.
    """
    p = str(path)
    if not os.path.lexists(p):
        return 0, True, ""
    res = core.run(["du", "-sx", "-B1", "--", p], timeout=timeout)
    val = None
    for ln in res.out.splitlines():
        parsed = _parse_du_line(ln)
        if parsed is not None:
            val = parsed[0]
    if val is None:
        return 0, False, (res.err_short or f"du exit {res.rc}")
    if res.rc != 0:
        return val, False, (res.err_short or f"du exit {res.rc}")
    return val, True, ""


def du_map(paths: list[str | Path], timeout: float = 10.0, chunk: int = 128) -> tuple[dict[str, int], bool, str]:
    """Return ({normpath: bytes}, ok, error) for many paths using batched du."""
    out: dict[str, int] = {}
    ok = True
    err = ""
    clean = [str(p) for p in paths]
    for i in range(0, len(clean), chunk):
        batch = clean[i:i + chunk]
        res = core.run(["du", "-sx", "-B1", "--", *batch], timeout=timeout)
        got = 0
        for ln in res.out.splitlines():
            parsed = _parse_du_line(ln)
            if parsed is None:
                continue
            n, p = parsed
            out[os.path.normpath(p)] = n
            got += 1
        if res.rc != 0:
            ok = False
            err = res.err_short or f"du exit {res.rc}"
    return out, ok, err


def du_sum(paths: list[str | Path], timeout: float = 10.0) -> tuple[int, bool, str]:
    """Return (total_bytes, ok, error) for a list of paths via du."""
    if not paths:
        return 0, True, ""
    sizes, ok, err = du_map(paths, timeout=timeout)
    return sum(sizes.values()), ok, err


def _parse_journal_bytes(text: str) -> int | None:
    """Parse `journalctl --disk-usage` text (e.g. "... take up 1.2G ...")."""
    m = re.search(r"take up\s+([0-9]+(?:[.,][0-9]+)?)\s*([KMGTPE]?i?B?)", text, re.I)
    if not m:
        return None
    try:
        num = float(m.group(1).replace(",", "."))
    except ValueError:
        return None
    unit = (m.group(2) or "").upper().replace("IB", "").rstrip("B")
    mult = _UNIT_MULT.get(unit)
    if mult is None:
        return None
    return int(num * mult)


def journal_usage(user: bool = False, timeout: float = 5.0) -> tuple[int | None, str | None]:
    """Parse `journalctl [--user] --disk-usage` -> (bytes|None, error|None)."""
    argv = ["journalctl"] + (["--user"] if user else []) + ["--disk-usage"]
    res = core.run(argv, timeout=timeout)
    if res.rc != 0:
        return None, (res.err_short or f"journalctl exit {res.rc}")
    val = _parse_journal_bytes(res.out)
    if val is None:
        return None, f"could not parse journalctl --disk-usage output: {res.out.strip()[:120]!r}"
    return val, None


def _journal_bytes(timeout: float = 5.0) -> tuple[int, str | None]:
    val, err = journal_usage(False, timeout=timeout)
    return (int(val) if val is not None else 0), err


def _parse_list_boots(text: str) -> int | None:
    """Count boot rows in `journalctl --list-boots` output (header ignored)."""
    if not text.strip() or "no journal files" in text.lower():
        return None
    count = 0
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.upper().startswith("IDX"):
            continue
        if re.match(r"^-?\d+\s", s):
            count += 1
    return count


def _journal_boots(user: bool = False, timeout: float = 5.0) -> int | None:
    argv = ["journalctl"] + (["--user"] if user else []) + ["--list-boots", "--no-pager"]
    res = core.run(argv, timeout=timeout)
    if res.rc != 0:
        return None
    return _parse_list_boots(res.out)


def _iso_mtime(ts: float | None) -> str | None:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(float(ts)).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def _is_log_archive(name: str) -> bool:
    """True for rotated/compressed log names (foo.log.1, foo.gz, foo.old, foo~)."""
    low = name.lower()
    if low.endswith(LOG_ARCHIVE_SUFFIXES):
        return True
    return bool(re.search(r"\.\d+$", low))


def _journal_kind(name: str) -> str:
    if name.startswith("system"):
        return "system"
    if name.startswith("user-"):
        return "user"
    return "other"


def _is_journal_archive(name: str) -> bool:
    """Rotated/archived journal files carry `@<boot>` or an offline `~` suffix."""
    return "@" in name or name.endswith("~")


def _dirs_writable(dirs: list[str]) -> bool:
    return any(os.access(d, os.W_OK) for d in dirs)


def _empty_journal_stats() -> dict[str, dict]:
    return {
        kind: {"dirs": [], "file_count": None, "file_bytes": None,
               "archived_count": None, "oldest_mtime": None, "newest_mtime": None}
        for kind in ("system", "user", "other")
    }


def _scan_journal_files(roots: tuple[str, ...] = JOURNAL_ROOTS,
                        max_depth: int = JOURNAL_SCAN_MAX_DEPTH) -> tuple[dict[str, dict], list[str]]:
    """Walk persistent/volatile journal dirs; classify files by name prefix.

    Read-only, no symlink follow, bounded depth. Returns (per-kind stats,
    unreadable paths). `None` counts mean no journal directory could be read.
    """
    stats: dict[str, dict] = {
        kind: {"dirs": set(), "file_count": 0, "file_bytes": 0, "archived_count": 0,
               "oldest": None, "newest": None}
        for kind in ("system", "user", "other")
    }
    unreadable: list[str] = []
    scanned_any = False
    for root in roots:
        try:
            exists = os.path.isdir(root)
        except OSError:
            exists = False
        if not exists:
            continue
        stack: list[tuple[str, int]] = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            try:
                with os.scandir(path) as it:
                    entries = list(it)
            except FileNotFoundError:
                continue
            except OSError:
                unreadable.append(path)
                continue
            scanned_any = True
            for entry in entries:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if depth < max_depth:
                            stack.append((entry.path, depth + 1))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                rec = stats[_journal_kind(entry.name)]
                rec["dirs"].add(root)
                rec["file_count"] += 1
                rec["file_bytes"] += int(st.st_size)
                if _is_journal_archive(entry.name):
                    rec["archived_count"] += 1
                mt = float(st.st_mtime)
                if rec["oldest"] is None or mt < rec["oldest"]:
                    rec["oldest"] = mt
                if rec["newest"] is None or mt > rec["newest"]:
                    rec["newest"] = mt
    out: dict[str, dict] = {}
    for kind, rec in stats.items():
        out[kind] = {
            "dirs": sorted(rec["dirs"]),
            "file_count": rec["file_count"] if scanned_any else None,
            "file_bytes": rec["file_bytes"] if scanned_any else None,
            "archived_count": rec["archived_count"] if scanned_any else None,
            "oldest_mtime": _iso_mtime(rec["oldest"]),
            "newest_mtime": _iso_mtime(rec["newest"]),
        }
    return out, sorted(unreadable)


def _empty_logs() -> dict:
    return {
        "dir": str(LOG_DIR),
        "available": False,
        "total_bytes": None,
        "file_count": None,
        "files": [],
        "archives": {"count": None, "bytes": None},
        "unreadable": [],
        "truncated": False,
    }


def _scan_logs(root: str | Path = LOG_DIR, top_n: int = LOG_TOP_N,
               max_depth: int = LOG_MAX_DEPTH, budget_s: float = LOG_SCAN_BUDGET_S,
               max_entries: int = LOG_MAX_ENTRIES,
               exclude: tuple[str, ...] = LOG_EXCLUDE_DIRS) -> dict:
    """Bounded walk of /var/log (journal subtree excluded, no symlink follow).

    Sizes are apparent regular-file bytes. Unreadable directories are skipped
    and listed in `unreadable`; budget/entry caps set `truncated`.
    """
    root_s = str(root)
    started = time.monotonic()
    available = False
    truncated = False
    total_bytes = 0
    file_count = 0
    archive_count = 0
    archive_bytes = 0
    unreadable: list[str] = []
    files: list[dict] = []
    seen = 0
    try:
        root_exists = os.path.isdir(root_s)
    except OSError:
        root_exists = False
    stack: list[tuple[str, int]] = [(root_s, 0)] if root_exists else []
    while stack:
        if time.monotonic() - started > budget_s or seen >= max_entries:
            truncated = True
            break
        path, depth = stack.pop()
        try:
            with os.scandir(path) as it:
                entries = list(it)
        except FileNotFoundError:
            continue
        except OSError:
            unreadable.append(path)
            continue
        available = True
        for entry in entries:
            seen += 1
            if seen > max_entries or time.monotonic() - started > budget_s:
                truncated = True
                break
            try:
                if entry.is_dir(follow_symlinks=False):
                    if depth < max_depth and entry.name not in exclude:
                        stack.append((entry.path, depth + 1))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            size = int(st.st_size)
            total_bytes += size
            file_count += 1
            if _is_log_archive(entry.name):
                archive_count += 1
                archive_bytes += size
            files.append({"path": entry.path, "bytes": size, "mtime": _iso_mtime(st.st_mtime)})
        if truncated:
            break
    files.sort(key=lambda f: (-f["bytes"], f["path"]))
    return {
        "dir": root_s,
        "available": available,
        "total_bytes": total_bytes if available else None,
        "file_count": file_count if available else None,
        "files": files[:top_n] if available else [],
        "archives": {
            "count": archive_count if available else None,
            "bytes": archive_bytes if available else None,
        },
        "unreadable": sorted(unreadable),
        "truncated": truncated,
    }


def _root_cleanup_command(item_id: str) -> str:
    archctl = shlex.quote(str(core.REPO_ROOT / "bin" / "archctl"))
    return f"sudo {archctl} cleanup run --yes --id {item_id}"


def _journal_suggestions() -> list[dict]:
    """Journal cleanup options; storage itself never executes them.

    Existing fields are kept. ``cleanup_id`` maps a suggestion to the
    ``cleanup.ALLOWLIST`` id (null when none exists); ``executable`` is True
    only when ``cleanup run --yes --id <cleanup_id>`` can apply it as the
    current user (non-root, automated runner). ``plan_only`` stays for
    compatibility and is False only for executable options. Root suggestions
    carry the exact archctl command the panel offers for manual copy.
    """
    return [
        {"id": "log.journal", "cleanup_id": "log.journal", "scope": "system",
         "label": "Vacuum system journal to 500M",
         "command": _root_cleanup_command("log.journal"),
         "requires_root": True, "executable": False, "plan_only": True},
        {"id": "log.journal_user", "cleanup_id": "log.journal_user", "scope": "user",
         "label": "Vacuum user journal (root vacuum to 500M)",
         "command": _root_cleanup_command("log.journal_user"),
         "requires_root": True, "executable": False, "plan_only": True},
        {"id": "log.journal_time", "cleanup_id": None, "scope": "system",
         "label": "Drop system journal entries older than 30 days",
         "command": "sudo journalctl --vacuum-time=30d",
         "requires_root": True, "executable": False, "plan_only": True},
    ]


def _scan_journals() -> tuple[dict, list[str], tuple[int, str | None]]:
    """Probe system/user journal sizes, journal files and /var/log (read-only).

    Returns (journals_block, warnings, system_usage_probe); the probe lets
    `_scan_caches` reuse the system `journalctl --disk-usage` call.
    """
    warnings: list[str] = []

    def _res(fut, default):
        try:
            return fut.result()
        except Exception:
            return default

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_sys = pool.submit(journal_usage, False)
        f_usr = pool.submit(journal_usage, True)
        f_boots_sys = pool.submit(_journal_boots, False)
        f_boots_usr = pool.submit(_journal_boots, True)
        f_files = pool.submit(_scan_journal_files)
        f_logs = pool.submit(_scan_logs)
        sys_val, sys_err = _res(f_sys, (None, "journal probe failed"))
        usr_val, usr_err = _res(f_usr, (None, "user journal probe failed"))
        boots_sys = _res(f_boots_sys, None)
        boots_usr = _res(f_boots_usr, None)
        jfiles, j_unreadable = _res(f_files, (_empty_journal_stats(), ["journal directory scan failed"]))
        logs = _res(f_logs, _empty_logs())

    if sys_val is None:
        warnings.append(f"system journal: {sys_err or 'disk usage unavailable'}")
    if usr_val is None:
        warnings.append(f"user journal: {usr_err or 'disk usage unavailable'}")
    if j_unreadable:
        noun = "directory" if len(j_unreadable) == 1 else "directories"
        warnings.append(
            f"journals: {len(j_unreadable)} journal {noun} not readable (permission limited): "
            + ", ".join(j_unreadable[:4])
        )
    if not logs.get("available"):
        warnings.append(f"logs: {LOG_DIR} not readable (permission limited or missing)")
    unread = list(logs.get("unreadable") or [])
    if unread:
        noun = "directory" if len(unread) == 1 else "directories"
        warnings.append(
            f"logs: {len(unread)} {noun} under {LOG_DIR} not readable (permission limited): "
            + ", ".join(unread[:4])
            + (f" (+{len(unread) - 4} more)" if len(unread) > 4 else "")
        )
    if logs.get("truncated"):
        warnings.append(f"logs: {LOG_DIR} scan truncated after {LOG_SCAN_BUDGET_S:g}s; totals may be incomplete")

    def block(val, stats, boots):
        return {
            "bytes": int(val) if val is not None else None,
            "available": val is not None,
            "dirs": stats["dirs"],
            "writable": _dirs_writable(stats["dirs"]),
            "file_count": stats["file_count"],
            "file_bytes": stats["file_bytes"],
            "archived_count": stats["archived_count"],
            "oldest_mtime": stats["oldest_mtime"],
            "newest_mtime": stats["newest_mtime"],
            "boots": boots,
        }

    sys_stats = jfiles.get("system") or _empty_journal_stats()["system"]
    usr_stats = jfiles.get("user") or _empty_journal_stats()["user"]
    journals = {
        "system": block(sys_val, sys_stats, boots_sys),
        "user": block(usr_val, usr_stats, boots_usr),
        "logs": logs,
        "suggestions": _journal_suggestions(),
    }
    probe = (int(sys_val) if sys_val is not None else 0, sys_err)
    return journals, warnings, probe


# ---------------------------------------------------------------- hermes cache location


def hermes_home_candidates() -> list[Path]:
    """Candidate Hermes homes in preference order (~/.hermes, $HERMES_HOME, host)."""
    homes: list[Path] = [core.HOME / ".hermes"]
    env = os.environ.get("HERMES_HOME")
    if env:
        try:
            homes.append(Path(env).expanduser())
        except Exception:
            pass
    homes.append(core.HOME / "Hermes" / "host")
    out: list[Path] = []
    seen: set[str] = set()
    for h in homes:
        key = os.path.normpath(str(h))
        if key in seen:
            continue
        seen.add(key)
        out.append(Path(key))
    return out


def hermes_cache_dirs() -> list[Path]:
    """Existing top-level Hermes cache dirs (`<home>/cache`, `<home>/host/cache`).

    Only cache roots are considered; session directories are never walked.
    Symlinked cache roots are skipped (never follow symlinks).
    """
    out: list[Path] = []
    seen: set[str] = set()
    for h in hermes_home_candidates():
        for cand in (h / "cache", h / "host" / "cache"):
            key = os.path.normpath(str(cand))
            if key in seen:
                continue
            seen.add(key)
            try:
                st = os.lstat(key)
            except OSError:
                continue
            if statmod.S_ISDIR(st.st_mode):
                out.append(Path(key))
    return out


def hermes_cache_target(timeout: float = CACHE_DU_TIMEOUT) -> tuple[str | None, int, str | None]:
    """Return (path, bytes, error) of the largest existing Hermes cache dir."""
    dirs = hermes_cache_dirs()
    if not dirs:
        return None, 0, "Hermes cache directory not found"
    best_path: str | None = None
    best_bytes = -1
    errors: list[str] = []
    for d in dirs:
        val, ok, err = du_single(d, timeout=timeout)
        if not ok:
            errors.append(f"{d}: {err}")
        if val > best_bytes:
            best_bytes = val
            best_path = str(d)
    if best_path is None:
        return None, 0, (errors[0] if errors else "Hermes cache directory not found")
    return best_path, int(max(0, best_bytes)), None


# ---------------------------------------------------------------- disks


def _scan_disks(timeout: float = 5.0) -> tuple[list[dict], str | None]:
    argv = ["df", "-B1", "-P", "-T"]
    for fstype in EXCLUDE_FSTYPES:
        argv += ["-x", fstype]
    res = core.run(argv, timeout=timeout)
    disks: list[dict] = []
    seen: set[str] = set()
    for ln in res.out.splitlines():
        parts = ln.split(None, 6)
        if len(parts) < 7:
            continue  # header or unparsable line
        fsname, fstype, total_s, used_s, avail_s, cap_s, mount = parts
        if fstype in EXCLUDE_FSTYPES:
            continue
        try:
            total = int(total_s)
            used = int(used_s)
            free = int(avail_s)
            percent = round(float(cap_s.rstrip("%")), 1)
        except (TypeError, ValueError):
            continue
        mnt = mount.strip()
        if not mnt or mnt in seen:
            continue
        seen.add(mnt)
        disks.append({
            "mount": mnt,
            "fstype": fstype,
            "total": total,
            "used": used,
            "free": free,
            "percent": percent,
        })
    err = None
    if res.rc != 0:
        err = res.err_short or f"df exit {res.rc}"
    if not disks and err is None:
        err = "df returned no filesystems"
    return disks, err


# ---------------------------------------------------------------- caches


def _simple_cache_dirs() -> list[tuple[str, Path]]:
    h = core.HOME
    return [
        ("pacman", Path("/var/cache/pacman/pkg")),
        ("trash", h / ".local" / "share" / "Trash" / "files"),
        ("thumb", h / ".cache" / "thumbnails"),
        ("pip", h / ".cache" / "pip"),
        ("npm", h / ".npm" / "_cacache"),
        ("pnpm", h / ".local" / "share" / "pnpm" / "store"),
    ]


def _scan_caches(journal_probe: tuple[int, str | None] | None = None) -> tuple[dict[str, int], list[str]]:
    warnings: list[str] = []
    jobs: list[tuple[str, Path | None]] = []
    if journal_probe is None:
        jobs.append(("journal", None))
    jobs += list(_simple_cache_dirs())
    hermes_dirs = hermes_cache_dirs()
    for idx, d in enumerate(hermes_dirs):
        jobs.append((f"hermes:{idx}", d))

    results: dict[str, tuple[int, bool, str]] = {}
    with ThreadPoolExecutor(max_workers=min(12, max(2, len(jobs)))) as pool:
        futures = {}
        for key, path in jobs:
            if key == "journal":
                futures[pool.submit(_journal_bytes)] = key
            else:
                futures[pool.submit(du_single, path)] = key
        for fut, key in futures.items():
            try:
                if key == "journal":
                    val, err = fut.result()
                    results[key] = (int(val), err is None, err or "")
                else:
                    results[key] = fut.result()
            except Exception as exc:  # defensive: a probe must never crash storage
                results[key] = (0, False, f"{type(exc).__name__}: {exc}")
    if journal_probe is not None:
        jval, jerr = journal_probe
        results["journal"] = (int(jval or 0), jerr is None, jerr or "")

    def val(key: str) -> int:
        return int(results.get(key, (0, True, ""))[0] or 0)

    def ok(key: str) -> bool:
        return bool(results.get(key, (0, True, ""))[1])

    def err(key: str) -> str:
        return str(results.get(key, (0, True, ""))[2] or "")

    # Deterministic warning order.
    if not ok("pacman"):
        p_err = err("pacman") or "size unavailable"
        if "permission denied" in p_err.lower() or "cannot read" in p_err.lower():
            p_err = "some paths were unreadable (permission limited)"
        warnings.append(f"pacman cache: {p_err} (reported {core.human_bytes(val('pacman'))})")
    if not ok("journal") and journal_probe is None:
        warnings.append(f"journal: {err('journal') or 'disk usage unavailable'}")
    for job_key, label in (("trash", "trash"), ("thumb", "thumbnails"), ("pip", "pip"),
                           ("npm", "npm"), ("pnpm", "pnpm store")):
        if not ok(job_key):
            warnings.append(f"{label} cache: {err(job_key) or 'size unavailable'}")

    hermes_bytes = 0
    if not hermes_dirs:
        warnings.append("Hermes cache not found (~/.hermes, $HERMES_HOME, ~/Hermes/host); reporting 0 bytes")
    else:
        for idx, d in enumerate(hermes_dirs):
            key = f"hermes:{idx}"
            if not ok(key):
                warnings.append(f"Hermes cache {d}: {err(key) or 'size unavailable'}")
            hermes_bytes = max(hermes_bytes, val(key))

    caches = {
        "pacman_bytes": val("pacman"),
        "journal_bytes": val("journal"),
        "trash_bytes": val("trash"),
        "thumb_bytes": val("thumb"),
        "pip_cache_bytes": val("pip"),
        "npm_cache_bytes": val("npm"),
        "pnpm_store_bytes": val("pnpm"),
        "hermes_cache_bytes": int(hermes_bytes),
    }
    return caches, warnings


# ---------------------------------------------------------------- deep scan


def _split_complete_lines(text: str) -> tuple[list[str], bool]:
    """Return (complete non-empty lines, dropped_incomplete_tail)."""
    dropped = False
    if text and not text.endswith("\n"):
        dropped = True
        cut = text.rfind("\n")
        text = text[:cut] if cut >= 0 else ""
    return [ln for ln in text.splitlines() if ln], dropped


def _parse_find_line(line: str) -> tuple[int, str] | None:
    """Parse one `find -printf '%s\\t%p\\n'` line -> (bytes, path)."""
    if "\t" not in line:
        return None
    head, path = line.split("\t", 1)
    if not path:
        return None
    try:
        size = int(head.strip())
    except (TypeError, ValueError):
        return None
    if size < 0:
        return None
    return size, path


def _deep_scan() -> tuple[list[dict] | None, list[dict] | None, list[str]]:
    """Scan level-1 dirs and big files under core.HOME.

    Runs sequentially (concurrent du+find on the same tree cause I/O contention
    and were 3x slower). du gets its own 35 s timeout; find then gets min(90 s,
    remaining budget) so the whole deep pass stays under 130 s. find uses
    `-printf '%s\\t%p\\n'` (size from the walk itself, no per-file lstat) and
    the live host needs ~34 s, so 138+ big files are returned consistently.
    Timeouts keep partial records and add explicit warnings; caller decides
    not to cache incomplete snapshots.
    """
    warnings: list[str] = []
    home = str(core.HOME)
    deadline = time.monotonic() + DEEP_BUDGET_S

    du_timeout = max(1.0, min(DEEP_DU_TIMEOUT, deadline - time.monotonic()))
    du_res = core.run(["du", "-x", "--max-depth=1", "-B1", "--", home],
                      timeout=du_timeout)
    find_timeout = max(1.0, min(DEEP_FIND_TIMEOUT, deadline - time.monotonic()))
    find_res = core.run(
        ["find", home, "-xdev", "-type", "f", "-size", BIG_FILE_SIZE_ARG,
         "-printf", r"%s\t%p\n"],
        timeout=find_timeout,
    )

    top_dirs: list[dict] | None = None
    big_files: list[dict] | None = None

    home_norm = os.path.normpath(home)
    du_lines, du_dropped = _split_complete_lines(du_res.out)
    items: list[dict] = []
    for ln in du_lines:
        parsed = _parse_du_line(ln)
        if parsed is None:
            continue
        n, p = parsed
        if not p or os.path.normpath(p) == home_norm:
            continue
        items.append({"path": p, "bytes": n})
    items.sort(key=lambda x: (-x["bytes"], x["path"]))
    if items or du_res.rc == 0:
        top_dirs = items[:DEEP_TOP_N]
    if du_res.rc == 124:
        msg = f"deep scan: du timed out after {du_timeout:g}s"
        if items:
            msg += f" (partial: {len(items)} dirs before timeout)"
        if du_dropped:
            msg += "; incomplete final record discarded"
        warnings.append(msg + "; top_dirs may be incomplete")
    elif du_res.rc == 127:
        warnings.append("deep scan: du not available; top_dirs unavailable")
    elif du_res.rc != 0:
        warnings.append("deep scan: some directories were skipped (permission limited); top_dirs may be partial")

    find_lines, find_dropped = _split_complete_lines(find_res.out)
    files: list[dict] = []
    for ln in find_lines:
        parsed = _parse_find_line(ln)
        if parsed is None:
            continue
        size, path = parsed
        files.append({"path": path, "bytes": size})
    files.sort(key=lambda f: (-f["bytes"], f["path"]))
    if files or find_res.rc == 0:
        big_files = files[:DEEP_TOP_N]
    if find_res.rc == 124:
        msg = f"deep scan: find timed out after {find_timeout:g}s"
        if files:
            msg += f" (partial: {len(files)} big files before timeout)"
        if find_dropped:
            msg += "; incomplete final record discarded"
        warnings.append(msg + "; big_files may be incomplete")
    elif find_res.rc == 127:
        warnings.append("deep scan: find not available; big_files unavailable")
    elif find_res.rc != 0:
        msg = "deep scan: some directories were skipped (permission limited); big_files may be partial"
        if files:
            msg += f" ({len(files)} big files found before error)"
        warnings.append(msg)

    return top_dirs, big_files, warnings


# ---------------------------------------------------------------- handler / text


def _storage_text(d: dict) -> str:
    lines = [f"storage — {len(d['disks'])} filesystem(s) · scanned {d['scanned_at']}"
             + (" · deep" if d.get("deep") else "")]
    for dk in d["disks"]:
        lines.append(
            f"  {dk['mount']:<14} {dk['fstype']:<8} {core.human_bytes(dk['used'])} / "
            f"{core.human_bytes(dk['total'])} ({dk['percent']:.0f}%) · free {core.human_bytes(dk['free'])}"
        )
    c = d["caches"]
    lines.append(
        "  caches: pacman {p} · journal {j} · trash {t} · thumbs {th} · pip {pi} · npm {n} · pnpm {pn} · hermes {h}".format(
            p=core.human_bytes(c["pacman_bytes"]), j=core.human_bytes(c["journal_bytes"]),
            t=core.human_bytes(c["trash_bytes"]), th=core.human_bytes(c["thumb_bytes"]),
            pi=core.human_bytes(c["pip_cache_bytes"]), n=core.human_bytes(c["npm_cache_bytes"]),
            pn=core.human_bytes(c["pnpm_store_bytes"]), h=core.human_bytes(c["hermes_cache_bytes"]),
        )
    )
    j = d.get("journals")
    if isinstance(j, dict):
        sy = (j.get("system") or {})
        us = (j.get("user") or {})
        lg = (j.get("logs") or {})
        fc = lg.get("file_count")
        lines.append(
            f"  journals: system {core.human_bytes(sy.get('bytes'))} · user {core.human_bytes(us.get('bytes'))} · "
            f"/var/log {core.human_bytes(lg.get('total_bytes'))} ({fc if fc is not None else 'n/a'} files)"
        )
        for f in (lg.get("files") or [])[:3]:
            lines.append(f"    {core.human_bytes(f.get('bytes')):>10}  {f.get('path')}")
    td = d.get("top_dirs")
    if td:
        lines.append("  top dirs:")
        for x in td[:6]:
            lines.append(f"    {core.human_bytes(x['bytes']):>10}  {x['path']}")
    bf = d.get("big_files")
    if bf:
        lines.append("  big files:")
        for x in bf[:6]:
            lines.append(f"    {core.human_bytes(x['bytes']):>10}  {x['path']}")
    return "\n".join(lines)


@core.command("storage", help="Disk usage, cache sizes and optional deep home scan (--deep).")
def cmd_storage(argv: list[str], opts: dict) -> dict:
    p = core.parser("storage", "Disk usage, cache sizes and optional deep scan.")
    p.add_argument("--deep", action="store_true",
                   help="Scan level-1 dirs and files >200 MiB under $HOME (cached 15 min)")
    args = p.parse_args(argv)

    warnings: list[str] = []

    disks, df_err = _scan_disks()
    if df_err:
        warnings.append(f"df: {df_err}")

    journals, journal_warnings, journal_probe = _scan_journals()
    caches, cache_warnings = _scan_caches(journal_probe=journal_probe)
    warnings += journal_warnings
    warnings += cache_warnings

    top_dirs: list[dict] | None = None
    big_files: list[dict] | None = None
    if args.deep:
        top_dirs, big_files, deep_warnings = _deep_scan()
        warnings += deep_warnings
        complete = not any(
            ("timed out" in w or "not available" in w) for w in deep_warnings
        )
        if complete and (top_dirs is not None or big_files is not None):
            try:
                core.cache_put(DEEP_CACHE_KEY, {
                    "top_dirs": top_dirs,
                    "big_files": big_files,
                    "scanned_at": core.now_iso(),
                    "warnings": list(deep_warnings),
                })
            except Exception as exc:  # caching must never break storage
                warnings.append(f"deep scan: cache write failed: {type(exc).__name__}: {exc}")
        elif not complete:
            warnings.append("deep scan: incomplete result not cached; quick view keeps the previous complete snapshot")
    else:
        cached = core.cache_get(DEEP_CACHE_KEY, DEEP_TTL_S)
        if isinstance(cached, dict):
            td = cached.get("top_dirs")
            bf = cached.get("big_files")
            if isinstance(td, list):
                top_dirs = td
            if isinstance(bf, list):
                big_files = bf
            cw = cached.get("warnings")
            if isinstance(cw, list):
                warnings += [str(w) for w in cw if str(w).strip()]

    data = {
        "disks": disks,
        "caches": caches,
        "journals": journals,
        "top_dirs": top_dirs,
        "big_files": big_files,
        "scanned_at": core.now_iso(),
        "deep": bool(args.deep),
    }
    return core.result(data, warnings=warnings, text=_storage_text(data))
