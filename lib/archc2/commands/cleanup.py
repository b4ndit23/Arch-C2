"""archctl cleanup — allowlisted cleanup plan and explicit item execution.

With ``--yes`` and no ``--id`` only the safe ids are applied
(``trash.old`` and ``cache.thumbnails``). With explicit ``--id`` arguments any
allowlisted non-root item with an automated, argv-only runner may be applied:
``trash.old``, ``cache.thumbnails``, ``cache.pnpm_store`` (``pnpm store prune``).
Root items (``pkg.pacman_cache``, ``log.journal``, ``log.journal_user``,
``pkg.orphans``) are refused for a normal user with the exact manual command
(a single ``sudo <archctl> cleanup run --yes --id <id>`` per item). When archctl
itself is launched as root (euid 0), those root items get fixed-argv system
runners instead (``paccache -rk2``, ``journalctl --vacuum-size=500M``,
``pacman -Rns --noconfirm <orphans>``). ``cache.hermes`` stays manual-only.
Never calls sudo from Python, never prompts, never uses a shell, never follows
symlinks, never removes anything outside the allowlisted roots.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import stat as statmod
import time
from pathlib import Path

from .. import core
from . import storage

TRASH_AGE_S = 30 * 86400

# Root items are invoked via archctl itself so one pasted command per item
# (joined with && in the panel) runs the same fixed-argv runner as the CLI.
_ARCHCTL = shlex.quote(str(core.REPO_ROOT / "bin" / "archctl"))


def _root_cleanup_command(item_id: str) -> str:
    return f"sudo {_ARCHCTL} cleanup run --yes --id {item_id}"


# Single source of truth for the allowlist (ids, labels, flags, commands).
ALLOWLIST: dict[str, dict] = {
    "trash.old": {
        "label": "Trash entries older than 30 days",
        "safe": True,
        "requires_root": False,
        "command": "archctl cleanup run --yes --id trash.old",
    },
    "cache.thumbnails": {
        "label": "Thumbnail cache",
        "safe": True,
        "requires_root": False,
        "command": "archctl cleanup run --yes --id cache.thumbnails",
    },
    "cache.pnpm_store": {
        "label": "pnpm store cache",
        "safe": False,
        "requires_root": False,
        "command": "pnpm store prune",
    },
    "cache.hermes": {
        "label": "Hermes cache",
        "safe": False,
        "requires_root": False,
        # Manual command only: hermes-stack's disk hygiene pass (host + pods),
        # --disk-only skips the container/runtime sweep, --apply executes.
        "command": "python3 ~/Hermes/shared/git/hermes-stack/bin/stack hygiene --disk-only --apply",
    },
    "pkg.pacman_cache": {
        "label": "Pacman package cache",
        "safe": False,
        "requires_root": True,
        "command": _root_cleanup_command("pkg.pacman_cache"),
    },
    "log.journal": {
        "label": "systemd journal",
        "safe": False,
        "requires_root": True,
        "command": _root_cleanup_command("log.journal"),
    },
    "log.journal_user": {
        # /var/log/journal/<machine-id> is root:systemd-journal; unprivileged
        # `journalctl --user --vacuum-size=...` returns rc 0 yet cannot unlink
        # archived files ("Permission denied", freed 0B). Archived user
        # journals are vacuumed by the root journal vacuum (shared dir).
        "label": "user systemd journal",
        "safe": False,
        "requires_root": True,
        "command": _root_cleanup_command("log.journal_user"),
    },
    "pkg.orphans": {
        "label": "Orphaned packages",
        "safe": False,
        "requires_root": True,
        "command": _root_cleanup_command("pkg.orphans"),
    },
}

# Non-root allowlisted ids with an automated, fixed-argv runner. Root items
# only run when archctl itself is root (see ROOT_RUNNERS); everything else
# (cache.hermes) is refused with the manual command/hint.
AUTOMATED_RUNNERS: frozenset[str] = frozenset({
    "trash.old",
    "cache.thumbnails",
    "cache.pnpm_store",
})

# Root-required ids that become executable (fixed argv, no shell) when archctl
# is invoked with euid 0 (e.g. `sudo archctl cleanup run --yes --id ...`).
ROOT_RUNNERS: frozenset[str] = frozenset({
    "pkg.pacman_cache",
    "log.journal",
    "log.journal_user",
    "pkg.orphans",
})

PNPM_PRUNE_ARGV: tuple[str, ...] = ("pnpm", "store", "prune")
PNPM_PRUNE_TIMEOUT_S = 120.0
# Root runners: absolute paths for binaries that live in /usr/sbin (core.run's
# PATH has no /usr/sbin); bare journalctl is in /usr/bin. All fixed argv, no shell.
PACCACHE_ARGV: tuple[str, ...] = ("/usr/sbin/paccache", "-rk2")
PACCACHE_TIMEOUT_S = 120.0
JOURNAL_VACUUM_ARGV: tuple[str, ...] = ("journalctl", "--vacuum-size=500M",)
JOURNAL_VACUUM_TIMEOUT_S = 60.0
# systemd has no per-user root vacuum; the root vacuum walks the shared
# /var/log/journal dir and removes archived user-* files too.
JOURNAL_USER_ROOT_ARGV: tuple[str, ...] = JOURNAL_VACUUM_ARGV
PACMAN_ORPHANS_ARGV: tuple[str, ...] = ("/usr/sbin/pacman", "-Rns", "--noconfirm")
PACMAN_ORPHANS_TIMEOUT_S = 300.0
_ORPHAN_NAME_RE = re.compile(r"^[A-Za-z0-9@._+][A-Za-z0-9@._+-]*$")


def _is_root() -> bool:
    """True when archctl itself runs with euid 0 (root runners are allowed)."""
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - non-POSIX defensive
        return False


def _permission_limited(err: str) -> bool:
    """True for du errors caused by unreadable (root-owned) subdirectories."""
    e = (err or "").lower()
    return "permission denied" in e or "cannot read directory" in e


# ---------------------------------------------------------------- path safety helpers


def _is_real_dir(path: Path) -> bool:
    """True only for a real directory (lstat; a symlink to a dir is False)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return statmod.S_ISDIR(st.st_mode)


def _root_is_safe_dir(path: Path) -> bool:
    """True if path is a real dir and no component below core.HOME is a symlink."""
    if not _is_real_dir(path):
        return False
    home = os.path.abspath(str(core.HOME))
    target = os.path.abspath(str(path))
    if target == home or not target.startswith(home + os.sep):
        return True
    cur = home
    for part in target[len(home) + 1:].split(os.sep):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if statmod.S_ISLNK(st.st_mode) or not statmod.S_ISDIR(st.st_mode):
            return False
    return True


def _contained_child(path: Path, root: Path) -> bool:
    """True only when `path` is a direct child of `root` (lexical, no follow)."""
    try:
        name = path.name
        if not name or name in (".", ".."):
            return False
        if os.sep in name or (os.altsep and os.altsep in name):
            return False
        return os.path.dirname(os.path.abspath(str(path))) == os.path.abspath(str(root))
    except Exception:
        return False


def _remove_entry(path: Path, root: Path) -> None:
    """Remove one direct child of root; symlinks are unlinked, never followed."""
    if not _contained_child(path, root):
        raise OSError(f"path escapes allowlisted root: {path}")
    st = os.lstat(path)  # lstat: never follow a symlink
    if statmod.S_ISDIR(st.st_mode):
        shutil.rmtree(path)  # rmtree unlinks symlinks inside the tree, never follows them
    else:
        os.unlink(path)  # file, symlink, fifo, ... -> remove the entry itself


# ---------------------------------------------------------------- trash


def _trash_paths() -> tuple[Path, Path]:
    base = core.HOME / ".local" / "share" / "Trash"
    return base / "files", base / "info"


def _old_trash_entries(now: float | None = None) -> tuple[list[Path], list[str]]:
    """Trash `files/` entries whose lstat mtime is older than 30 days."""
    files_dir, _info_dir = _trash_paths()
    warnings: list[str] = []
    entries: list[Path] = []
    if not os.path.lexists(files_dir):
        return entries, warnings
    if not _is_real_dir(files_dir):
        warnings.append(f"trash: refusing non-directory/symlink path {files_dir}")
        return entries, warnings
    now = time.time() if now is None else now
    cutoff = now - TRASH_AGE_S
    try:
        with os.scandir(files_dir) as it:
            for de in it:
                name = de.name
                if not name or name in (".", ".."):
                    continue
                if os.sep in name or (os.altsep and os.altsep in name):
                    continue
                p = files_dir / name
                try:
                    st = os.lstat(p)  # age from lstat of files/<entry>
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    entries.append(p)
    except OSError as exc:
        warnings.append(f"trash: cannot read {files_dir}: {exc.strerror or exc}")
    entries.sort(key=lambda p: p.name)
    return entries, warnings


# ---------------------------------------------------------------- plan collection


def _item(item_id: str, bytes_: int, path: str) -> dict:
    spec = ALLOWLIST[item_id]
    return {
        "id": item_id,
        "label": spec["label"],
        "bytes": int(bytes_),
        "safe": bool(spec["safe"]),
        "requires_root": bool(spec["requires_root"]),
        "path": path,
        "command": spec["command"],
    }


def _orphan_names(warnings: list[str]) -> list[str]:
    res = core.run(["pacman", "-Qtdq"], timeout=5.0)
    if res.rc == 0:
        return [ln.strip() for ln in res.out.splitlines() if ln.strip()]
    if res.rc == 1:
        return []  # pacman -Qtdq exits 1 when there are no orphans
    if res.rc == 127:
        warnings.append("pkg.orphans: pacman not found")
    else:
        warnings.append(f"pkg.orphans: pacman -Qtdq failed: {res.err_short or res.rc}")
    return []


def _journal_user_usage(timeout: float = 10.0) -> tuple[int | None, str | None]:
    """User journal bytes: journalctl --user, or stat scan when running as root.

    Root has no user journald bus (/run/user/0/...), so `journalctl --user`
    fails there; the same archived files live in /var/log/journal/user-* and
    are readable by root, so fall back to their apparent byte sum.
    """
    val, err = storage.journal_usage(user=True, timeout=timeout)
    if val is not None:
        return int(val), None
    if _is_root():
        try:
            stats, _unreadable = storage._scan_journal_files()
            file_bytes = (stats.get("user") or {}).get("file_bytes")
            if isinstance(file_bytes, int):
                return file_bytes, None
        except Exception as exc:  # defensive: probe must never crash cleanup
            return None, f"{err or 'journalctl --user unavailable'}; scan failed: {type(exc).__name__}: {exc}"
    return None, err


def _collect_plan() -> tuple[dict, dict, list[str]]:
    """Build the cleanup plan from the allowlist only.

    Returns (plan_data, ctx, warnings) where ctx carries the pre-removal trash
    entry list + du sizes so `run --yes` can apply without re-discovering them.
    """
    warnings: list[str] = []
    items: list[dict] = []
    ctx: dict = {}

    # --- trash.old (safe, no root)
    files_dir, info_dir = _trash_paths()
    entries, w = _old_trash_entries()
    warnings += w
    sizes: dict[str, int] = {}
    trash_bytes = 0
    if entries:
        sizes, ok, err = storage.du_map([str(p) for p in entries], timeout=10.0)
        trash_bytes = sum(sizes.values())
        if not ok:
            warnings.append(f"trash.old: could not fully measure size: {err or 'du failed'}")
    ctx["trash_entries"] = entries
    ctx["trash_sizes"] = sizes
    ctx["trash_files_dir"] = files_dir
    ctx["trash_info_dir"] = info_dir
    items.append(_item("trash.old", trash_bytes, str(files_dir)))

    # --- cache.thumbnails (safe, no root)
    thumb_dir = core.HOME / ".cache" / "thumbnails"
    thumb_bytes, ok, err = storage.du_single(thumb_dir)
    if not ok:
        warnings.append(f"cache.thumbnails: {err or 'size unavailable'}")
    elif os.path.lexists(thumb_dir) and not _is_real_dir(thumb_dir):
        warnings.append(f"cache.thumbnails: refusing non-directory/symlink path {thumb_dir}")
    items.append(_item("cache.thumbnails", thumb_bytes, str(thumb_dir)))

    # --- cache.pnpm_store (report only, manual)
    pnpm_dir = core.HOME / ".local" / "share" / "pnpm" / "store"
    pnpm_bytes, ok, err = storage.du_single(pnpm_dir)
    if not ok:
        warnings.append(f"cache.pnpm_store: {err or 'size unavailable'}")
    items.append(_item("cache.pnpm_store", pnpm_bytes, str(pnpm_dir)))

    # --- cache.hermes (report only, manual; never auto)
    hermes_path, hermes_bytes, hermes_err = storage.hermes_cache_target()
    if hermes_err:
        warnings.append(f"cache.hermes: {hermes_err}")
    items.append(_item("cache.hermes", hermes_bytes, hermes_path or ""))

    # --- pkg.pacman_cache (report only, root)
    pac_dir = Path("/var/cache/pacman/pkg")
    pac_bytes, ok, err = storage.du_single(pac_dir)
    if not ok:
        # A non-root `du` cannot read pacman's root-owned download-* dirs; the
        # readable subtotal is still reported, without a warning for that case.
        if _is_root() or not _permission_limited(err):
            warnings.append(f"pkg.pacman_cache: {err or 'size unavailable'}")
    items.append(_item("pkg.pacman_cache", pac_bytes, str(pac_dir)))

    # --- log.journal (report only, root)
    journal_dir = Path("/var/log/journal")
    if not os.path.isdir(journal_dir):
        journal_dir = Path("/run/log/journal")
    # journalctl --disk-usage is the authoritative "takes up" figure; fall back
    # to du only if it is unavailable.
    journal_bytes, jerr = storage.journal_usage(user=False)
    if journal_bytes is None:
        warnings.append(f"log.journal: {jerr or 'disk usage unavailable'}; using du fallback")
        du_bytes, ok, err = storage.du_single(journal_dir)
        if not ok:
            warnings.append(f"log.journal: {err or 'size unavailable'}")
        journal_bytes = du_bytes
    items.append(_item("log.journal", int(journal_bytes or 0), str(journal_dir)))

    # --- log.journal_user (root: shared journal dir, archived user journals)
    user_journal_bytes, uerr = _journal_user_usage()
    if user_journal_bytes is None:
        warnings.append(f"log.journal_user: {uerr or 'size unavailable'}")
    items.append(_item("log.journal_user", int(user_journal_bytes or 0), str(journal_dir)))

    # --- pkg.orphans (report only, root; only when orphans > 0, bytes unknown = 0)
    orphans = _orphan_names(warnings)
    ctx["orphans"] = orphans
    if orphans:
        items.append(_item("pkg.orphans", 0, ""))

    total_safe = sum(i["bytes"] for i in items if i["safe"])
    total_root = sum(i["bytes"] for i in items if i["requires_root"])
    plan = {
        "items": items,
        "total_safe_bytes": total_safe,
        "total_root_bytes": total_root,
    }
    return plan, ctx, warnings


# ---------------------------------------------------------------- apply runners


def _result_row(
    item_id: str,
    *,
    status: str,
    bytes_before: int = 0,
    bytes_after: int = 0,
    freed_bytes: int = 0,
    error: str | None = None,
    ok: bool | None = None,
    detail: str = "",
) -> dict:
    """Per-item result row plus legacy `applied` keys when ``ok`` is given."""
    spec = ALLOWLIST.get(item_id) or {}
    freed = max(0, int(freed_bytes))
    row = {
        "id": item_id,
        "label": spec.get("label") or item_id,
        "status": status,
        "bytes_before": int(bytes_before),
        "bytes_after": int(bytes_after),
        "freed_bytes": freed,
        "error": error,
        "command": spec.get("command") or "",
    }
    if ok is not None:
        row["bytes_freed"] = freed
        row["ok"] = bool(ok)
        row["detail"] = detail
    return row


def _refused_row(item_id: str, reason: str, bytes_: int = 0) -> dict:
    spec = ALLOWLIST.get(item_id)
    return {
        "id": item_id,
        "label": spec["label"] if spec else item_id,
        "status": "refused",
        "bytes_before": int(bytes_),
        "bytes_after": int(bytes_),
        "freed_bytes": 0,
        "error": reason,
        "command": spec["command"] if spec else "",
    }


def _failure_summary(failures: list[str]) -> str:
    if not failures:
        return ""
    text = "; ".join(failures[:5])
    if len(failures) > 5:
        text += f" (+{len(failures) - 5} more)"
    return text


def _apply_trash_old(ctx: dict, warnings: list[str]) -> dict:
    item_id = "trash.old"
    entries: list[Path] = list(ctx.get("trash_entries") or [])
    sizes: dict[str, int] = ctx.get("trash_sizes") or {}
    files_dir: Path = ctx.get("trash_files_dir") or _trash_paths()[0]
    info_dir: Path = ctx.get("trash_info_dir") or _trash_paths()[1]
    if not entries:
        detail = "no trash entries older than 30 days"
        return _result_row(item_id, status="applied", ok=True, detail=detail)
    if not _root_is_safe_dir(files_dir):
        detail = f"refused: trash files dir is not a safe real directory: {files_dir}"
        return _result_row(item_id, status="skipped", ok=False, error=detail, detail=detail)

    info_safe = _is_real_dir(info_dir)
    if not info_safe and os.path.lexists(info_dir):
        warnings.append(f"trash: refusing non-directory/symlink info dir {info_dir}; .trashinfo files left in place")

    before = sum(int(sizes.get(os.path.normpath(str(p)), 0)) for p in entries)
    removed = 0
    failures: list[str] = []
    for p in entries:
        name = p.name
        if not _contained_child(p, files_dir):
            failures.append(f"{name}: path containment check failed")
            continue
        try:
            os.lstat(p)  # never follow symlinks; exists check with the same call
        except FileNotFoundError:
            continue
        except OSError as exc:
            failures.append(f"{name}: {exc.strerror or exc}")
            continue
        try:
            _remove_entry(p, files_dir)
        except FileNotFoundError:
            continue
        except OSError as exc:
            failures.append(f"{name}: {exc.strerror or exc}")
            continue
        removed += 1
        if info_safe:
            info_p = info_dir / (name + ".trashinfo")
            if _contained_child(info_p, info_dir):
                try:
                    ist = os.lstat(info_p)
                    if statmod.S_ISREG(ist.st_mode) or statmod.S_ISLNK(ist.st_mode):
                        os.unlink(info_p)  # unlinks a symlink itself, never its target
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    failures.append(f"{name}.trashinfo: {exc.strerror or exc}")

    # Measure what is still left (normally 0) so bytes_after is a real probe.
    after = 0
    remaining, _w = _old_trash_entries()
    if remaining:
        rem_sizes, _ok, _err = storage.du_map([str(p) for p in remaining], timeout=10.0)
        after = sum(rem_sizes.values())
    freed = max(0, before - after)
    ok = not failures
    error = None if ok else _failure_summary(failures)
    detail = f"removed {removed} trash entr{'y' if removed == 1 else 'ies'}, freed {core.human_bytes(freed)}"
    if failures:
        detail += "; failed: " + _failure_summary(failures)
    return _result_row(item_id, status="applied" if ok else "skipped",
                       bytes_before=before, bytes_after=after, freed_bytes=freed,
                       error=error, ok=ok, detail=detail)


def _apply_thumbnails(ctx: dict, warnings: list[str]) -> dict:
    item_id = "cache.thumbnails"
    root = core.HOME / ".cache" / "thumbnails"
    if not os.path.lexists(root):
        detail = "thumbnail cache not present"
        return _result_row(item_id, status="applied", ok=True, detail=detail)
    if not _root_is_safe_dir(root):
        detail = f"refused: {root} is not a safe real directory (symlink or non-directory)"
        return _result_row(item_id, status="skipped", ok=False, error=detail, detail=detail)

    before, ok_before, err_before = storage.du_single(root)
    try:
        with os.scandir(root) as it:
            children = [Path(de.path) for de in it]
    except OSError as exc:
        detail = f"cannot list {root}: {exc.strerror or exc}"
        return _result_row(item_id, status="skipped", ok=False,
                           bytes_before=int(before) if ok_before else 0,
                           bytes_after=int(before) if ok_before else 0,
                           error=detail, detail=detail)

    failures: list[str] = []
    removed = 0
    for child in children:
        if not _contained_child(child, root):
            failures.append(f"{child.name}: path containment check failed")
            continue
        try:
            _remove_entry(child, root)
        except FileNotFoundError:
            continue
        except OSError as exc:
            failures.append(f"{child.name}: {exc.strerror or exc}")
            continue
        removed += 1

    after, ok_after, err_after = storage.du_single(root)
    if not ok_before:
        warnings.append(f"cache.thumbnails: could not measure before size: {err_before or 'du failed'}")
    if not ok_after:
        warnings.append(f"cache.thumbnails: could not measure after size: {err_after or 'du failed'}")
    bytes_before = int(before) if ok_before else 0
    bytes_after = int(after) if ok_after else bytes_before
    freed = max(0, bytes_before - bytes_after) if ok_before and ok_after else 0
    ok = not failures
    error = None if ok else _failure_summary(failures)
    if not children:
        detail = "thumbnail cache already empty"
    else:
        detail = f"removed {removed} item(s) from {root}, freed {core.human_bytes(freed)}"
    if failures:
        detail += "; failed: " + _failure_summary(failures)
    return _result_row(item_id, status="applied" if ok else "skipped",
                       bytes_before=bytes_before, bytes_after=bytes_after,
                       freed_bytes=freed, error=error, ok=ok, detail=detail)


def _apply_pnpm_store(ctx: dict, warnings: list[str]) -> dict:
    """Run the fixed argv ``pnpm store prune`` (no shell, no sudo, 120 s)."""
    item_id = "cache.pnpm_store"
    pnpm_dir = core.HOME / ".local" / "share" / "pnpm" / "store"
    before, ok_before, err_before = storage.du_single(pnpm_dir, timeout=15.0)
    res = core.run(list(PNPM_PRUNE_ARGV), timeout=PNPM_PRUNE_TIMEOUT_S)
    after, ok_after, err_after = storage.du_single(pnpm_dir, timeout=15.0)
    if not ok_before:
        warnings.append(f"cache.pnpm_store: could not measure before size: {err_before or 'du failed'}")
    if not ok_after:
        warnings.append(f"cache.pnpm_store: could not measure after size: {err_after or 'du failed'}")
    bytes_before = int(before) if ok_before else 0
    bytes_after = int(after) if ok_after else bytes_before
    freed = max(0, bytes_before - bytes_after) if ok_before and ok_after else 0
    ok = res.rc == 0
    error = None if ok else (res.err_short or f"pnpm store prune exit {res.rc}")
    if ok:
        detail = (f"pnpm store prune: {core.human_bytes(bytes_before)} -> "
                  f"{core.human_bytes(bytes_after)}, freed {core.human_bytes(freed)}")
        if res.out.strip():
            tail = res.out.strip().splitlines()[-1]
            detail += f" — {tail[:160]}"
    else:
        detail = f"pnpm store prune failed: {error}"
    return _result_row(item_id, status="applied" if ok else "skipped",
                       bytes_before=bytes_before, bytes_after=bytes_after,
                       freed_bytes=freed, error=error, ok=ok, detail=detail)


def _journal_denied_message(res) -> str | None:
    """Detect journalctl's misleading rc=0 'Permission denied' delete failures."""
    blob = f"{res.out}\n{res.err}"
    low = blob.lower()
    if "permission denied" not in low and "failed to delete archived journal" not in low:
        return None
    for ln in blob.splitlines():
        s = ln.strip()
        if "permission denied" in s.lower() or "failed to delete" in s.lower():
            return s[:240]
    return "permission denied"


def _apply_journal_common(item_id: str, argv: tuple[str, ...], user_variant: bool,
                          warnings: list[str]) -> dict:
    """Run a fixed-argv root journal vacuum and measure the real freed bytes."""
    if user_variant:
        before, err_before = _journal_user_usage(timeout=10.0)
    else:
        before, err_before = storage.journal_usage(user=False, timeout=10.0)
    res = core.run(list(argv), timeout=JOURNAL_VACUUM_TIMEOUT_S)
    if user_variant:
        after, err_after = _journal_user_usage(timeout=10.0)
    else:
        after, err_after = storage.journal_usage(user=False, timeout=10.0)
    bus_msg = "no journal files"
    if before is None and err_before and bus_msg not in err_before.lower():
        warnings.append(f"{item_id}: could not measure before size: {err_before}")
    if after is None and err_after and bus_msg not in err_after.lower():
        warnings.append(f"{item_id}: could not measure after size: {err_after}")
    bytes_before = int(before) if before is not None else 0
    bytes_after = int(after) if after is not None else bytes_before
    freed = max(0, bytes_before - bytes_after) if before is not None and after is not None else 0
    denied = _journal_denied_message(res)
    ok = res.rc == 0 and denied is None
    if denied is not None:
        error = f"permission denied deleting journal files (requires root/write access to /var/log/journal): {denied}"
        detail = f"journal vacuum failed: {error}"
    elif res.rc != 0:
        error = res.err_short or f"journalctl exit {res.rc}"
        detail = f"journal vacuum failed: {error}"
    else:
        error = None
        detail = (f"{' '.join(argv)}: {core.human_bytes(bytes_before)} -> "
                  f"{core.human_bytes(bytes_after)}, freed {core.human_bytes(freed)}")
        if user_variant:
            detail += " (root vacuum of shared /var/log/journal covers archived user journals)"
    return _result_row(item_id, status="applied" if ok else "skipped",
                       bytes_before=bytes_before, bytes_after=bytes_after,
                       freed_bytes=freed, error=error, ok=ok, detail=detail)


def _apply_journal_root(ctx: dict, warnings: list[str]) -> dict:
    """Root runner: ``journalctl --vacuum-size=500M`` (system journal)."""
    return _apply_journal_common("log.journal", JOURNAL_VACUUM_ARGV, False, warnings)


def _apply_journal_user(ctx: dict, warnings: list[str]) -> dict:
    """Root runner: shared journal vacuum also removes archived user-* files.

    Unprivileged `journalctl --user --vacuum-size=...` exits 0 while failing to
    delete root-owned archived files; this runner is only reached as euid 0
    (root CLI invocation), and any residual Permission denied is reported as
    skipped rather than applied 0 B.
    """
    return _apply_journal_common("log.journal_user", JOURNAL_USER_ROOT_ARGV, True, warnings)


def _apply_pacman_cache(ctx: dict, warnings: list[str]) -> dict:
    """Root runner: fixed argv ``paccache -rk2`` (keeps 2 old versions)."""
    item_id = "pkg.pacman_cache"
    cache_dir = Path("/var/cache/pacman/pkg")
    before, ok_before, err_before = storage.du_single(cache_dir, timeout=30.0)
    res = core.run(list(PACCACHE_ARGV), timeout=PACCACHE_TIMEOUT_S)
    after, ok_after, err_after = storage.du_single(cache_dir, timeout=30.0)
    if not ok_before:
        warnings.append(f"pkg.pacman_cache: could not measure before size: {err_before or 'du failed'}")
    if not ok_after:
        warnings.append(f"pkg.pacman_cache: could not measure after size: {err_after or 'du failed'}")
    bytes_before = int(before) if ok_before else 0
    bytes_after = int(after) if ok_after else bytes_before
    freed = max(0, bytes_before - bytes_after) if ok_before and ok_after else 0
    ok = res.rc == 0
    error = None if ok else (res.err_short or f"paccache exit {res.rc}")
    if ok:
        detail = (f"paccache -rk2: {core.human_bytes(bytes_before)} -> "
                  f"{core.human_bytes(bytes_after)}, freed {core.human_bytes(freed)}")
        if res.out.strip():
            tail = res.out.strip().splitlines()[-1]
            detail += f" — {tail[:160]}"
    else:
        detail = f"paccache -rk2 failed: {error}"
    return _result_row(item_id, status="applied" if ok else "skipped",
                       bytes_before=bytes_before, bytes_after=bytes_after,
                       freed_bytes=freed, error=error, ok=ok, detail=detail)


def _apply_orphans(ctx: dict, warnings: list[str]) -> dict:
    """Root runner: ``pacman -Rns --noconfirm`` with validated orphan names.

    No shell and no command substitution: names come from ``pacman -Qtdq``
    (via _orphan_names) and are validated before being passed as argv.
    """
    item_id = "pkg.orphans"
    if isinstance(ctx.get("orphans"), list):
        raw_names = ctx.get("orphans") or []
    else:
        raw_names = _orphan_names(warnings)
    names = [str(n).strip() for n in raw_names if str(n).strip()]
    if not names:
        detail = "no orphaned packages"
        return _result_row(item_id, status="applied", ok=True, detail=detail)
    bad = [n for n in names if not _ORPHAN_NAME_RE.fullmatch(n)]
    if bad:
        detail = f"refused: unexpected package name(s) in orphan list: {bad[:4]!r}"
        return _result_row(item_id, status="skipped", ok=False, error=detail, detail=detail)
    res = core.run([*PACMAN_ORPHANS_ARGV, *names], timeout=PACMAN_ORPHANS_TIMEOUT_S)
    ok = res.rc == 0
    error = None if ok else (res.err_short or f"pacman exit {res.rc}")
    shown = ", ".join(names[:8]) + (f" (+{len(names) - 8} more)" if len(names) > 8 else "")
    if ok:
        detail = f"pacman -Rns --noconfirm: removed {len(names)} orphan package(s): {shown}"
    else:
        detail = f"pacman -Rns --noconfirm failed for {len(names)} orphan package(s): {error}"
    return _result_row(item_id, status="applied" if ok else "skipped",
                       error=error, ok=ok, detail=detail)


def _execute_item(rid: str, ctx: dict, warnings: list[str]) -> dict:
    """Run one allowlisted automated/root runner; callers already filtered policy."""
    if rid == "trash.old":
        row = _apply_trash_old(ctx, warnings)
    elif rid == "cache.thumbnails":
        row = _apply_thumbnails(ctx, warnings)
    elif rid == "cache.pnpm_store":
        row = _apply_pnpm_store(ctx, warnings)
    elif rid == "pkg.pacman_cache":
        row = _apply_pacman_cache(ctx, warnings)
    elif rid == "log.journal":
        row = _apply_journal_root(ctx, warnings)
    elif rid == "log.journal_user":
        row = _apply_journal_user(ctx, warnings)
    elif rid == "pkg.orphans":
        row = _apply_orphans(ctx, warnings)
    else:  # defensive: unreachable via cmd_cleanup_run's allowlist checks
        spec = ALLOWLIST.get(rid)
        reason = f"no automated runner for {rid!r}; run manually: {spec['command'] if spec else 'n/a'}"
        return _refused_row(rid, reason)
    if not row.get("ok", False):
        warnings.append(f"{rid}: {row.get('detail') or row.get('error') or 'failed'}")
    return row


# ---------------------------------------------------------------- text / handlers


def _plan_text(plan: dict, dry_run: bool = False) -> str:
    if dry_run:
        head = (f"cleanup run (dry run) — would free {core.human_bytes(plan['total_safe_bytes'])} safely; "
                f"{core.human_bytes(plan['total_root_bytes'])} more would need root")
    else:
        head = (f"cleanup plan — reclaimable {core.human_bytes(plan['total_safe_bytes'])} safely; "
                f"{core.human_bytes(plan['total_root_bytes'])} more needs root")
    lines = [head]
    verb = "would free" if dry_run else "reclaimable"
    for it in plan["items"]:
        tag = "safe" if it["safe"] else ("root" if it["requires_root"] else "manual")
        if it["id"] == "pkg.orphans":
            lines.append(f"  [{tag}] {it['id']:<17} orphans present — {it['label']}  ->  {it['command']}")
        else:
            lines.append(
                f"  [{tag}] {it['id']:<17} {verb} {core.human_bytes(it['bytes'])} — {it['label']}  ->  {it['command']}"
            )
    return "\n".join(lines)


def _run_text(data: dict) -> str:
    results = data.get("results")
    if not isinstance(results, list):
        results = [
            dict(row, status="applied" if row.get("ok") else "skipped",
                 label=ALLOWLIST.get(row["id"], {}).get("label", row["id"]),
                 freed_bytes=row.get("bytes_freed", 0), error=None)
            for row in data["applied"]
        ]
    applied = sum(1 for row in results if row.get("status") == "applied")
    lines = [f"cleanup run — applied {applied} item(s)"]
    for row in results:
        status = row.get("status", "applied")
        if status == "applied":
            lines.append(
                f"  [applied] {row['id']}: freed {core.human_bytes(row.get('freed_bytes', row.get('bytes_freed', 0)))}"
                f" — {row.get('detail', '')}"
            )
        else:
            lines.append(f"  [{status}] {row['id']}: {row.get('error') or row.get('detail') or ''}")
    if not results:
        lines.append("  nothing applied (no items selected)")
    return "\n".join(lines)


@core.command("cleanup plan", help="Read-only cleanup plan for allowlisted items (safe / root / manual).")
def cmd_cleanup_plan(argv: list[str], opts: dict) -> dict:
    p = core.parser("cleanup plan", "Read-only cleanup plan (allowlisted items only).")
    p.parse_args(argv)
    plan, _ctx, warnings = _collect_plan()
    return core.result(plan, warnings=warnings, text=_plan_text(plan, dry_run=False))


@core.command("cleanup run", help="Dry-run cleanup plan; with --yes apply allowlisted items [--id ID ...].")
def cmd_cleanup_run(argv: list[str], opts: dict) -> dict:
    p = core.parser(
        "cleanup run",
        "Dry-run by default; --yes applies the safe items, or the explicit --id allowlisted "
        "non-root items with an automated runner (never runs sudo).",
    )
    p.add_argument("--yes", action="store_true", help="Apply cleanup items (never runs sudo)")
    p.add_argument("--id", dest="ids", action="append", default=[], metavar="ID",
                   help="Apply a specific allowlisted non-root id with an automated runner (repeatable)")
    args = p.parse_args(argv)

    plan, ctx, warnings = _collect_plan()

    if not args.yes:
        data = {"dry_run": True, "applied": [], "plan": plan}
        return core.result(data, warnings=warnings, text=_plan_text(plan, dry_run=True))

    plan_bytes = {item["id"]: int(item.get("bytes") or 0) for item in plan["items"]}
    requested = list(args.ids or [])
    applied: list[dict] = []
    results: list[dict] = []
    if requested:
        seen: set[str] = set()
        for rid in requested:
            if rid in seen:
                continue
            seen.add(rid)
            spec = ALLOWLIST.get(rid)
            if spec is None:
                reason = f"unknown cleanup id {rid!r} (not in allowlist)"
                warnings.append(f"refused: {reason}")
                results.append(_refused_row(rid, reason))
                continue
            if spec["requires_root"]:
                if _is_root() and rid in ROOT_RUNNERS:
                    row = _execute_item(rid, ctx, warnings)
                    applied.append(row)
                    results.append(row)
                    continue
                reason = f"requires root; run manually: {spec['command']}"
                warnings.append(f"refused: cleanup id {rid!r} {reason}")
                results.append(_refused_row(rid, reason, plan_bytes.get(rid, 0)))
                continue
            if rid not in AUTOMATED_RUNNERS:
                reason = f"no automated runner; run manually: {spec['command']}"
                warnings.append(f"refused: cleanup id {rid!r} {reason}")
                results.append(_refused_row(rid, reason, plan_bytes.get(rid, 0)))
                continue
            row = _execute_item(rid, ctx, warnings)
            applied.append(row)
            results.append(row)
    else:
        targets = [
            i["id"] for i in plan["items"]
            if i["safe"] and not i["requires_root"] and i["id"] in AUTOMATED_RUNNERS
        ]
        for rid in targets:
            row = _execute_item(rid, ctx, warnings)
            applied.append(row)
            results.append(row)

    data = {"dry_run": False, "applied": applied, "results": results, "plan": plan}
    return core.result(data, warnings=warnings, text=_run_text(data))
