"""archctl packages commands: search, info, list, history, installed, graph, audit.

Read-only pacman/yay wrappers. All external calls go through core.run() so a
missing tool or timeout degrades to warnings instead of exceptions.
"""

from __future__ import annotations

import concurrent.futures
import gzip
import json
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

from .. import core

PACMAN_TIMEOUT = 15
YAY_TIMEOUT = 25
PACMAN_LOG = "/var/log/pacman.log"
MAX_SEARCH_RESULTS = 60

# packages installed
SYNC_DB_DIR = "/var/lib/pacman/sync"
OFFICIAL_REPOS = ("core", "extra", "multilib")
SINGLETON_PROMOTE_BYTES = 10 * 1024 * 1024  # single-package clusters >= 10 MiB
CLUSTER_PACKAGE_CAP = 40

# packages graph (installed dependency graph from the local db)
GRAPH_NODE_CAP = 5000
GRAPH_DEPTH_MIN = 0
GRAPH_DEPTH_MAX = 3
GRAPH_DEPTH_DEFAULT = 1

# packages audit (Arch Linux Security Tracker, official repos only)
AUDIT_FEED_URL = "https://security.archlinux.org/issues/all.json"
AUDIT_CACHE_KEY = "packages_audit_feed"
AUDIT_TTL_S = 12 * 3600
AUDIT_TIMEOUT = 15
AUDIT_MAX_BYTES = 32 * 1024 * 1024
AUDIT_WORKERS = 8
AUDIT_ISSUE_URL = "https://security.archlinux.org/{id}"
AUDIT_PACKAGE_URL = "https://security.archlinux.org/package/{name}"

_SEARCH_HEADER_RE = re.compile(r"^([^/\s]+)/([^\s]+)\s+(\S+)(?:\s+(.*))?$")
_INSTALLED_BRACKET_RE = re.compile(r"\[installed(?::\s*([^\]]*))?\]", re.IGNORECASE)
_INSTALLED_PAREN_RE = re.compile(r"\(installed(?::\s*([^)]*))?\)", re.IGNORECASE)
_VOTES_RE = re.compile(r"\(\s*([+-]?\d+)\s*[,\s]\s*([0-9]+(?:\.[0-9]+)?)\s*\)")
_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)\s*$")
_LOG_OP_RE = re.compile(
    r"^\[([^\]]+)\]\s+\[ALPM\]\s+(installed|upgraded|reinstalled|removed)\s+(\S+)\s+\((.+)\)\s*$"
)

_SIZE_UNITS = {
    "b": 1,
    "kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3, "tib": 1024 ** 4, "pib": 1024 ** 5,
    "kb": 1000, "mb": 1000 ** 2, "gb": 1000 ** 3, "tb": 1000 ** 4, "pb": 1000 ** 5,
}


# ------------------------------------------------------------------ helpers

def _installed_map() -> dict[str, str]:
    """Return {pkg: installed_version} from `pacman -Q` (empty on failure)."""
    res = core.run(["pacman", "-Q"], timeout=PACMAN_TIMEOUT)
    if not res.ok:
        return {}
    out: dict[str, str] = {}
    for line in res.lines:
        parts = line.split(maxsplit=1)
        if len(parts) == 2:
            out[parts[0]] = parts[1].strip()
    return out


def _parse_size(raw: str | None) -> int | None:
    if not raw:
        return None
    m = _SIZE_RE.match(raw)
    if not m:
        return None
    unit = _SIZE_UNITS.get(m.group(2).lower())
    if unit is None:
        return None
    try:
        return int(round(float(m.group(1)) * unit))
    except (TypeError, ValueError):
        return None


def _parse_kv_blocks(text: str) -> list[dict[str, str]]:
    """Parse `Key : Value` blocks (blank-line separated) into a list of dicts."""
    blocks: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    last_key: str | None = None
    for raw in text.splitlines():
        if not raw.strip():
            if cur:
                blocks.append(cur)
                cur = {}
                last_key = None
            continue
        if raw[0].isspace():
            if last_key is not None:
                cont = raw.strip()
                if cont:
                    prev = cur.get(last_key, "")
                    cur[last_key] = f"{prev}\n{cont}" if prev else cont
            continue
        if ":" not in raw:
            last_key = None
            continue
        key, _, val = raw.partition(":")
        key = key.strip()
        if not key:
            last_key = None
            continue
        cur[key] = val.strip()
        last_key = key
    if cur:
        blocks.append(cur)
    return blocks


def _parse_kv_block(text: str) -> dict[str, str] | None:
    """Parse `Key : Value` lines (with indented continuation lines) into a dict.

    If pacman emits several blocks (separated by a blank line), the first one
    is returned.
    """
    blocks = _parse_kv_blocks(text)
    return blocks[0] if blocks else None


def _parse_install_date(raw: str | None) -> str | None:
    """C-locale pacman date (`Tue Nov 10 14:36:30 2026`) → ISO local string."""
    if not raw:
        return None
    parts = raw.split()
    if len(parts) < 5:
        return None
    try:
        dt = datetime.strptime(f"{parts[2]} {parts[1]} {parts[4]} {parts[3]}", "%d %b %Y %H:%M:%S")
        return dt.astimezone().isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError):
        return None


def _parse_search(text: str) -> list[dict]:
    """Parse `pacman -Ss` / `yay -Ss` stanza pairs into result dicts."""
    results: list[dict] = []
    current: dict | None = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if raw[0].isspace():
            if current is not None:
                desc = raw.strip()
                if desc:
                    if current["description"]:
                        current["description"] += " " + desc
                    else:
                        current["description"] = desc
            continue
        m = _SEARCH_HEADER_RE.match(raw)
        if not m:
            current = None
            continue
        repo, name, version, rest = m.group(1), m.group(2), m.group(3), m.group(4) or ""

        installed = False
        installed_version: str | None = None
        marker = _INSTALLED_BRACKET_RE.search(rest) or _INSTALLED_PAREN_RE.search(rest)
        if marker:
            installed = True
            installed_version = (marker.group(1) or "").strip() or None

        votes: int | None = None
        popularity: float | None = None
        vm = _VOTES_RE.search(rest)
        if vm:
            try:
                votes = int(vm.group(1))
                popularity = float(vm.group(2))
            except (TypeError, ValueError):
                votes = None
                popularity = None

        current = {
            "name": name,
            "version": version,
            "repo": repo,
            "installed": installed,
            "installed_version": installed_version,
            "description": "",
        }
        if votes is not None:
            current["votes"] = votes
            current["popularity"] = popularity
        results.append(current)
    return results


def _resolve_installed(results: list[dict]) -> None:
    """Fill in installed state/versions from the local package database."""
    if not results:
        return
    needs_map = any((not r["installed"]) or not r.get("installed_version") for r in results)
    if not needs_map:
        return
    imap = _installed_map()
    if not imap:
        return
    for r in results:
        version = imap.get(r["name"])
        if version is None:
            continue
        r["installed"] = True
        if not r.get("installed_version"):
            r["installed_version"] = version


def _split_words(raw: str | None) -> list[str]:
    if not raw or raw.strip() == "None":
        return []
    return [tok for tok in raw.split() if tok and tok != "None"]


def _split_optional(raw: str | None) -> list[str]:
    if not raw or raw.strip() == "None":
        return []
    out: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        for part in re.split(r"\s{2,}", line):
            part = part.strip()
            if part and part != "None":
                out.append(part)
    return out


def _op_from_match(m: re.Match) -> dict:
    ts, action, name, payload = m.group(1), m.group(2), m.group(3), m.group(4).strip()
    if action == "upgraded" and "->" in payload:
        version = payload.rsplit("->", 1)[1].strip()
    else:
        version = payload
    return {"ts": ts, "action": action, "name": name, "version": version}


def _read_log() -> tuple[str | None, str | None]:
    path = Path(PACMAN_LOG)
    try:
        return path.read_text(errors="replace"), None
    except OSError as exc:
        return None, f"cannot read {PACMAN_LOG}: {exc.strerror or exc}"


def _parse_log_ops(text: str) -> list[dict]:
    ops: list[dict] = []
    for line in text.splitlines():
        m = _LOG_OP_RE.match(line)
        if m:
            ops.append(_op_from_match(m))
    return ops


def _finalize_transaction(tx: dict) -> dict:
    packages = tx["packages"]
    actions = {p["action"] for p in packages}
    if len(actions) == 1:
        tx["action"] = packages[0]["action"]
    else:
        tx["action"] = "mixed"
    tx["count"] = len(packages)
    return tx


def _parse_log_transactions(text: str) -> list[dict]:
    """Group contiguous ALPM package ops by timestamp into transactions."""
    transactions: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        if "[ALPM]" in line and (
            "transaction started" in line or "transaction completed" in line
        ):
            if current is not None:
                transactions.append(_finalize_transaction(current))
                current = None
            continue
        m = _LOG_OP_RE.match(line)
        if not m:
            continue
        op = _op_from_match(m)
        entry = {"name": op["name"], "version": op["version"], "action": op["action"]}
        if current is not None and current["ts"] == op["ts"]:
            current["packages"].append(entry)
        else:
            if current is not None:
                transactions.append(_finalize_transaction(current))
            current = {"ts": op["ts"], "packages": [entry]}
    if current is not None:
        transactions.append(_finalize_transaction(current))
    return transactions


# ------------------------------------------------------------------ search

@core.command("packages search", help="Search official repos (pacman -Ss) or AUR (yay -Ss)")
def cmd_search(argv: list[str], opts: dict) -> dict:
    parser = core.parser("packages search", "Search official repositories or the AUR")
    parser.add_argument("query", help="package name or search term")
    parser.add_argument("--aur", action="store_true", help="search the AUR with yay")
    args = parser.parse_args(argv)

    query = args.query
    source = "aur" if args.aur else "official"
    warnings: list[str] = []

    if args.aur:
        if not core.which("yay"):
            warnings.append("yay is not installed; AUR search skipped")
            results: list[dict] = []
        else:
            res = core.run(["yay", "-Ss", query, "--color", "never"], timeout=YAY_TIMEOUT)
            results = _parse_search(res.out) if res.out else []
            if res.rc == 127:
                warnings.append("yay is not available")
                results = []
            elif res.rc == 124:
                warnings.append(f"yay -Ss timed out after {YAY_TIMEOUT}s")
            elif res.rc != 0:
                msg = res.err_short or f"exit {res.rc}"
                if results:
                    warnings.append(f"yay -Ss exited {res.rc}: {msg}")
                elif res.err_short and not any(
                    s in res.err_short.lower() for s in ("no packages found", "no packages match", "no aur")
                ):
                    warnings.append(f"yay -Ss failed: {msg}")
    else:
        res = core.run(["pacman", "-Ss", query, "--color", "never"], timeout=PACMAN_TIMEOUT)
        results = _parse_search(res.out) if res.out else []
        if res.rc == 127:
            warnings.append("pacman is not available")
            results = []
        elif res.rc == 124:
            warnings.append(f"pacman -Ss timed out after {PACMAN_TIMEOUT}s")
        elif res.rc != 0 and not results:
            # `pacman -Ss` exits 1 with no output when nothing matches; that is
            # a normal empty result, not a failure.
            msg = res.err_short or f"exit {res.rc}"
            if not (res.rc == 1 and not res.err_short):
                warnings.append(f"pacman -Ss failed: {msg}")

    _resolve_installed(results)

    truncated = len(results) > MAX_SEARCH_RESULTS
    if truncated:
        results = results[:MAX_SEARCH_RESULTS]

    data = {
        "query": query,
        "source": source,
        "count": len(results),
        "results": results,
        "truncated": truncated,
    }

    lines = [
        f"{len(results)} result(s) for {query!r} ({source})"
        + (" [truncated]" if truncated else "")
    ]
    for r in results:
        mark = ""
        if r["installed"]:
            ver = r.get("installed_version")
            mark = f" [installed{': ' + ver if ver else ''}]"
        lines.append(f"{r['repo']}/{r['name']} {r['version']}{mark}")
        if r["description"]:
            lines.append(f"    {r['description']}")
    return core.result(data, warnings=warnings or None, text="\n".join(lines))


# ------------------------------------------------------------------ info

@core.command("packages info", help="Show local and sync package details")
def cmd_info(argv: list[str], opts: dict) -> dict:
    parser = core.parser("packages info", "Show installed and repository details for a package")
    parser.add_argument("pkg", help="package name")
    args = parser.parse_args(argv)

    pkg = args.pkg
    warnings: list[str] = []

    local_res = core.run(["pacman", "-Qi", pkg], timeout=PACMAN_TIMEOUT)
    local = _parse_kv_block(local_res.out) if local_res.ok and local_res.out else None
    if local_res.rc == 124:
        warnings.append(f"pacman -Qi timed out after {PACMAN_TIMEOUT}s")
    elif local_res.rc == 127:
        warnings.append("pacman is not available")

    sync_res = core.run(["pacman", "-Si", pkg], timeout=PACMAN_TIMEOUT)
    sync = _parse_kv_block(sync_res.out) if sync_res.ok and sync_res.out else None
    if sync_res.rc == 124:
        warnings.append(f"pacman -Si timed out after {PACMAN_TIMEOUT}s")
    elif sync_res.rc == 127 and "pacman is not available" not in warnings:
        warnings.append("pacman is not available")

    installed = local is not None
    if local is None and sync is None:
        if local_res.rc not in (124, 127) and sync_res.rc not in (124, 127):
            warnings.append(f"package not found: {pkg}")
    elif local is None:
        warnings.append(f"package not installed: {pkg}")
    elif sync is None:
        warnings.append(f"package not found in sync repositories: {pkg} (foreign/AUR?)")

    name = (local or {}).get("Name") or (sync or {}).get("Name") or pkg

    depends_src = local if local is not None else sync
    depends = _split_words((depends_src or {}).get("Depends On"))
    optional_deps = _split_optional((depends_src or {}).get("Optional Deps"))
    required_by = _split_words((local or {}).get("Required By"))

    description = (local or {}).get("Description") or (sync or {}).get("Description")
    url = (local or {}).get("URL") or (sync or {}).get("URL")

    installed_bytes = _parse_size(
        (local or {}).get("Installed Size") or (sync or {}).get("Installed Size")
    )
    download_bytes = _parse_size((sync or {}).get("Download Size"))

    files_count: int | None = None
    if installed:
        files_res = core.run(["pacman", "-Qlq", pkg], timeout=PACMAN_TIMEOUT)
        if files_res.ok:
            files_count = len(files_res.lines)
        elif files_res.rc == 124:
            warnings.append(f"pacman -Qlq timed out after {PACMAN_TIMEOUT}s")
        else:
            warnings.append(f"could not list files for {pkg}: {files_res.err_short or files_res.rc}")

    local_ver = (local or {}).get("Version")
    sync_ver = (sync or {}).get("Version")
    if local_ver and sync_ver:
        update_available: bool | None = local_ver != sync_ver
    else:
        update_available = None

    data = {
        "name": name,
        "installed": installed,
        "local": local,
        "sync": sync,
        "depends": depends,
        "optional_deps": optional_deps,
        "required_by": required_by,
        "files_count": files_count,
        "description": description,
        "url": url,
        "size": {
            "installed_bytes": installed_bytes,
            "download_bytes": download_bytes,
        },
        "update_available": update_available,
    }

    lines = [f"{name}: {'installed' if installed else 'not installed'}"]
    if local_ver:
        lines.append(f"  local version : {local_ver}")
    if sync_ver:
        lines.append(f"  sync version  : {sync_ver}")
    if description:
        lines.append(f"  description   : {description}")
    if url:
        lines.append(f"  url           : {url}")
    if files_count is not None:
        lines.append(f"  files         : {files_count}")
    if update_available is not None:
        lines.append(f"  update        : {'available' if update_available else 'up to date'}")
    return core.result(data, warnings=warnings or None, text="\n".join(lines))


# ------------------------------------------------------------------ list

@core.command("packages list", help="List orphan, foreign, explicit or recently changed packages")
def cmd_list(argv: list[str], opts: dict) -> dict:
    parser = core.parser("packages list", "List packages by category")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--orphans", action="store_true", help="installed orphans (default)")
    group.add_argument("--foreign", action="store_true", help="foreign/AUR packages")
    group.add_argument("--explicit", action="store_true", help="explicitly installed packages")
    group.add_argument("--recent", nargs="?", const=15, type=int, metavar="N",
                       help="recent package log entries, newest first (default 15)")
    args = parser.parse_args(argv)

    warnings: list[str] = []
    if args.orphans:
        mode = "orphans"
    elif args.foreign:
        mode = "foreign"
    elif args.explicit:
        mode = "explicit"
    elif args.recent is not None:
        mode = "recent"
    else:
        mode = "orphans"

    packages: list[dict] = []

    if mode == "recent":
        if args.recent < 0:
            parser.error("--recent must be >= 0")
        text, err = _read_log()
        if err:
            warnings.append(err)
            ops: list[dict] = []
        else:
            ops = _parse_log_ops(text or "")
        ops.reverse()
        if args.recent:
            ops = ops[: args.recent]
        else:
            ops = []
        packages = [
            {"ts": op["ts"], "action": op["action"], "name": op["name"], "version": op["version"]}
            for op in ops
        ]
    elif mode == "orphans":
        res = core.run(["pacman", "-Qtdq"], timeout=PACMAN_TIMEOUT)
        names: list[str] = []
        if res.rc == 0:
            names = [ln.strip() for ln in res.lines if ln.strip()]
        elif res.rc == 1 and not res.out.strip():
            names = []
        elif res.rc == 127:
            warnings.append("pacman is not available")
        elif res.rc == 124:
            warnings.append(f"pacman -Qtdq timed out after {PACMAN_TIMEOUT}s")
        else:
            warnings.append(f"pacman -Qtdq failed: {res.err_short or res.rc}")
        if names:
            versions = _installed_map()
            packages = [
                {"name": n, "version": versions.get(n)} for n in sorted(set(names))
            ]
    elif mode == "foreign":
        res = core.run(["pacman", "-Qm"], timeout=PACMAN_TIMEOUT)
        if res.ok:
            rows = []
            for line in res.lines:
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    rows.append({"name": parts[0], "version": parts[1].strip()})
            packages = sorted(rows, key=lambda r: r["name"])
        elif res.rc == 1 and not res.out.strip() and (
            not res.err.strip() or "no packages found" in res.err_short.lower()
        ):
            packages = []
        elif res.rc == 127:
            warnings.append("pacman is not available")
        elif res.rc == 124:
            warnings.append(f"pacman -Qm timed out after {PACMAN_TIMEOUT}s")
        else:
            warnings.append(f"pacman -Qm failed: {res.err_short or res.rc}")
    else:  # explicit
        res = core.run(["pacman", "-Qqe"], timeout=PACMAN_TIMEOUT)
        if res.ok:
            names = [ln.strip() for ln in res.lines if ln.strip()]
            versions = _installed_map() if names else {}
            packages = [
                {"name": n, "version": versions.get(n)} for n in sorted(set(names))
            ]
        elif res.rc == 1 and not res.out.strip() and (
            not res.err.strip() or "no packages found" in res.err_short.lower()
        ):
            packages = []
        elif res.rc == 127:
            warnings.append("pacman is not available")
        elif res.rc == 124:
            warnings.append(f"pacman -Qqe timed out after {PACMAN_TIMEOUT}s")
        else:
            warnings.append(f"pacman -Qqe failed: {res.err_short or res.rc}")

    data = {"mode": mode, "count": len(packages), "packages": packages}

    lines = [f"{mode}: {len(packages)} package(s)"]
    for p in packages:
        if mode == "recent":
            lines.append(f"  {p['ts']}  {p['action']:<11} {p['name']} {p['version']}")
        else:
            lines.append(f"  {p['name']} {p['version'] or ''}".rstrip())
    return core.result(data, warnings=warnings or None, text="\n".join(lines))


# ------------------------------------------------------------------ history

@core.command("packages history", help="Show pacman transactions grouped by timestamp")
def cmd_history(argv: list[str], opts: dict) -> dict:
    parser = core.parser("packages history", "Show recent pacman transaction history")
    parser.add_argument("--limit", type=int, default=20, metavar="N",
                        help="maximum transactions to return (default 20)")
    args = parser.parse_args(argv)
    if args.limit < 0:
        parser.error("--limit must be >= 0")

    warnings: list[str] = []
    text, err = _read_log()
    if err:
        warnings.append(err)
        transactions: list[dict] = []
    else:
        transactions = _parse_log_transactions(text or "")
    transactions.reverse()
    transactions = transactions[: args.limit] if args.limit else []

    data = {"count": len(transactions), "transactions": transactions}

    lines = [f"history: {len(transactions)} transaction(s)"]
    for tx in transactions:
        lines.append(f"  {tx['ts']}  {tx['action']} ({tx['count']})")
        for p in tx["packages"]:
            lines.append(f"    {p['action']:<11} {p['name']} {p['version']}")
    return core.result(data, warnings=warnings or None, text="\n".join(lines))


# ---------------------------------------------------------------------------
# packages installed — footprint, repository resolution and size clusters
# ---------------------------------------------------------------------------

def _sync_repo_map(sync_dir: str | Path = SYNC_DB_DIR) -> dict[str, str]:
    """Map package name → sync repository from pacman's sync databases.

    `pacman -Qi` does not expose Repository, so read the local sync dbs
    (/var/lib/pacman/sync/*.db: gzip-compressed tar of `<pkg-ver>/desc`) with a
    small stdlib scanner. Only `%NAME%` is read from each desc. Failures are
    swallowed; callers warn when the map comes back empty.
    """
    mapping: dict[str, str] = {}
    try:
        paths = sorted(Path(sync_dir).glob("*.db"))
    except OSError:
        return mapping
    for path in paths:
        repo = path.name[:-3]
        try:
            raw = gzip.decompress(path.read_bytes())
        except Exception:
            continue
        offset = 0
        total = len(raw)
        pending_name: str | None = None
        while offset + 512 <= total:
            header = raw[offset:offset + 512]
            if header[0] == 0:
                break
            name = header[0:100].split(b"\0", 1)[0].decode("utf-8", "replace")
            prefix = header[345:500].split(b"\0", 1)[0].decode("utf-8", "replace")
            if prefix:
                name = f"{prefix.rstrip('/')}/{name}"
            size_field = header[124:136].split(b"\0", 1)[0].strip()
            try:
                size = int(size_field, 8) if size_field else 0
            except ValueError:
                size = 0
            kind = header[156:157]
            data_start = offset + 512
            if kind == b"L":
                # GNU long name: data is the real path of the next entry.
                pending_name = raw[data_start:data_start + size].split(b"\0", 1)[0].decode(
                    "utf-8", "replace"
                )
            else:
                if pending_name:
                    name = pending_name
                    pending_name = None
                if kind in (b"0", b"\0") and name.endswith("/desc"):
                    data = raw[data_start:data_start + size]
                    idx = data.find(b"%NAME%\n")
                    if idx >= 0:
                        start = idx + 7  # len("%NAME%\n")
                        end = data.find(b"\n", start)
                        pkg = data[start:end if end >= 0 else None].decode("utf-8", "replace").strip()
                        if pkg:
                            mapping[pkg] = repo
            offset = data_start + ((size + 511) // 512) * 512
    return mapping


def _split_pkg_list(res: core.CmdResult) -> set[str]:
    names: set[str] = set()
    for line in res.lines:
        parts = line.split()
        if parts:
            names.add(parts[0])
    return names


def _parse_local_desc(text: str) -> dict[str, list[str]]:
    """Parse a pacman local-db `desc` file (`%KEY%` sections) into lists."""
    fields: dict[str, list[str]] = {}
    key: str | None = None
    for line in text.splitlines():
        if len(line) > 2 and line.startswith("%") and line.endswith("%"):
            key = line[1:-1]
            fields[key] = []
        elif not line:
            key = None
        elif key is not None:
            fields[key].append(line)
    return fields


def _read_local_db(db_dir: str | Path = "/var/lib/pacman/local") -> list[dict]:
    """Read installed package records from pacman's local db (`*/desc`).

    `pacman -Qi` formats the same records but takes 2.5–3.5 s for 1680
    packages, while reading the desc files takes ~0.2 s. `%SIZE%` is
    already bytes and `%INSTALLDATE%` is epoch seconds; `%REASON%` is 1 for
    explicitly installed and 0 for a dependency.
    """
    rows: list[dict] = []
    try:
        paths = sorted(Path(db_dir).glob("*/desc"))
    except OSError:
        return rows
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        fields = _parse_local_desc(text)
        name = (fields.get("NAME") or [""])[0].strip()
        if not name:
            continue
        size_raw = (fields.get("SIZE") or [""])[0].strip()
        try:
            size = int(size_raw)
        except ValueError:
            size = _parse_size(size_raw) or 0
        date_raw = (fields.get("INSTALLDATE") or [""])[0].strip()
        try:
            installed_at = (
                datetime.fromtimestamp(int(date_raw)).astimezone().isoformat(timespec="seconds")
                if date_raw
                else None
            )
        except (ValueError, OSError, OverflowError):
            installed_at = None
        rows.append({
            "name": name,
            "version": (fields.get("VERSION") or [""])[0].strip(),
            "repo": None,
            "bytes": size,
            "explicit": (fields.get("REASON") or [""])[0].strip() != "1",
            "groups": [g.strip() for g in fields.get("GROUPS") or [] if g.strip()],
            "arch": (fields.get("ARCH") or [""])[0].strip() or None,
            "installed_at": installed_at,
            # Raw dependency metadata kept for `packages graph`; callers that
            # expose a fixed row shape strip these (see _collect_installed).
            "depends": [d.strip() for d in fields.get("DEPENDS") or [] if d.strip()],
            "provides": [p.strip() for p in fields.get("PROVIDES") or [] if p.strip()],
        })
    return rows


def _collect_installed(warnings: list[str], include_deps: bool = False) -> list[dict]:
    """Gather installed package rows and resolve repo / explicit flag.

    Primary source: pacman's local db desc files (fast). Fallback: parse the
    full `pacman -Qi` dump if the local db is unreadable. Explicit vs
    dependency comes from `pacman -Qe` / `pacman -Qd` (falling back to the
    Install Reason / %REASON% field). `include_deps=True` keeps the raw
    `depends` / `provides` lists needed by `packages graph`.
    """
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        fut_local = pool.submit(_read_local_db)
        fut_qe = pool.submit(core.run, ["pacman", "-Qe"], timeout=PACMAN_TIMEOUT)
        fut_qd = pool.submit(core.run, ["pacman", "-Qd"], timeout=PACMAN_TIMEOUT)
        fut_repo = pool.submit(_sync_repo_map)
        try:
            rows = fut_local.result()
        except Exception:
            rows = []
        res_qe = fut_qe.result()
        res_qd = fut_qd.result()
        try:
            repo_map = fut_repo.result()
        except Exception:
            repo_map = {}

    explicit_names: set[str] | None = None
    if res_qe.ok:
        explicit_names = _split_pkg_list(res_qe)
    elif res_qe.rc != 1:
        warnings.append(f"pacman -Qe failed: {res_qe.err_short or res_qe.rc}; using Install Reason")
    dependency_names: set[str] | None = None
    if res_qd.ok:
        dependency_names = _split_pkg_list(res_qd)
    elif res_qd.rc != 1:
        warnings.append(f"pacman -Qd failed: {res_qd.err_short or res_qd.rc}")

    if not rows:
        # Local db not readable → parse `pacman -Qi` blocks instead.
        res_qi = core.run(["pacman", "-Qi"], timeout=PACMAN_TIMEOUT)
        if res_qi.rc == 127:
            if "pacman is not available" not in warnings:
                warnings.append("pacman is not available")
            return []
        if res_qi.rc == 124:
            warnings.append(f"pacman -Qi timed out after {PACMAN_TIMEOUT}s")
            return []
        if not res_qi.ok:
            warnings.append(f"pacman -Qi failed: {res_qi.err_short or res_qi.rc}")
            return []
        for block in _parse_kv_blocks(res_qi.out):
            name = block.get("Name", "").strip()
            if not name:
                continue
            reason = (block.get("Install Reason") or "").lower()
            rows.append({
                "name": name,
                "version": (block.get("Version") or "").strip(),
                "repo": None,
                "bytes": _parse_size(block.get("Installed Size")) or 0,
                "explicit": "explicitly" in reason,
                "explicit_reason": reason,
                "groups": _split_words(block.get("Groups")),
                "arch": (block.get("Architecture") or "").strip() or None,
                "installed_at": _parse_install_date(block.get("Install Date")),
                "depends": _split_words(block.get("Depends On")),
                "provides": _split_words(block.get("Provides")),
            })

    map_ok = bool(repo_map)
    foreign_names: set[str] | None = None
    if not map_ok:
        warnings.append("system sync databases not readable; repository names unavailable")
        res_qm = core.run(["pacman", "-Qm"], timeout=PACMAN_TIMEOUT)
        if res_qm.ok:
            foreign_names = _split_pkg_list(res_qm)

    installed: list[dict] = []
    for row in rows:
        name = row["name"]
        repo = repo_map.get(name)
        if not repo:
            if foreign_names is not None and name in foreign_names:
                repo = "aur"
            elif map_ok:
                # Not in any configured sync repo → foreign (AUR/local).
                repo = "aur"
            else:
                repo = "unknown"
        if explicit_names is not None:
            is_explicit = name in explicit_names
        elif dependency_names is not None:
            is_explicit = name not in dependency_names
        else:
            is_explicit = bool(row.pop("explicit", False))
        row.pop("explicit_reason", None)
        row.pop("explicit", None)
        if not include_deps:
            row.pop("depends", None)
            row.pop("provides", None)
        row["repo"] = repo
        row["explicit"] = is_explicit
        installed.append(row)
    installed.sort(key=lambda r: (-r["bytes"], r["name"]))
    return installed


def _common_token_prefix(names: list[str]) -> str:
    """Longest dash-token prefix shared by every name (e.g. ca-certificates)."""
    tokenized = [n.split("-") for n in names]
    limit = min(len(t) for t in tokenized)
    label: list[str] = []
    for idx in range(limit):
        head = tokenized[0][idx]
        if all(t[idx] == head for t in tokenized[1:]):
            label.append(head)
        else:
            break
    return "-".join(label)


def _build_clusters(rows: list[dict]) -> tuple[list[dict], dict[str, str]]:
    """Deterministic name-based clusters; see docs/cli.md § packages installed.

    1. Group by first dash-separated token; groups with >= 2 members form a
       family cluster labelled with the longest common token prefix.
    2. Remaining singletons >= SINGLETON_PROMOTE_BYTES become their own cluster.
    3. All other singletons land in the `other` catch-all.
    Every package is assigned to exactly one cluster (returned as assignment).
    """
    total_bytes = sum(int(r.get("bytes") or 0) for r in rows)
    groups: dict[str, list[dict]] = {}
    for row in rows:
        name = row["name"]
        token = name.split("-", 1)[0] if "-" in name else name
        groups.setdefault(token, []).append(row)

    entries: list[dict] = []
    other_names: list[str] = []
    other_bytes = 0
    for members in groups.values():
        if len(members) >= 2:
            names = sorted(m["name"] for m in members)
            label = _common_token_prefix(names) or members[0]["name"]
            entries.append({
                "name": label,
                "names": names,
                "bytes": sum(int(m.get("bytes") or 0) for m in members),
            })
        else:
            row = members[0]
            size = int(row.get("bytes") or 0)
            if size >= SINGLETON_PROMOTE_BYTES:
                entries.append({"name": row["name"], "names": [row["name"]], "bytes": size})
            else:
                other_names.append(row["name"])
                other_bytes += size

    used: set[str] = set()
    for entry in entries:
        label = entry["name"]
        if label in used:
            base = label
            suffix = 2
            while f"{base}-{suffix}" in used:
                suffix += 1
            entry["name"] = f"{base}-{suffix}"
        used.add(entry["name"])
    if other_names:
        label = "other"
        while label in used:
            label = f"{label}~"
        entries.append({"name": label, "names": sorted(other_names), "bytes": other_bytes})

    entries.sort(key=lambda e: (-e["bytes"], -len(e["names"]), e["name"]))
    clusters: list[dict] = []
    assignment: dict[str, str] = {}
    for entry in entries:
        label = entry["name"]
        names = entry["names"]
        for pkg_name in names:
            assignment[pkg_name] = label
        clusters.append({
            "name": label,
            "count": len(names),
            "bytes": entry["bytes"],
            "percent": round(100.0 * entry["bytes"] / total_bytes, 2) if total_bytes else 0.0,
            "packages": names[:CLUSTER_PACKAGE_CAP],
            "truncated": len(names) > CLUSTER_PACKAGE_CAP,
        })
    return clusters, assignment


@core.command("packages installed", help="Installed package footprint, size clusters and totals")
def cmd_installed(argv: list[str], opts: dict) -> dict:
    parser = core.parser("packages installed", "Installed package footprint and size clusters")
    parser.parse_args(argv)

    warnings: list[str] = []
    rows = _collect_installed(warnings)
    clusters, assignment = _build_clusters(rows) if rows else ([], {})
    for row in rows:
        row["cluster"] = assignment.get(row["name"], row["name"])

    repos: dict[str, int] = {}
    for row in rows:
        repos[row["repo"]] = repos.get(row["repo"], 0) + 1
    official = sum(1 for r in rows if r["repo"] in OFFICIAL_REPOS)
    foreign = repos.get("aur", 0)
    third_party = len(rows) - official - foreign
    explicit = sum(1 for r in rows if r["explicit"])
    totals = {
        "count": len(rows),
        "total_bytes": sum(r["bytes"] for r in rows),
        "explicit": explicit,
        "dependency": len(rows) - explicit,
        "official": official,
        "foreign": foreign,
        "third_party": third_party,
        "cluster_count": len(clusters),
        "repos": repos,
    }
    public_keys = ("name", "version", "repo", "bytes", "explicit", "groups", "cluster")
    public_rows = [{k: row.get(k) for k in public_keys} for row in rows]
    data = {"totals": totals, "clusters": clusters, "installed": public_rows}

    lines = [
        f"{totals['count']} installed package(s), {core.human_bytes(totals['total_bytes'])}"
        f" · {explicit} explicit / {totals['dependency']} dependency"
        f" · {official} official / {third_party} third-party / {foreign} foreign",
        f"clusters: {len(clusters)}",
    ]
    for cluster in clusters[:12]:
        lines.append(
            f"  {core.human_bytes(cluster['bytes']):>10}  {cluster['percent']:5.2f}%  "
            f"{cluster['count']:4d}  {cluster['name']}"
        )
    return core.result(data, warnings=warnings or None, text="\n".join(lines))


# ---------------------------------------------------------------------------
# packages graph — installed dependency graph from the local pacman db
# ---------------------------------------------------------------------------

def _strip_dep_constraint(raw: str) -> str:
    """`glibc>=2.38` → `glibc`; `libcrypt.so=2-64` → `libcrypt.so`."""
    return re.split(r">=|<=|=|<|>", raw, maxsplit=1)[0].strip()


def _empty_graph(focus_name: str | None, depth: int, truncated: bool = False) -> dict:
    return {
        "nodes": [],
        "edges": [],
        "clusters": [],
        "counts": {"nodes": 0, "edges": 0, "unresolved_deps": 0, "truncated": truncated},
        "focus": {"name": focus_name, "depth": depth} if focus_name is not None else None,
    }


def _graph_cluster_summary(nodes: list[dict]) -> list[dict]:
    """Cluster counts/bytes for the returned node set, count desc then name."""
    by_name: dict[str, dict] = {}
    for node in nodes:
        name = node["cluster"]
        entry = by_name.get(name)
        if entry is None:
            entry = {"name": name, "count": 0, "bytes": 0}
            by_name[name] = entry
        entry["count"] += 1
        entry["bytes"] += int(node.get("bytes") or 0)
    return sorted(by_name.values(), key=lambda c: (-c["count"], c["name"]))


def _build_graph(
    rows: list[dict],
    focus: str | None = None,
    depth: int = GRAPH_DEPTH_DEFAULT,
) -> dict:
    """Build the installed dependency graph, optionally restricted to an ego subgraph.

    `rows` are the installed records from `_collect_installed(..., include_deps=True)`
    (repo/explicit resolved, raw `depends`/`provides` kept). See docs/cli.md
    § `archctl packages graph` for the resolution rules.
    """
    rows_sorted = sorted(rows, key=lambda r: r["name"])
    names = {r["name"] for r in rows_sorted}
    truncated = len(rows_sorted) > GRAPH_NODE_CAP

    if focus is not None and focus not in names:
        return _empty_graph(focus, depth, truncated)

    _clusters, assignment = _build_clusters(rows_sorted) if rows_sorted else ([], {})

    # alias → first installed provider sorted by package name
    providers: dict[str, str] = {}
    for row in rows_sorted:
        for raw in row.get("provides") or []:
            alias = _strip_dep_constraint(raw)
            if alias:
                providers.setdefault(alias, row["name"])

    unresolved = 0
    edge_pairs: set[tuple[str, str]] = set()
    for row in rows_sorted:
        source = row["name"]
        for raw in row.get("depends") or []:
            dep = _strip_dep_constraint(raw)
            if not dep:
                continue
            target = dep if dep in names else providers.get(dep)
            if not target:
                unresolved += 1
                continue
            if target == source:
                continue  # self-edges dropped
            edge_pairs.add((source, target))
    sorted_pairs = sorted(edge_pairs)

    nodes: list[dict] = []
    for row in rows_sorted:
        name = row["name"]
        nodes.append({
            "id": name,
            "name": name,
            "version": row["version"],
            "repo": row["repo"],
            "bytes": row["bytes"],
            "explicit": bool(row["explicit"]),
            "cluster": assignment.get(name, name),
            "depends": 0,
            "required_by": 0,
        })

    if truncated:
        nodes = nodes[:GRAPH_NODE_CAP]
        kept = {n["id"] for n in nodes}
        sorted_pairs = [(s, t) for s, t in sorted_pairs if s in kept and t in kept]

    if focus is not None:
        adjacency: dict[str, set[str]] = {}
        for s, t in sorted_pairs:
            adjacency.setdefault(s, set()).add(t)
            adjacency.setdefault(t, set()).add(s)
        keep: set[str] = {focus}
        frontier: set[str] = {focus}
        for _ in range(max(0, depth)):
            nxt: set[str] = set()
            for name in frontier:
                nxt.update(adjacency.get(name, ()))
            nxt -= keep
            if not nxt:
                break
            keep |= nxt
            frontier = nxt
        nodes = [n for n in nodes if n["id"] in keep]
        sorted_pairs = [(s, t) for s, t in sorted_pairs if s in keep and t in keep]

    out_deg: dict[str, int] = {}
    in_deg: dict[str, int] = {}
    for s, t in sorted_pairs:
        out_deg[s] = out_deg.get(s, 0) + 1
        in_deg[t] = in_deg.get(t, 0) + 1
    for node in nodes:
        node["depends"] = out_deg.get(node["id"], 0)
        node["required_by"] = in_deg.get(node["id"], 0)

    edges = [{"source": s, "target": t, "kind": "depends"} for s, t in sorted_pairs]
    counts = {
        "nodes": len(nodes),
        "edges": len(edges),
        "unresolved_deps": unresolved,
        "truncated": truncated,
    }
    return {
        "nodes": nodes,
        "edges": edges,
        "clusters": _graph_cluster_summary(nodes),
        "counts": counts,
        "focus": {"name": focus, "depth": depth} if focus is not None else None,
    }


@core.command("packages graph", help="Installed package dependency graph (local pacman db)")
def cmd_graph(argv: list[str], opts: dict) -> dict:
    parser = core.parser("packages graph", "Installed package dependency graph")
    parser.add_argument("--focus", metavar="PKG",
                        help="center the graph on an installed package (ego subgraph)")
    parser.add_argument("--depth", type=int, default=GRAPH_DEPTH_DEFAULT, metavar="N",
                        help=f"undirected hops around --focus ({GRAPH_DEPTH_MIN}..{GRAPH_DEPTH_MAX}, default {GRAPH_DEPTH_DEFAULT})")
    args = parser.parse_args(argv)
    if args.depth < GRAPH_DEPTH_MIN or args.depth > GRAPH_DEPTH_MAX:
        parser.error(f"--depth must be {GRAPH_DEPTH_MIN}..{GRAPH_DEPTH_MAX}")
    if args.focus is not None:
        args.focus = args.focus.strip()
        if not args.focus:
            parser.error("--focus must be a package name")

    warnings: list[str] = []
    rows = _collect_installed(warnings, include_deps=True)
    graph = _build_graph(rows, focus=args.focus, depth=args.depth)
    if args.focus is not None and not graph["nodes"]:
        warnings.append(f"package not installed: {args.focus}")

    counts = graph["counts"]
    clusters = graph["clusters"]
    data = {
        "generated_at": core.now_iso(),
        "nodes": graph["nodes"],
        "edges": graph["edges"],
        "clusters": clusters,
        "counts": counts,
        "focus": graph["focus"],
    }
    lines = [
        f"graph: {counts['nodes']} node(s) · {counts['edges']} edge(s)"
        f" · {counts['unresolved_deps']} unresolved dep(s)"
        + (" [truncated]" if counts["truncated"] else "")
    ]
    if graph["focus"]:
        lines.append(f"focus: {graph['focus']['name']} (depth {graph['focus']['depth']})")
    if clusters:
        top = " · ".join(f"{c['name']} {c['count']}" for c in clusters[:6])
        more = " · …" if len(clusters) > 6 else ""
        lines.append(f"clusters: {len(clusters)} · {top}{more}")
    return core.result(data, warnings=warnings or None, text="\n".join(lines))


# ---------------------------------------------------------------------------
# packages audit — Arch Linux Security Tracker (official repos only)
# ---------------------------------------------------------------------------

def _parse_tracker_feed(text: str) -> list[dict]:
    """Normalise the security tracker JSON feed into a list of issue entries.

    Keeps only fields used for matching/output and drops entries without a
    package list. Raises ValueError when the payload has an unexpected shape.
    """
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if isinstance(payload, dict):
        payload = payload.get("issues") if isinstance(payload.get("issues"), list) else None
    if not isinstance(payload, list) or not payload:
        raise ValueError("unexpected tracker feed shape (expected a non-empty JSON list)")
    entries: list[dict] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        raw_packages = item.get("packages")
        if not isinstance(raw_packages, list):
            continue
        packages = [str(p) for p in raw_packages if isinstance(p, str) and p.strip()]
        if not packages:
            continue
        raw_cves = item.get("issues")
        cves = [str(x) for x in raw_cves] if isinstance(raw_cves, list) else []
        raw_advisories = item.get("advisories")
        advisories = (
            [str(x) for x in raw_advisories] if isinstance(raw_advisories, list) else []
        )
        entries.append({
            "name": str(item.get("name") or item.get("id") or ""),
            "packages": packages,
            "status": str(item.get("status") or ""),
            "severity": str(item.get("severity") or ""),
            "type": str(item.get("type") or ""),
            "affected": item.get("affected") if isinstance(item.get("affected"), str) else None,
            "fixed": item.get("fixed") if isinstance(item.get("fixed"), str) else None,
            "issues": cves,
            "advisories": advisories,
        })
    if not entries:
        raise ValueError("tracker feed contained no package entries")
    return entries


def _fetch_tracker(timeout: float = AUDIT_TIMEOUT) -> tuple[list[dict], str | None]:
    """Fetch and parse the Arch Security Tracker feed (network probe)."""
    req = urllib.request.Request(
        AUDIT_FEED_URL,
        headers={
            "User-Agent": f"arch-c2/{core.VERSION} (archctl packages audit)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        last_modified = resp.headers.get("Last-Modified") if resp.headers else None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > AUDIT_MAX_BYTES:
                raise ValueError(f"tracker feed exceeds {AUDIT_MAX_BYTES} bytes")
            chunks.append(chunk)
    raw = b"".join(chunks).decode("utf-8", "replace")
    return _parse_tracker_feed(raw), last_modified


def _iso_from_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def _audit_cache_load() -> dict | None:
    cached = core.cache_get(AUDIT_CACHE_KEY, None)
    if not isinstance(cached, dict):
        return None
    issues = cached.get("issues")
    if not isinstance(issues, list) or not issues:
        return None
    return cached


def _load_audit_feed(refresh: bool, warnings: list[str], allow_network: bool = True) -> dict:
    """Return the tracker feed from fresh cache, network, stale cache or not at all.

    `allow_network=False` is the cache-only mode used by `archctl security`: it
    never fetches, keeps runtime bounded, and degrades to a stale cache or
    `available: False` with a warning. `archctl packages audit` keeps the
    default network-enabled behaviour.
    """
    now = time.time()
    cached = _audit_cache_load()
    age: float | None = None
    if cached is not None:
        try:
            fetched_ts = float(cached.get("fetched_ts") or 0)
            age = max(0.0, now - fetched_ts) if fetched_ts > 0 else None
        except (TypeError, ValueError):
            age = None
    if cached is not None and age is not None and age <= AUDIT_TTL_S and not refresh:
        return {
            "issues": cached["issues"],
            "source": "cache",
            "available": True,
            "fetched_at": cached.get("fetched_at"),
            "last_modified": cached.get("last_modified"),
            "cache_age_s": int(age),
        }

    if not allow_network:
        if cached is not None:
            stale_age = f"{int(age)}s" if age is not None else "unknown age"
            warnings.append(
                f"security tracker cache is stale from {cached.get('fetched_at') or 'unknown'} "
                f"({stale_age}); run `archctl packages audit --refresh` to update it"
            )
            return {
                "issues": cached["issues"],
                "source": "stale-cache",
                "available": True,
                "fetched_at": cached.get("fetched_at"),
                "last_modified": cached.get("last_modified"),
                "cache_age_s": int(age) if age is not None else None,
            }
        warnings.append(
            "security tracker cache missing — run `archctl packages audit` "
            "(or open Packages) to populate the shared feed; CVE check skipped"
        )
        return {
            "issues": [],
            "source": "unavailable",
            "available": False,
            "fetched_at": None,
            "last_modified": None,
            "cache_age_s": None,
        }

    try:
        issues, last_modified = _fetch_tracker()
    except Exception as exc:  # offline, timeout, bad JSON, HTTP error — never fail hard
        error = f"{type(exc).__name__}: {exc}".strip()
        if len(error) > 220:
            error = error[:217] + "..."
        if cached is not None:
            stale_age = f"{int(age)}s" if age is not None else "unknown age"
            warnings.append(
                f"security tracker unreachable ({error}); using stale cache from "
                f"{cached.get('fetched_at') or 'unknown'} ({stale_age})"
            )
            return {
                "issues": cached["issues"],
                "source": "stale-cache",
                "available": True,
                "fetched_at": cached.get("fetched_at"),
                "last_modified": cached.get("last_modified"),
                "cache_age_s": int(age) if age is not None else None,
            }
        warnings.append(f"security tracker unavailable: {error}")
        return {
            "issues": [],
            "source": "unavailable",
            "available": False,
            "fetched_at": None,
            "last_modified": None,
            "cache_age_s": None,
        }

    fetched_ts = time.time()
    fetched_at = _iso_from_ts(fetched_ts)
    payload = {
        "url": AUDIT_FEED_URL,
        "fetched_at": fetched_at,
        "fetched_ts": fetched_ts,
        "last_modified": last_modified,
        "issues": issues,
    }
    core.cache_put(AUDIT_CACHE_KEY, payload)
    return {
        "issues": issues,
        "source": "network",
        "available": True,
        "fetched_at": fetched_at,
        "last_modified": last_modified,
        "cache_age_s": 0,
    }


def _vercmp_pair(a: str, b: str) -> int | None:
    """Run pacman's vercmp; returns negative/0/positive, or None if unavailable."""
    res = core.run(["vercmp", a, b], timeout=3)
    if not res.ok:
        return None
    try:
        return int(res.out.strip())
    except (TypeError, ValueError):
        return None


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


def _severity_rank(severity: str | None) -> int:
    return _SEVERITY_RANK.get((severity or "").strip().lower(), 0)


def _match_tracker(
    entries: list[dict],
    installed_map: dict[str, str],
    vercmp_fn=None,
    workers: int = AUDIT_WORKERS,
) -> tuple[dict[str, dict], dict[str, dict], set[str], set[str], int]:
    """Cross-reference tracker entries with installed package versions.

    Semantics:
    - status "Not affected" is ignored.
    - entries with a `fixed` version: candidate packages are flagged only when
      vercmp(installed, fixed) < 0 (installed version older than the fix).
    - entries without `fixed` are never flagged vulnerable; status
      "Vulnerable" ones are returned separately as informational `unfixed`.
    """
    compare = vercmp_fn or _vercmp_pair
    mentioned: set[str] = set()
    checked: set[str] = set()
    candidates: list[tuple[dict, str, str, str]] = []
    unfixed_map: dict[str, dict] = {}
    for entry in entries:
        packages = entry.get("packages") or []
        hits = [p for p in packages if p in installed_map]
        if not hits:
            continue
        mentioned.update(hits)
        status = (entry.get("status") or "").strip()
        if status == "Not affected":
            continue
        checked.update(hits)
        fixed = (entry.get("fixed") or "").strip()
        if fixed:
            for pkg in hits:
                candidates.append((entry, pkg, installed_map[pkg], fixed))
        elif status == "Vulnerable":
            for pkg in hits:
                bucket = unfixed_map.setdefault(
                    pkg, {"package": pkg, "installed": installed_map[pkg], "issues": []}
                )
                bucket["issues"].append(entry)

    pairs = sorted({(iv, fixed) for _, _, iv, fixed in candidates if iv != fixed})
    comparisons: dict[tuple[str, str], int | None] = {}
    if pairs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futures = {pool.submit(compare, a, b): (a, b) for a, b in pairs}
            for future in concurrent.futures.as_completed(futures):
                key = futures[future]
                try:
                    comparisons[key] = future.result()
                except Exception:
                    comparisons[key] = None

    vulnerable_map: dict[str, dict] = {}
    uncomparable = 0
    for entry, pkg, installed_ver, fixed in candidates:
        if installed_ver == fixed:
            continue
        cmp_value = comparisons.get((installed_ver, fixed))
        if cmp_value is None:
            uncomparable += 1
            continue
        if cmp_value < 0:
            bucket = vulnerable_map.setdefault(
                pkg, {"package": pkg, "installed": installed_ver, "issues": []}
            )
            bucket["issues"].append(entry)
    return vulnerable_map, unfixed_map, mentioned, checked, uncomparable


def _issue_url(issue_id: str) -> str:
    if not issue_id:
        return "https://security.archlinux.org/"
    return AUDIT_ISSUE_URL.format(id=urllib.parse.quote(issue_id, safe=""))


def _package_url(name: str) -> str:
    return AUDIT_PACKAGE_URL.format(name=urllib.parse.quote(name, safe=""))


def _format_issue(entry: dict) -> dict:
    issue_id = str(entry.get("name") or "")
    return {
        "id": issue_id,
        "cve": list(entry.get("issues") or []),
        "severity": entry.get("severity") or "Unknown",
        "type": entry.get("type") or "",
        "affected": entry.get("affected"),
        "fixed": entry.get("fixed"),
        "status": entry.get("status") or "",
        "url": _issue_url(issue_id),
    }


def _format_findings(finding_map: dict[str, dict]) -> list[dict]:
    ranked: list[tuple[int, str, str, list[dict]]] = []
    for pkg, bucket in finding_map.items():
        issues = sorted(
            bucket["issues"],
            key=lambda e: (-_severity_rank(e.get("severity")), str(e.get("name") or "")),
        )
        best = max((_severity_rank(e.get("severity")) for e in issues), default=0)
        ranked.append((best, pkg, bucket["installed"], [_format_issue(e) for e in issues]))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    return [
        {"package": pkg, "installed": installed, "url": _package_url(pkg), "issues": formatted}
        for _, pkg, installed, formatted in ranked
    ]


@core.command("packages audit", help="Match installed packages against the Arch Security Tracker")
def cmd_audit(argv: list[str], opts: dict) -> dict:
    parser = core.parser(
        "packages audit",
        "Check installed official packages against Arch Linux Security Tracker advisories",
    )
    parser.add_argument("--refresh", action="store_true",
                        help="ignore the cached tracker feed and refetch")
    args = parser.parse_args(argv)

    warnings: list[str] = []
    installed_map = _installed_map()
    if not installed_map:
        warnings.append("cannot read installed packages (pacman -Q); nothing to match")

    feed = _load_audit_feed(args.refresh, warnings)
    entries = feed["issues"]
    if installed_map and entries:
        vulnerable_map, unfixed_map, mentioned, _checked, uncomparable = _match_tracker(
            entries, installed_map
        )
    else:
        vulnerable_map, unfixed_map, mentioned, uncomparable = {}, {}, set(), 0
    if uncomparable:
        warnings.append(
            f"vercmp could not compare {uncomparable} package/version pair(s); "
            "those findings were skipped"
        )

    vulnerable = _format_findings(vulnerable_map)
    unfixed = _format_findings(unfixed_map)
    counts = {
        "checked": len(installed_map),
        "matched": len(mentioned),
        "affected_packages": len(vulnerable),
        "issues": sum(len(f["issues"]) for f in vulnerable),
        "unfixed_packages": len(unfixed),
        "unfixed_issues": sum(len(f["issues"]) for f in unfixed),
        "tracker_entries": len(entries),
        "uncomparable": uncomparable,
    }
    data = {
        "generated_at": core.now_iso(),
        "available": feed["available"],
        "note": (
            "Arch Linux Security Tracker covers packages in the official Arch "
            "repositories (core/extra/multilib); AUR/foreign packages are not covered."
        ),
        "feed": {
            "url": AUDIT_FEED_URL,
            "source": feed["source"],
            "fetched_at": feed["fetched_at"],
            "last_modified": feed["last_modified"],
            "cache_age_s": feed["cache_age_s"],
            "ttl_s": AUDIT_TTL_S,
            "entries": len(entries),
        },
        "counts": counts,
        "vulnerable": vulnerable,
        "unfixed": unfixed,
        "links": {
            "tracker": "https://security.archlinux.org/",
            "package": AUDIT_PACKAGE_URL,
            "issue": AUDIT_ISSUE_URL,
        },
    }

    if not feed["available"]:
        lines = ["audit unavailable: security tracker feed not reachable and no cached feed"]
    else:
        lines = [
            f"audit: {counts['checked']} installed checked · "
            f"{counts['affected_packages']} affected package(s) · {counts['issues']} issue finding(s)"
            f" · feed {feed['source']} ({counts['tracker_entries']} entries)",
            f"packages mentioned by tracker: {counts['matched']} · "
            f"unfixed tracker entries: {counts['unfixed_packages']} package(s)",
        ]
        for finding in vulnerable[:12]:
            top = finding["issues"][0]
            cves = ", ".join(top["cve"][:3]) if top["cve"] else top["id"]
            lines.append(
                f"  {finding['package']} {finding['installed']} < {top['fixed']}  "
                f"[{top['severity']}] {top['id']} ({cves})"
            )
        if len(vulnerable) > 12:
            lines.append(f"  … and {len(vulnerable) - 12} more package(s)")
    return core.result(data, warnings=warnings or None, text="\n".join(lines))
