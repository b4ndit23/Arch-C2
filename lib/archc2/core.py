"""Shared helpers for archctl — stdlib only, no third-party imports.

Every command module registers handlers with @command("name", help="...").
A handler signature is: fn(argv: list[str], opts: dict) -> result dict

Result dict keys (all optional except `data`):
    data:      JSON-serialisable payload (goes into envelope.data)
    findings:  list of finding() dicts (goes into envelope.findings)
    warnings:  list[str] (goes into envelope.warnings)
    text:      human summary printed only in TTY/text mode
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as _dt
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

VERSION = "0.1.0"
REPO_ROOT = Path(__file__).resolve().parents[2]


def _real_home() -> Path:
    try:
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except Exception:
        return Path(os.path.expanduser("~"))


HOME = _real_home()
UID = os.getuid()
RUNTIME_DIR = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{UID}")

_state_env = os.environ.get("ARCH_C2_STATE")
if _state_env:
    STATE_ROOT = Path(_state_env)
else:
    _xdg_state = os.environ.get("XDG_STATE_HOME")
    STATE_ROOT = (Path(_xdg_state) if _xdg_state else HOME / ".local" / "state") / "arch-c2"
CACHE_DIR = STATE_ROOT / "cache"
REPORT_DIR = STATE_ROOT / "reports"

COMMANDS: dict[str, dict[str, Any]] = {}


def command(name: str, help: str = "") -> Callable[[Callable[..., dict]], Callable[..., dict]]:
    """Register a handler for `archctl <name>` (name may contain spaces)."""
    def deco(fn: Callable[..., dict]) -> Callable[..., dict]:
        COMMANDS[name] = {"fn": fn, "help": help.strip(), "group": name.split()[0]}
        return fn
    return deco


def resolve_command(tokens: list[str]) -> tuple[str | None, list[str]]:
    """Longest-prefix match of tokens against registered command names."""
    for name in sorted(COMMANDS, key=lambda n: len(n.split()), reverse=True):
        parts = name.split()
        if tokens[: len(parts)] == parts:
            return name, tokens[len(parts):]
    return None, tokens


def parser(prog: str, description: str | None = None) -> argparse.ArgumentParser:
    """ArgumentParser preconfigured for an archctl subcommand."""
    return argparse.ArgumentParser(prog=f"archctl {prog}", description=description)


# ---------------------------------------------------------------- time / format

def now_iso() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def now_stamp() -> str:
    return _dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")


def human_bytes(n: int | float | None, precision: int = 1) -> str:
    if n is None:
        return "n/a"
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "n/a"
    sign = "-" if n < 0 else ""
    n = abs(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if n < 1024 or unit == "PiB":
            if unit == "B":
                return f"{sign}{int(n)} {unit}"
            return f"{sign}{n:.{precision}f} {unit}"
        n /= 1024
    return f"{sign}{n:.{precision}f} PiB"


def human_rate(bps: int | float | None) -> str:
    if bps is None:
        return "n/a"
    return f"{human_bytes(bps)}/s"


# ---------------------------------------------------------------- process exec

@dataclasses.dataclass
class CmdResult:
    rc: int
    out: str
    err: str
    ms: int
    argv: list[str] = dataclasses.field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.rc == 0

    @property
    def lines(self) -> list[str]:
        return [ln for ln in self.out.splitlines() if ln.strip()]

    @property
    def err_short(self) -> str:
        return " ".join(self.err.strip().split())[:300]


def _base_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update({
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": str(HOME),
        "XDG_RUNTIME_DIR": str(RUNTIME_DIR),
    })
    path = env.get("PATH", "")
    for extra in ("/usr/local/sbin", "/usr/local/bin", "/usr/bin", "/usr/bin", "/sbin", "/bin"):
        if extra not in path.split(":"):
            path = f"{path}:{extra}" if path else extra
    env["PATH"] = path
    return env


def run(argv: list[str] | tuple[str, ...], timeout: float = 5.0, input: str | None = None,
        env: dict[str, str] | None = None, cwd: str | None = None) -> CmdResult:
    """Run a command safely (no shell). Never raises; timeout/missing binary becomes rc!=0."""
    argv = [str(a) for a in argv]
    started = time.monotonic()
    full_env = _base_env()
    if env:
        full_env.update(env)
    try:
        proc = subprocess.run(
            argv, input=input, capture_output=True, text=True, timeout=timeout,
            env=full_env, cwd=str(cwd) if cwd else None,
        )
        rc, out, err = proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        rc, out, err = 127, "", f"{argv[0] if argv else '?'}: command not found"
    except subprocess.TimeoutExpired as exc:
        rc = 124
        out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode(errors="replace")
        err = f"timeout after {timeout:g}s"
    except Exception as exc:  # pragma: no cover - defensive
        rc, out, err = 1, "", f"{type(exc).__name__}: {exc}"
    return CmdResult(rc, out, err, int((time.monotonic() - started) * 1000), argv)


def which(name: str) -> str | None:
    return shutil.which(name, path=_base_env().get("PATH"))


# ---------------------------------------------------------------- files / state

def read_text(path: str | Path, default: str = "") -> str:
    try:
        return Path(path).read_text(errors="replace")
    except Exception:
        return default


def read_json(path: str | Path, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except Exception:
        return default


def write_json_atomic(path: str | Path, data: Any, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _cache_path(name: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)
    return CACHE_DIR / f"{safe}.json"


def cache_put(name: str, data: Any) -> None:
    try:
        write_json_atomic(_cache_path(name), {"saved_at": time.time(), "data": data})
    except Exception:
        pass


def cache_get(name: str, ttl_s: float | None = None) -> Any:
    """Return cached data (or None if missing/expired). ttl_s=None → any age."""
    raw = read_json(_cache_path(name))
    if not isinstance(raw, dict) or "data" not in raw:
        return None
    if ttl_s is not None:
        try:
            if time.time() - float(raw.get("saved_at", 0)) > ttl_s:
                return None
        except Exception:
            return None
    return raw["data"]


def cache_age(name: str) -> float | None:
    raw = read_json(_cache_path(name))
    try:
        return time.time() - float(raw["saved_at"])
    except Exception:
        return None


def ensure_dirs() -> None:
    for d in (STATE_ROOT, CACHE_DIR, REPORT_DIR):
        try:
            d.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass


def hermes_home() -> Path:
    env = os.environ.get("HERMES_HOME")
    if env:
        return Path(env)
    for cand in (HOME / "Hermes" / "host", HOME / ".hermes"):
        if cand.exists():
            return cand
    return HOME / ".hermes"


# ---------------------------------------------------------------- redaction

_SECRET_PATTERNS = [
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/-]{12,}=*"),
    re.compile(r"\b(sk-[A-Za-z0-9_-]{12,}|sk-or-v1-[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S+"),
]


def redact(text: str) -> str:
    if not text:
        return text
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


# ---------------------------------------------------------------- result builders

def finding(id: str, severity: str, category: str, title: str, detail: str = "",
            fix: str = "", evidence: dict | None = None) -> dict:
    if severity not in ("crit", "warn", "info", "ok"):
        severity = "info"
    return {
        "id": id,
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
        "fix": fix,
        "evidence": evidence or {},
    }


def result(data: Any, findings: list | None = None, warnings: list | None = None,
           text: str | None = None) -> dict:
    out: dict[str, Any] = {"data": data}
    if findings:
        out["findings"] = findings
    if warnings:
        out["warnings"] = [str(w) for w in warnings]
    if text is not None:
        out["text"] = text
    return out


def exit_signals() -> list[str]:
    """Convenience: sorted list of available external tools referenced in messages."""
    return []  # placeholder kept for API stability
