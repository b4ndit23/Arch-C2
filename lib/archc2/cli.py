"""archctl CLI dispatcher: global flags, module loading, envelope, text output."""

from __future__ import annotations

import importlib
import json
import sys
import time
import traceback
from typing import Any

from . import core

MODULES = [
    "system", "packages", "storage", "cleanup", "network",
    "security", "hyprland", "containers", "routines", "overview",
]

ALIASES = {"doctor": "health", "opsec": "security"}

ENVELOPE_SCHEMA = {
    "ok": "bool",
    "command": "string",
    "version": "string",
    "generated_at": "iso8601",
    "duration_ms": "int",
    "data": "object",
    "findings": "list[Finding]",
    "warnings": "list[string]",
    "error": "object | null",
    "Finding": {"id": "string", "severity": "crit|warn|info|ok", "category": "string",
                "title": "string", "detail": "string", "fix": "string", "evidence": "object"},
}


def _load_modules() -> list[str]:
    loaded: list[str] = []
    for mod in MODULES:
        full = f"archc2.commands.{mod}"
        try:
            importlib.import_module(full)
            loaded.append(mod)
        except ModuleNotFoundError as exc:
            if exc.name == full:
                continue  # optional module not written yet
            raise
    return loaded


def _extract_globals(argv: list[str]) -> tuple[dict, list[str]]:
    opts: dict[str, Any] = {"json": False, "compact": False, "color": sys.stdout.isatty()}
    rest: list[str] = []
    for tok in argv:
        if tok in ("--json", "-j"):
            opts["json"] = True
        elif tok == "--compact":
            opts["compact"] = True
        elif tok == "--no-color":
            opts["color"] = False
        else:
            rest.append(tok)
    return opts, rest


def _guide_data(loaded: list[str] | None = None) -> dict:
    cmds = []
    for name in sorted(core.COMMANDS):
        spec = core.COMMANDS[name]
        cmds.append({"name": name, "help": spec["help"], "group": spec["group"]})
    return {"version": core.VERSION, "envelope": ENVELOPE_SCHEMA, "commands": cmds}


def _guide_text(data: dict) -> str:
    lines = [f"archctl {data['version']} — commands", ""]
    group = None
    for c in data["commands"]:
        if c["group"] != group:
            group = c["group"]
            lines.append(f"[{group}]")
        lines.append(f"  archctl {c['name']:<26} {c['help']}")
    lines += [
        "",
        "Global flags: --json  --compact  --no-color",
        "--json forces the JSON envelope (non-TTY stdout is JSON automatically).",
    ]
    return "\n".join(lines)


def _auto_text(data: Any) -> str:
    try:
        return json.dumps(data, indent=2, ensure_ascii=False)
    except Exception:
        return str(data)


def _emit(opts: dict, env: dict, text: str | None) -> None:
    json_mode = opts["json"] or not sys.stdout.isatty()
    if json_mode:
        if opts["compact"]:
            sys.stdout.write(json.dumps(env, ensure_ascii=False, separators=(",", ":")) + "\n")
        else:
            sys.stdout.write(json.dumps(env, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write((text if text is not None else _auto_text(env.get("data"))) + "\n")


def _error_env(command: str, started: float, exc_type: str, message: str) -> dict:
    return {
        "ok": False,
        "command": command,
        "version": core.VERSION,
        "generated_at": core.now_iso(),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "data": None,
        "findings": [],
        "warnings": [],
        "error": {"type": exc_type, "message": message},
    }


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    opts, tokens = _extract_globals(argv)
    started = time.monotonic()
    json_mode = opts["json"] or not sys.stdout.isatty()

    if not tokens or tokens[0] in ("guide", "help") or tokens == ["--help"] or tokens == ["-h"]:
        try:
            _load_modules()
        except Exception:
            pass
        data = _guide_data()
        env = {
            "ok": True, "command": "guide", "version": core.VERSION,
            "generated_at": core.now_iso(), "duration_ms": int((time.monotonic() - started) * 1000),
            "data": data, "findings": [], "warnings": [], "error": None,
        }
        _emit(opts, env, _guide_text(data))
        return 0

    if tokens[0] == "--version":
        env = {
            "ok": True, "command": "version", "version": core.VERSION,
            "generated_at": core.now_iso(), "duration_ms": 0,
            "data": {"version": core.VERSION, "repo_root": str(core.REPO_ROOT)},
            "findings": [], "warnings": [], "error": None,
        }
        _emit(opts, env, f"archctl {core.VERSION}")
        return 0

    if tokens[0] in ALIASES:
        tokens = [ALIASES[tokens[0]]] + tokens[1:]

    try:
        loaded = _load_modules()
    except Exception as exc:
        env = _error_env("cli", started, type(exc).__name__, f"module import failed: {exc}")
        _emit(opts, env, None)
        return 1

    name, rest = core.resolve_command(tokens)
    if name is None:
        groups = sorted({spec["group"] for spec in core.COMMANDS.values()})
        if tokens[0] in groups:
            data = _guide_data()
            data["commands"] = [c for c in data["commands"] if c["group"] == tokens[0]]
            env = {
                "ok": True, "command": f"{tokens[0]}.help", "version": core.VERSION,
                "generated_at": core.now_iso(), "duration_ms": int((time.monotonic() - started) * 1000),
                "data": data, "findings": [], "warnings": [], "error": None,
            }
            _emit(opts, env, _guide_text(data))
            return 0
        env = _error_env(
            " ".join(tokens[:1]) or "cli", started, "UsageError",
            f"unknown command: {' '.join(tokens[:2])!r}. Run `archctl guide`.",
        )
        _emit(opts, env, None)
        return 2

    spec = core.COMMANDS[name]
    try:
        res = spec["fn"](rest, opts)
        if not isinstance(res, dict):
            raise TypeError(f"handler for {name} returned {type(res).__name__}, expected dict")
        if res.get("_stream") or res.get("_silent"):
            # Handler wrote its own output (watch NDJSON) or was asked to be silent (--quiet).
            return 0 if res.get("ok", True) else 1
        data = res.get("data", {})
        env = {
            "ok": True,
            "command": name.replace(" ", "."),
            "version": core.VERSION,
            "generated_at": core.now_iso(),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "data": data,
            "findings": res.get("findings", []) or [],
            "warnings": res.get("warnings", []) or [],
            "error": None,
        }
        _emit(opts, env, res.get("text"))
        return 0
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 2
        if code == 0:
            return 0
        if json_mode:
            env = _error_env(name.replace(" ", "."), started, "UsageError", f"invalid arguments for `archctl {name}`")
            _emit(opts, env, None)
        return code
    except Exception as exc:
        env = _error_env(name.replace(" ", "."), started, type(exc).__name__, str(exc))
        if not json_mode:
            print(traceback.format_exc(), file=sys.stderr)
        _emit(opts, env, None)
        return 1
