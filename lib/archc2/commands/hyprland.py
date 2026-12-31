"""Hyprland commands for archctl.

Read-only: `hyprland summary`, `hyprland verify`.
Mutating: `hyprland reload` (explicit `hyprctl reload` only), plus the guarded
config editors `hyprland windowrule add`, `hyprland windowrule set` and
`hyprland bind set`.

Guarded config edits never reload Hyprland: a byte-for-byte backup is written
under `~/.local/state/arch-c2/backups/`, the candidate is validated with
`Hyprland --verify-config -c <temp>`, and only then is the real
`~/.config/hypr/hyprland.lua` replaced atomically. A symlinked config or a
missing Hyprland binary refuses the edit. `windowrule add` additionally applies
the requested properties to the target window live via `hyprctl dispatch`
(address-scoped Lua dispatchers), never by reloading the compositor.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import math
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

from .. import core

HYPRCTL_TIMEOUT = 4.0
VERIFY_TIMEOUT = 10.0
RELOAD_TIMEOUT = 5.0


# ---------------------------------------------------------------- config path

def _config_path() -> Path:
    return core.HOME / ".config" / "hypr" / "hyprland.lua"


# ---------------------------------------------------------------- instance discovery

def _runtime_hypr_dirs() -> list[Path]:
    """Candidate runtime roots that hold `<signature>/` instance directories."""
    bases = [core.RUNTIME_DIR, Path(f"/run/user/{core.UID}"), Path("/tmp")]
    out: list[Path] = []
    seen: set[str] = set()
    for base in bases:
        cand = base / "hypr"
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        try:
            if cand.is_dir():
                out.append(cand)
        except OSError:
            continue
    return out


def _is_instance_dir(path: Path) -> bool:
    try:
        if not path.is_dir():
            return False
    except OSError:
        return False
    return (
        (path / ".socket.sock").exists()
        or (path / ".socket2.sock").exists()
        or (path / "hyprland.lock").exists()
    )


def _discover_instance() -> tuple[str, Path] | None:
    """Return (HYPRLAND_INSTANCE_SIGNATURE, instance dir) or None if not running.

    `HYPRLAND_INSTANCE_SIGNATURE` wins when set (even if it points nowhere — that
    means "not running", never a silent fallback to some other session). Without
    it, pick the newest live instance directory under `$XDG_RUNTIME_DIR/hypr`
    (or `/run/user/<uid>/hypr`, `/tmp/hypr`).
    """
    dirs = _runtime_hypr_dirs()
    env_sig = (os.environ.get("HYPRLAND_INSTANCE_SIGNATURE") or "").strip()
    if env_sig:
        for base in dirs:
            idir = base / env_sig
            if _is_instance_dir(idir):
                return env_sig, idir
        return None
    candidates: list[tuple[float, str, Path]] = []
    for base in dirs:
        try:
            entries = list(base.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not _is_instance_dir(entry):
                continue
            try:
                mtime = entry.stat().st_mtime
            except OSError:
                mtime = 0.0
            candidates.append((mtime, entry.name, entry))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (-item[0], item[1]))
    _, name, path = candidates[0]
    return name, path


def _hyprctl(sig: str, *args: str, timeout: float = HYPRCTL_TIMEOUT) -> tuple[Any | None, core.CmdResult]:
    """Run `hyprctl <args>` with the instance env and parse JSON (None on failure)."""
    res = core.run(["hyprctl", *args], timeout=timeout, env={"HYPRLAND_INSTANCE_SIGNATURE": sig})
    if res.rc != 0:
        return None, res
    try:
        return json.loads(res.out), res
    except Exception:
        return None, res


def _hint(res: core.CmdResult) -> str:
    text = " ".join((res.err or res.out or "").split())
    if not text:
        text = "hyprctl not found" if res.rc == 127 else f"exit {res.rc}"
    return f"hyprctl {' '.join(res.argv[1:])}: {text[:240]}"


# ---------------------------------------------------------------- Lua config parser
# Conservative line-based scanner: strip `--` comments (string-aware), follow
# balanced parens across lines, resolve simple `local` string/table values and
# expand `for ... in ipairs(...) do` loops so bindings written in loops show up
# individually. Anything it does not understand is ignored.

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}
_STR_DQ = re.compile(r'^"((?:[^"\\]|\\.)*)"$', re.S)
_STR_SQ = re.compile(r"^'((?:[^'\\]|\\.)*)'$", re.S)
_IDENT_RE = re.compile(r"^[A-Za-z_]\w*$")

_HL_BIND = re.compile(r"\bhl\.bind\s*\(")
_HL_WINDOW_RULE = re.compile(r"\bhl\.window_rule\s*\(")
_HL_ENV = re.compile(r"\bhl\.env\s*\(")
_HL_EXEC_CMD = re.compile(r"\bhl\.exec_cmd\s*\(")
_HL_EXEC_ONCE = re.compile(r"\bhl\.exec_once\s*\(")


def _strip_lua_comment(line: str) -> str:
    """Remove a trailing `-- ...` Lua comment without touching `--` inside strings."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in ('"', "'"):
                quote = ch
                out.append(ch)
            elif ch == "-" and i + 1 < n and line[i + 1] == "-":
                break
            else:
                out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split on `sep` at nesting depth 0, ignoring separators inside strings."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in "({[":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch in ")}]":
            depth -= 1
            buf.append(ch)
            i += 1
            continue
        if depth == 0 and text.startswith(sep, i):
            parts.append("".join(buf))
            buf = []
            i += len(sep)
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _unescape_lua(value: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            out.append(_ESCAPES.get(value[i + 1], value[i + 1]))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _to_str(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _eval_expr(expr: str, env: dict) -> Any | None:
    """Evaluate the tiny Lua subset used in the config; None when not understood."""
    expr = (expr or "").strip()
    if not expr:
        return ""
    m = _STR_DQ.match(expr) or _STR_SQ.match(expr)
    if m:
        return _unescape_lua(m.group(1))
    m = re.match(r"^tostring\s*\((.*)\)$", expr, re.S)
    if m:
        val = _eval_expr(m.group(1), env)
        return None if val is None else _to_str(val)
    if expr == "true":
        return True
    if expr == "false":
        return False
    if re.match(r"^-?\d+$", expr):
        return int(expr)
    if _IDENT_RE.match(expr):
        return env.get(expr)
    parts = _split_top_level(expr, "..")
    if len(parts) > 1:
        vals: list[str] = []
        for part in parts:
            val = _eval_expr(part, env)
            if val is None:
                return None
            vals.append(_to_str(val))
        return "".join(vals)
    m = re.match(r"^(.+?)\s*([+-])\s*(.+)$", expr)
    if m:
        left = _eval_expr(m.group(1), env)
        right = _eval_expr(m.group(3), env)
        if (
            isinstance(left, int) and not isinstance(left, bool)
            and isinstance(right, int) and not isinstance(right, bool)
        ):
            return left + right if m.group(2) == "+" else left - right
        return None
    return None


def _parse_lua_list(inner: str, env: dict) -> list | None:
    """Parse a Lua sequence table literal (`{ "a", "b" }`); None for keyed tables."""
    values: list = []
    for field in _split_top_level(inner, ","):
        field = field.strip()
        if not field:
            continue
        if "=" in field:
            return None  # keyed table (e.g. colors) — not an ipairs sequence
        val = _eval_expr(field, env)
        if val is None:
            return None
        values.append(val)
    return values


def _split_assignment(field: str) -> tuple[str, str] | None:
    """Split a Lua table field `key = value` at top level; None if there is no `=`."""
    depth = 0
    quote: str | None = None
    i = 0
    while i < len(field):
        ch = field[i]
        if quote:
            if ch == "\\" and i + 1 < len(field):
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth = max(0, depth - 1)
        elif ch == "=" and depth == 0:
            prev = field[i - 1] if i > 0 else ""
            nxt = field[i + 1] if i + 1 < len(field) else ""
            if prev in "=~<>" or nxt == "=":
                i += 1
                continue
            return field[:i].strip(), field[i + 1:].strip()
        i += 1
    return None


def _parse_rule_value(expr: str) -> Any:
    """Parse a Lua literal subset used in `hl.window_rule` tables.

    Booleans, integers/floats, quoted strings and nested tables are converted;
    anything else (identifiers, expressions) is kept as raw text so the JSON
    stays serialisable.
    """
    expr = expr.strip()
    if expr.startswith("{") and expr.endswith("}"):
        return _parse_rule_table(expr[1:-1])
    m = _STR_DQ.match(expr) or _STR_SQ.match(expr)
    if m:
        return _unescape_lua(m.group(1))
    if expr == "true":
        return True
    if expr == "false":
        return False
    if re.match(r"^-?\d+$", expr):
        return int(expr)
    if re.match(r"^-?\d+\.\d+$", expr):
        return float(expr)
    return expr


def _parse_rule_table(inner: str) -> dict | list:
    """Parse the inside of a Lua table literal into a dict (keyed) or list (sequence)."""
    fields = [f.strip() for f in _split_top_level(inner, ",") if f.strip()]
    if not fields:
        return {}
    if not any(_split_assignment(f) is not None for f in fields):
        return [_parse_rule_value(f) for f in fields]
    out: dict[str, Any] = {}
    seq = 1
    for field in fields:
        kv = _split_assignment(field)
        if kv is not None:
            key, val = kv
            if len(key) >= 2 and key[0] == key[-1] and key[0] in ('"', "'"):
                key = _unescape_lua(key[1:-1])
            out[str(key)] = _parse_rule_value(val)
        else:
            out[str(seq)] = _parse_rule_value(field)
            seq += 1
    return out


def _parse_window_rule(inner: str) -> dict:
    """Parse `hl.window_rule({ ... })` inner text into {name, match, props}."""
    out: dict[str, Any] = {"name": None, "match": {}, "props": {}}
    inner = (inner or "").strip()
    if inner.startswith("{") and inner.endswith("}"):
        table = _parse_rule_value(inner)
    else:
        table = _parse_rule_value("{" + inner + "}")
    if not isinstance(table, dict):
        return out
    name = table.get("name")
    if isinstance(name, str):
        out["name"] = name
    match = table.get("match")
    if isinstance(match, dict):
        out["match"] = {str(k): v for k, v in match.items() if not str(k).isdigit()}
    out["props"] = {str(k): v for k, v in table.items() if k not in ("name", "match")}
    return out


def _parse_strict_rule_value(expr: str) -> tuple[bool, Any]:
    """Parse a pure Lua literal (no identifiers/expressions) used in a rule.

    Returns (ok, value). Only booleans, integers/floats, quoted strings and
    nested literal tables are accepted so a rewrite can render the rule back
    without losing meaning.
    """
    expr = (expr or "").strip()
    if not expr:
        return False, None
    if expr.startswith("{") and expr.endswith("}"):
        return _parse_strict_rule_table(expr[1:-1])
    m = _STR_DQ.match(expr) or _STR_SQ.match(expr)
    if m:
        return True, _unescape_lua(m.group(1))
    if expr == "true":
        return True, True
    if expr == "false":
        return True, False
    if re.match(r"^-?\d+$", expr):
        return True, int(expr)
    if re.match(r"^-?\d+\.\d+$", expr):
        return True, float(expr)
    return False, None


def _parse_strict_rule_table(inner: str) -> tuple[bool, Any]:
    fields = [f.strip() for f in _split_top_level(inner, ",") if f.strip()]
    if not fields:
        return True, {}
    has_kv = any(_split_assignment(f) is not None for f in fields)
    if not has_kv:
        vals: list[Any] = []
        for field in fields:
            ok, val = _parse_strict_rule_value(field)
            if not ok:
                return False, None
            vals.append(val)
        return True, vals
    out: dict[str, Any] = {}
    for field in fields:
        kv = _split_assignment(field)
        if kv is None:
            return False, None
        key, raw_val = kv
        if len(key) >= 2 and key[0] == key[-1] and key[0] in ('"', "'"):
            key = _unescape_lua(key[1:-1])
        if not _IDENT_KEY_RE.match(key):
            return False, None
        ok, val = _parse_strict_rule_value(raw_val)
        if not ok:
            return False, None
        out[key] = val
    return True, out


def _parse_strict_rule_call(inner: str) -> tuple[bool, dict | None]:
    """Parse `hl.window_rule(...)` inner text as a literal keyed table."""
    s = (inner or "").strip()
    if not s:
        return False, None
    if s.startswith("{") and s.endswith("}"):
        ok, val = _parse_strict_rule_value(s)
    else:
        ok, val = _parse_strict_rule_table(s)
    if not ok or not isinstance(val, dict):
        return False, None
    return True, val


def _window_rule_editability(lines: list[str], idx: int, m: re.Match, inner: str,
                            end: int, close_col: int | None, in_loop: bool) -> str | None:
    """Return why a parsed hl.window_rule call cannot be edited, or None."""
    if in_loop:
        return "generated inside a loop; not editable here"
    code_line = lines[idx] if idx < len(lines) else ""
    if code_line[: m.start()].strip():
        return "code before the call on the same line; not editable here"
    if close_col is None:
        return "unterminated hl.window_rule call; not editable here"
    end_line = lines[end] if end < len(lines) else ""
    if end_line[close_col + 1:].strip():
        return "additional code on the same line; not editable here"
    ok, table = _parse_strict_rule_call(inner)
    if not ok or table is None:
        return "not a parseable hl.window_rule table; not editable here"
    if "name" in table and not isinstance(table["name"], str):
        return "rule name is not a literal string; not editable here"
    if "match" in table and not isinstance(table["match"], dict):
        return "rule match is not a literal table; not editable here"
    return None


def _call_end_in_line(code_line: str, open_col: int) -> int | None:
    """Column of the `)` matching the `(` at `open_col`, or None if not closed here."""
    depth = 0
    quote: str | None = None
    i = open_col
    while i < len(code_line):
        ch = code_line[i]
        if quote:
            if ch == "\\" and i + 1 < len(code_line):
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _collect_call_span(lines: list[str], idx: int, open_col: int) -> tuple[str, int, int | None]:
    """Collect a call and return (inner_text, last_line_index, close_col).

    `close_col` is the column of the matching `)` on the last line (None when
    the call is never closed). Handles nested parens, strings and multi-line
    calls.
    """
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    j = idx
    col = open_col
    while j < len(lines):
        line = lines[j]
        k = col if j == idx else 0
        while k < len(line):
            ch = line[k]
            if quote:
                buf.append(ch)
                if ch == "\\" and k + 1 < len(line):
                    buf.append(line[k + 1])
                    k += 2
                    continue
                if ch == quote:
                    quote = None
            else:
                if ch in ('"', "'"):
                    quote = ch
                    buf.append(ch)
                elif ch == "(":
                    depth += 1
                    if depth > 1:
                        buf.append(ch)
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        return "".join(buf), j, k
                    buf.append(ch)
                else:
                    buf.append(ch)
            k += 1
        buf.append(" ")
        j += 1
    return "".join(buf), max(idx, j - 1), None


def _collect_call(lines: list[str], idx: int, open_col: int) -> tuple[str, int]:
    """Collect the text between a `(` at (idx, open_col) and its matching `)`.

    Returns (inner_text, last_line_index). Handles nested parens, strings and
    multi-line calls.
    """
    inner, end, _close = _collect_call_span(lines, idx, open_col)
    return inner, end


def _find_block_end(lines: list[str], start: int) -> int:
    """Find the `end` line closing a `for`/`while`/`function` block starting at `start`."""
    depth = 1
    n = len(lines)
    for j in range(start + 1, n):
        s = lines[j].strip()
        if not s:
            continue
        if re.match(r"^(for|while)\b", s) or re.match(r"^function\b", s) or re.search(r"\bfunction\s*\(", s):
            depth += 1
        elif re.match(r"^if\b", s) and re.search(r"\bthen\s*$", s):
            depth += 1
        elif re.match(r"^end\b", s):
            depth -= 1
            if depth == 0:
                return j
    return n - 1


def _fmt_value(val: Any, raw: str) -> str:
    if val is None:
        return " ".join(raw.split())
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, float) and val.is_integer():
        return str(int(val))
    return str(val)


def _format_dsp_arg(inner: str, env: dict) -> str:
    """Normalise a dispatcher argument: string literal, identifier, or `{ k = v }` table."""
    inner = (inner or "").strip()
    if not inner:
        return ""
    if inner.startswith("{") and inner.endswith("}"):
        fields: list[str] = []
        for field in _split_top_level(inner[1:-1], ","):
            field = field.strip()
            if not field:
                continue
            if "=" in field:
                key, value = field.split("=", 1)
                fields.append(f"{key.strip()}={_fmt_value(_eval_expr(value, env), value.strip())}")
            else:
                fields.append(_fmt_value(_eval_expr(field, env), field))
        return ", ".join(fields)
    return _fmt_value(_eval_expr(inner, env), inner)


def _parse_bind_inner(inner: str, env: dict, line_no: int) -> dict | None:
    args = _split_top_level(inner, ",")
    if len(args) < 2:
        return None
    key_spec = _eval_expr(args[0], env)
    if not isinstance(key_spec, str):
        return None
    key_spec = " ".join(key_spec.split())
    if not key_spec:
        return None
    parts = [p.strip() for p in re.split(r"\s*\+\s*", key_spec) if p.strip()]
    if not parts:
        return None
    key = parts[-1]
    mods = " ".join(parts[:-1])
    dsp = args[1].strip()
    m = re.match(r"^hl\.dsp\.([A-Za-z_][\w.]*)\s*\((.*)\)\s*$", dsp, re.S)
    if not m:
        return None
    opts = ""
    opts_invalid = False
    if len(args) >= 3:
        extra = args[2].strip()
        if (len(args) == 3 and extra.startswith("{") and extra.endswith("}")
                and "\n" not in extra and "\r" not in extra):
            opts = extra
        else:
            opts_invalid = True
    return {
        "keys": key,
        "mods": mods,
        "dispatcher": m.group(1),
        "arg": _format_dsp_arg(m.group(2), env),
        "line": line_no,
        "_opts": opts,
        "_opts_invalid": opts_invalid,
    }


# ---------------------------------------------------------------- Lua generation

# Dispatchers the `hyprland bind set` generator knows how to render. Keep this
# list in sync with `_lua_dsp_args`; anything else is refused (the summary marks
# such binds `editable: false` with a reason).
SUPPORTED_DISPATCHERS = frozenset({
    "exec_cmd",
    "focus",
    "workspace.toggle_special",
    "window.center",
    "window.drag",
    "window.float",
    "window.fullscreen",
    "window.kill",
    "window.move",
    "window.pin",
    "window.resize",
    "window.set_prop",
    "window.swap",
})

_IDENT_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MOD_TOKEN_RE = re.compile(r"^[A-Za-z0-9_:.\-]+$")
_KEY_TOKEN_RE = re.compile(r"^[A-Za-z0-9_:.\-]+$")
_DISPATCHER_RE = re.compile(r"^[a-z][a-z0-9_.]*$")
_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?$")


def _lua_escape_text(value: str) -> str:
    out: list[str] = []
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    return "".join(out)


def _lua_quote(value: str) -> str:
    return '"' + _lua_escape_text(value) + '"'


def _lua_arg_value(raw: str) -> str:
    """Render one normalised `key=value` value as a Lua literal."""
    s = raw.strip()
    if s in ("true", "false"):
        return s
    if _NUM_RE.match(s):
        return s
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        return _lua_quote(_unescape_lua(s[1:-1]))
    return _lua_quote(s)


def _lua_dsp_args(dispatcher: str, arg: str) -> str:
    """Render the argument Lua for `hl.dsp.<dispatcher>(...)`.

    Raises ValueError for unsupported dispatcher/arg shapes so the caller can
    refuse to write suspect Lua instead of guessing.
    """
    if dispatcher not in SUPPORTED_DISPATCHERS:
        raise ValueError(f"dispatcher '{dispatcher}' is not supported for rewrite")
    arg = (arg or "").strip()
    if dispatcher == "exec_cmd":
        if not arg:
            raise ValueError("exec_cmd requires a command argument")
        return _lua_quote(arg)
    if dispatcher == "workspace.toggle_special":
        if not arg:
            raise ValueError("workspace.toggle_special requires a special workspace name")
        return _lua_quote(arg)
    if not arg:
        return ""
    fields = [f.strip() for f in _split_top_level(arg, ",") if f.strip()]
    if not fields:
        return ""
    rendered: list[str] = []
    for field in fields:
        if "=" not in field:
            raise ValueError(f"{dispatcher}: argument must be key=value pairs (got '{field}')")
        key, value = field.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not _IDENT_KEY_RE.match(key):
            raise ValueError(f"{dispatcher}: invalid argument key '{key}'")
        if not value:
            raise ValueError(f"{dispatcher}: missing value for '{key}'")
        if dispatcher == "window.set_prop" and key == "value":
            # set_prop takes the value as a string ("0.9", "unset", ...)
            if value[0] == value[-1] and value[0] in ('"', "'") and len(value) >= 2:
                value = _unescape_lua(value[1:-1])
            rendered.append(f"{key} = {_lua_quote(value)}")
        else:
            rendered.append(f"{key} = {_lua_arg_value(value)}")
    return "{ " + ", ".join(rendered) + " }"


def _normalise_mods_key(mods: str, key: str) -> tuple[str, str]:
    raw = (mods or "") + " " + (key or "")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("mods/key must not contain control characters")
    mod_tokens = [t for t in re.split(r"\s*\+\s*|\s+", (mods or "").strip()) if t]
    for tok in mod_tokens:
        if not _MOD_TOKEN_RE.match(tok):
            raise ValueError(f"invalid modifier token '{tok}'")
    key_n = (key or "").strip()
    if not key_n:
        raise ValueError("key must not be empty")
    if not _KEY_TOKEN_RE.match(key_n):
        raise ValueError(f"invalid key '{key_n}'")
    if len(" ".join(mod_tokens)) > 80 or len(key_n) > 40:
        raise ValueError("mods/key too long")
    return " ".join(mod_tokens), key_n


def _render_bind_line(mods: str, key: str, dispatcher: str, arg: str, opts: str = "") -> str:
    """Build `hl.bind("<mods> + <key>", hl.dsp.<dispatcher>(...)[, opts])`."""
    mods_n, key_n = _normalise_mods_key(mods, key)
    if not _DISPATCHER_RE.match(dispatcher or ""):
        raise ValueError("invalid dispatcher name")
    if dispatcher not in SUPPORTED_DISPATCHERS:
        raise ValueError(f"dispatcher '{dispatcher}' is not supported for rewrite")
    if arg and len(arg) > 1000:
        raise ValueError("argument too long (max 1000 chars)")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in arg or ""):
        raise ValueError("argument must not contain control characters")
    if opts and ("\n" in opts or "\r" in opts):
        raise ValueError("invalid bind options")
    key_spec = f"{mods_n} + {key_n}" if mods_n else key_n
    inner_call = f"hl.dsp.{dispatcher}({_lua_dsp_args(dispatcher, arg)})"
    call = f"hl.bind({_lua_quote(key_spec)}, {inner_call}"
    if opts:
        call += f", {opts}"
    call += ")"
    return call


def _annotate_lua_bind(bind: dict, code_line: str, raw_line: str, single_line: bool, in_loop: bool) -> dict:
    """Attach `raw`, `opts`, `editable` and `editable_reason` to a parsed Lua bind."""
    opts = str(bind.pop("_opts", "") or "")
    opts_invalid = bool(bind.pop("_opts_invalid", False))
    bind["opts"] = opts
    bind["raw"] = raw_line.strip()
    reason: str | None = None
    if in_loop:
        reason = "generated inside a loop; not editable here"
    elif not single_line:
        reason = "multi-line hl.bind call; not editable here"
    elif opts_invalid:
        reason = "unsupported hl.bind options; not editable here"
    else:
        m = _HL_BIND.search(code_line)
        if not m:
            reason = "not a Lua bind"
        else:
            close = _call_end_in_line(code_line, m.end() - 1)
            if close is None:
                reason = "multi-line hl.bind call; not editable here"
            elif code_line[close + 1:].strip():
                reason = "additional code on the same line; not editable here"
    if reason is None:
        try:
            _lua_dsp_args(str(bind.get("dispatcher") or ""), str(bind.get("arg") or ""))
        except ValueError as exc:
            reason = str(exc)
    bind["editable"] = reason is None
    bind["editable_reason"] = reason
    return bind


def _parse_env_call(inner: str, env: dict) -> str | None:
    args = _split_top_level(inner, ",")
    if len(args) < 2:
        return None
    name = _eval_expr(args[0], env)
    if not isinstance(name, str) or not name.strip():
        return None
    value = _eval_expr(args[1], env)
    if value is None:
        value = args[1].strip()
    return f"{name.strip()}={_to_str(value)}"


def _parse_exec_call(inner: str, env: dict) -> str | None:
    args = _split_top_level(inner, ",")
    if not args:
        return None
    val = _eval_expr(args[0], env)
    if isinstance(val, str):
        return val if val.strip() else None
    if val is not None:
        return _to_str(val)
    return None


def _handle_line(lines: list[str], idx: int, env: dict, binds: list[dict], rules: list[dict],
                 exec_once: list[str], envs: list[str], raw_lines: list[str] | None = None,
                 in_loop: bool = False) -> int:
    """Parse one logical config line (or call) starting at `idx`; return next line index."""
    raw_line = lines[idx]
    display_line = raw_lines[idx] if raw_lines is not None and idx < len(raw_lines) else raw_line
    stripped = raw_line.strip()
    if not stripped:
        return idx + 1

    m = _HL_BIND.search(raw_line)
    if m:
        inner, end = _collect_call(lines, idx, m.end() - 1)
        bind = _parse_bind_inner(inner, env, idx + 1)
        if bind:
            _annotate_lua_bind(bind, raw_line, display_line, end == idx, in_loop)
            binds.append(bind)
        return end + 1

    m = _HL_WINDOW_RULE.search(raw_line)
    if m:
        inner, end, close_col = _collect_call_span(lines, idx, m.end() - 1)
        raw = " ".join(("hl.window_rule(" + inner + ")").split())
        info = _parse_window_rule(inner)
        reason = _window_rule_editability(lines, idx, m, inner, end, close_col, in_loop)
        rules.append({
            "raw": raw,
            "line": idx + 1,
            "name": info["name"],
            "match": info["match"],
            "props": info["props"],
            "editable": reason is None,
            "editable_reason": reason,
        })
        return end + 1

    m = _HL_ENV.search(raw_line)
    if m:
        inner, end = _collect_call(lines, idx, m.end() - 1)
        entry = _parse_env_call(inner, env)
        if entry:
            envs.append(entry)
        return end + 1

    m = _HL_EXEC_ONCE.search(raw_line)
    if m:
        inner, end = _collect_call(lines, idx, m.end() - 1)
        cmd = _parse_exec_call(inner, env)
        if cmd:
            exec_once.append(cmd)
        return end + 1

    m = _HL_EXEC_CMD.search(raw_line)
    if m:
        inner, end = _collect_call(lines, idx, m.end() - 1)
        cmd = _parse_exec_call(inner, env)
        if cmd:
            exec_once.append(cmd)
        return end + 1

    # hyprlang fallbacks: the live config is Lua on 0.57+, but keep the parser tolerant.
    m = re.match(r"^bind([a-z]*)\s*=\s*(.+)$", stripped)
    if m:
        parts = [p.strip() for p in m.group(2).split(",")]
        if len(parts) >= 3:
            binds.append({
                "keys": parts[1],
                "mods": parts[0],
                "dispatcher": parts[2],
                "arg": ", ".join(parts[3:]).strip(),
                "line": idx + 1,
                "opts": "",
                "raw": display_line.strip(),
                "editable": False,
                "editable_reason": "hyprlang bind; not editable here",
            })
        return idx + 1
    m = re.match(r"^windowrule(?:v2)?\s*=\s*(.+)$", stripped)
    if m:
        rules.append({
            "raw": stripped,
            "line": idx + 1,
            "name": None,
            "match": {},
            "props": {},
            "editable": False,
            "editable_reason": "hyprlang windowrule; not editable here",
        })
        return idx + 1
    m = re.match(r"^exec-once\s*=\s*(.+)$", stripped)
    if m:
        exec_once.append(m.group(1).strip())
        return idx + 1
    m = re.match(r"^env\s*=\s*(.+)$", stripped)
    if m:
        kv = m.group(1).split(",", 1)
        if len(kv) == 2:
            envs.append(f"{kv[0].strip()}={kv[1].strip()}")
        return idx + 1

    return idx + 1


def _parse_block(lines: list[str], start: int, end: int, env: dict, binds: list[dict],
                 rules: list[dict], exec_once: list[str], envs: list[str],
                 raw_lines: list[str] | None = None) -> None:
    j = start
    while j < end:
        s = lines[j].strip()
        if not s:
            j += 1
            continue
        m = re.match(r"^local\s+([A-Za-z_]\w*)\s*=\s*(.+)$", s)
        if m:
            val = _eval_expr(m.group(2), env)
            if val is not None:
                env[m.group(1)] = val
            j += 1
            continue
        j = _handle_line(lines, j, env, binds, rules, exec_once, envs,
                         raw_lines=raw_lines, in_loop=True)


def _parse_lua_config(text: str) -> dict:
    raw_lines = text.splitlines()
    lines = [_strip_lua_comment(ln) for ln in raw_lines]
    binds: list[dict] = []
    rules: list[dict] = []
    exec_once: list[str] = []
    envs: list[str] = []
    locals_: dict = {}
    i = 0
    n = len(lines)
    while i < n:
        s = lines[i].strip()
        if not s:
            i += 1
            continue

        m = re.match(r"^local\s+([A-Za-z_]\w*)\s*=\s*\{(.*)\}\s*$", s)
        if m:
            vals = _parse_lua_list(m.group(2), locals_)
            if vals is not None:
                locals_[m.group(1)] = vals
            i += 1
            continue

        m = re.match(r"^local\s+([A-Za-z_]\w*)\s*=\s*(.+)$", s)
        if m:
            val = _eval_expr(m.group(2), locals_)
            if val is not None:
                locals_[m.group(1)] = val
            i += 1
            continue

        m = re.match(
            r"^for\s+([A-Za-z_]\w*)(?:\s*,\s*([A-Za-z_]\w*))?\s+in\s+ipairs\s*\(\s*([A-Za-z_]\w*)\s*\)\s+do\s*$",
            s,
        )
        if m:
            var1, var2, table = m.group(1), m.group(2), m.group(3)
            items = locals_.get(table)
            end = _find_block_end(lines, i)
            if isinstance(items, list):
                for pos, item in enumerate(items, 1):
                    loop_env = dict(locals_)
                    if var2:
                        loop_env[var1] = pos
                        loop_env[var2] = item
                    else:
                        loop_env[var1] = item
                    _parse_block(lines, i + 1, end, loop_env, binds, rules, exec_once, envs,
                                 raw_lines=raw_lines)
            i = end + 1
            continue

        m = re.match(
            r"^for\s+([A-Za-z_]\w*)\s*=\s*(-?\d+)\s*,\s*(-?\d+)(?:\s*,\s*(-?\d+))?\s+do\s*$",
            s,
        )
        if m:
            var = m.group(1)
            start, stop = int(m.group(2)), int(m.group(3))
            step = int(m.group(4) or 1) or 1
            end = _find_block_end(lines, i)
            for value in range(start, stop + (1 if step > 0 else -1), step):
                loop_env = dict(locals_)
                loop_env[var] = value
                _parse_block(lines, i + 1, end, loop_env, binds, rules, exec_once, envs,
                             raw_lines=raw_lines)
            i = end + 1
            continue

        i = _handle_line(lines, i, locals_, binds, rules, exec_once, envs,
                         raw_lines=raw_lines, in_loop=False)

    return {"binds": binds, "windowrules": rules, "exec_once": exec_once, "env": envs}


def _read_config() -> dict:
    path = _config_path()
    cfg: dict[str, Any] = {
        "path": str(path),
        "exists": False,
        "mtime": None,
        "size": 0,
        "binds": [],
        "windowrules": [],
        "exec_once": [],
        "env": [],
    }
    try:
        st = path.stat()
    except OSError:
        return cfg
    cfg["exists"] = True
    cfg["size"] = int(st.st_size)
    try:
        cfg["mtime"] = _dt.datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")
    except Exception:
        cfg["mtime"] = None
    cfg.update(_parse_lua_config(core.read_text(path)))
    return cfg


# ---------------------------------------------------------------- summary

def _to_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _norm_monitor(raw: dict) -> dict:
    active = raw.get("activeWorkspace")
    ws = active.get("id") if isinstance(active, dict) else None
    if ws is None and isinstance(active, dict):
        ws = active.get("name")
    return {
        "name": str(raw.get("name") or ""),
        "description": str(raw.get("description") or ""),
        "width": _to_int(raw.get("width")),
        "height": _to_int(raw.get("height")),
        "refresh_hz": round(_to_float(raw.get("refreshRate")), 2),
        "x": _to_int(raw.get("x")),
        "y": _to_int(raw.get("y")),
        "workspace": ws,
        "scale": round(_to_float(raw.get("scale"), 1.0), 2),
    }


def _norm_workspace(raw: dict) -> dict:
    return {
        "id": _to_int(raw.get("id")),
        "name": str(raw.get("name") or raw.get("id") or ""),
        "monitor": str(raw.get("monitor") or ""),
        "windows": _to_int(raw.get("windows")),
    }


def _norm_active(raw: Any) -> dict | None:
    if not isinstance(raw, dict) or not raw:
        return None
    klass = raw.get("class")
    title = raw.get("title")
    if not (klass or title or raw.get("address")):
        return None
    workspace = raw.get("workspace")
    ws_val: Any = None
    if isinstance(workspace, dict):
        ws_val = workspace.get("id")
        if ws_val is None:
            ws_val = workspace.get("name")
    return {"class": str(klass or ""), "title": str(title or ""), "workspace": ws_val}


_MATCH_FIELDS = ("class", "title", "initialClass", "initialTitle")


def _norm_client(raw: dict) -> dict:
    ws = raw.get("workspace") if isinstance(raw.get("workspace"), dict) else {}
    at = raw.get("at") if isinstance(raw.get("at"), list) else []
    size = raw.get("size") if isinstance(raw.get("size"), list) else []
    return {
        "address": str(raw.get("address") or ""),
        "class": str(raw.get("class") or ""),
        "title": str(raw.get("title") or ""),
        "workspace": {
            "id": _to_int(ws.get("id")),
            "name": str(ws.get("name") or ws.get("id") or ""),
        },
        "floating": bool(raw.get("floating")),
        "pinned": bool(raw.get("pinned")),
        "fullscreen": _to_int(raw.get("fullscreen")),
        "monitor": _to_int(raw.get("monitor")),
        "pid": _to_int(raw.get("pid")),
        "x": _to_int(at[0]) if len(at) > 0 else 0,
        "y": _to_int(at[1]) if len(at) > 1 else 0,
        "width": _to_int(size[0]) if len(size) > 0 else 0,
        "height": _to_int(size[1]) if len(size) > 1 else 0,
        "mapped": bool(raw.get("mapped", True)),
        "has_rule": None,
        "rule_lines": [],
    }


def _compile_rule_matchers(rules: list[dict]) -> list[dict]:
    """Pre-compile window-rule match patterns once per summary call.

    Each compiled matcher keeps the parsed rule's config `line` (when present)
    so definite matches can report their source line to the panel.
    """
    compiled: list[dict] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        match = rule.get("match")
        if not isinstance(match, dict) or not match:
            continue
        fields: list[tuple[str, re.Pattern | None]] = []
        extra = False
        for field, pattern in match.items():
            if field not in _MATCH_FIELDS:
                extra = True
                continue
            if not isinstance(pattern, str):
                fields.append((field, None))
                continue
            try:
                fields.append((field, re.compile(pattern)))
            except re.error:
                fields.append((field, None))  # bad regex → unknown, never a crash
        if fields:
            line = rule.get("line")
            compiled.append({
                "fields": fields,
                "extra": extra,
                "line": line if isinstance(line, int) and not isinstance(line, bool) else None,
            })
    return compiled


def _match_rule(client: dict, matcher: dict) -> bool | None:
    """True if this compiled rule definitely matches, False if not, None if unknown."""
    for field, pattern in matcher["fields"]:
        if pattern is None:
            return None  # bad regex on a required field → unknown
        if pattern.search(str(client.get(field) or "")) is None:
            return False
    if matcher["extra"]:
        return None  # matched the known fields, but unsupported fields remain
    return True


def _client_has_rule(client: dict, matchers: list[dict]) -> bool | None:
    """True if a parsed rule matches, False if none can, None if uncertain.

    Parameters are evaluated on the raw `hyprctl -j clients` object so
    `initialClass`/`initialTitle` stay available. Rules with evaluation errors
    or unsupported match fields can only ever yield None (unknown), never True.
    """
    unknown = False
    for rm in matchers:
        result = _match_rule(client, rm)
        if result is True:
            return True
        if result is None:
            unknown = True
    return None if unknown else False


def _client_rule_lines(client: dict, matchers: list[dict]) -> list[int]:
    """Config line numbers of every parsed rule that definitely matches `client`.

    Unknown/unparseable rules (bad regex, unsupported match fields, missing
    config line) are never reported as matches; the list is empty when no rule
    definitely matches.
    """
    lines: list[int] = []
    for rm in matchers:
        if _match_rule(client, rm) is not True:
            continue
        line = rm.get("line")
        if isinstance(line, int) and not isinstance(line, bool) and line not in lines:
            lines.append(line)
    return lines


def _not_running_data(config: dict) -> dict:
    return {
        "running": False,
        "instance": None,
        "monitors": [],
        "workspaces": [],
        "active_window": None,
        "clients_count": 0,
        "clients": [],
        "config": config,
        "errors": [],
    }


def _summary_text(data: dict) -> str:
    cfg = data.get("config") or {}
    lines: list[str] = []
    if data.get("running"):
        lines.append(f"Hyprland running (instance {data.get('instance')})")
        monitors = data.get("monitors") or []
        lines.append(f"Monitors ({len(monitors)}):")
        for mon in monitors:
            lines.append(
                f"  {mon['name']:<10} {mon['width']}x{mon['height']}@{mon['refresh_hz']:g}  "
                f"at {mon['x']},{mon['y']}  ws {mon['workspace']}  scale {mon['scale']:g}"
            )
        workspaces = data.get("workspaces") or []
        lines.append(
            f"Workspaces ({len(workspaces)}): "
            + ", ".join(f"{w['id']}[{w['monitor']}] {w['windows']}w" for w in workspaces)
        )
        active = data.get("active_window")
        if active:
            lines.append(f"Active: {active['class']} — {active['title']} (ws {active['workspace']})")
        else:
            lines.append("Active: none")
        lines.append(f"Clients: {data.get('clients_count')}")
        if data.get("errors"):
            lines.append("Errors: " + "; ".join(str(e) for e in data["errors"][:5]))
    else:
        lines.append("Hyprland is not running")
    lines.append(
        f"Config: {cfg.get('path')} ({'present' if cfg.get('exists') else 'missing'}, "
        f"{cfg.get('size', 0)} B, {len(cfg.get('binds') or [])} binds, "
        f"{len(cfg.get('windowrules') or [])} window rules, "
        f"{len(cfg.get('exec_once') or [])} exec, {len(cfg.get('env') or [])} env)"
    )
    return "\n".join(lines)


@core.command("hyprland summary", help="Hyprland state (monitors, workspaces, active window) and hyprland.lua config summary")
def cmd_summary(argv: list[str], opts: dict) -> dict:
    parser = core.parser("hyprland summary", "Summarise the running Hyprland session and its config")
    parser.parse_args(argv)

    config = _read_config()
    inst = _discover_instance()
    if not inst:
        data = _not_running_data(config)
        return core.result(data, text=_summary_text(data))

    sig, _idir = inst
    warnings: list[str] = []
    errors: list[str] = []

    monitors_raw, r_mon = _hyprctl(sig, "-j", "monitors")
    if not isinstance(monitors_raw, list):
        # A stale instance dir/socket: hyprctl could not talk to the compositor.
        warnings.append(_hint(r_mon))
        data = _not_running_data(config)
        return core.result(data, warnings=warnings, text=_summary_text(data))

    workspaces_raw, r_ws = _hyprctl(sig, "-j", "workspaces")
    active_raw, r_aw = _hyprctl(sig, "-j", "activewindow")
    clients_raw, r_cl = _hyprctl(sig, "-j", "clients")
    configerrors_raw, r_ce = _hyprctl(sig, "-j", "configerrors")

    for raw, res in ((workspaces_raw, r_ws), (active_raw, r_aw), (clients_raw, r_cl)):
        if raw is None:
            warnings.append(_hint(res))
            errors.append(_hint(res))
    if isinstance(configerrors_raw, list):
        errors.extend(str(e).strip() for e in configerrors_raw if isinstance(e, str) and str(e).strip())
    elif r_ce.rc != 0:
        warnings.append(_hint(r_ce))
        errors.append(_hint(r_ce))

    if not isinstance(workspaces_raw, list):
        workspaces_raw = []
    if not isinstance(clients_raw, list):
        clients_raw = []

    matchers = _compile_rule_matchers(config.get("windowrules") or [])
    clients: list[dict] = []
    for raw_client in clients_raw:
        if not isinstance(raw_client, dict):
            continue
        norm = _norm_client(raw_client)
        norm["has_rule"] = _client_has_rule(raw_client, matchers)
        norm["rule_lines"] = _client_rule_lines(raw_client, matchers)
        clients.append(norm)

    data = {
        "running": True,
        "instance": sig,
        "monitors": [_norm_monitor(m) for m in monitors_raw if isinstance(m, dict)],
        "workspaces": [_norm_workspace(w) for w in workspaces_raw if isinstance(w, dict)],
        "active_window": _norm_active(active_raw),
        "clients_count": len(clients),
        "clients": clients,
        "config": config,
        "errors": errors,
    }
    return core.result(data, warnings=warnings, text=_summary_text(data))


# ---------------------------------------------------------------- verify

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _verify_error_lines(output: str, ok: bool) -> list[str]:
    if ok:
        return []
    errs: list[str] = []
    for line in output.splitlines():
        s = _strip_ansi(line).strip()
        if not s:
            continue
        if s.startswith("DEBUG"):
            continue
        if "Couldn't bind the Hyprland Socket 2" in s or "IPC will not work" in s:
            continue  # expected headless noise, not a config error
        if s.startswith("====") or "Config parsing result" in s or s == "config ok":
            continue
        errs.append(s)
    return errs


@core.command("hyprland verify", help="Validate hyprland.lua headless with `Hyprland --verify-config`")
def cmd_verify(argv: list[str], opts: dict) -> dict:
    parser = core.parser("hyprland verify", "Validate the Hyprland config offline")
    parser.parse_args(argv)

    path = _config_path()
    warnings: list[str] = []

    if not path.exists():
        data = {
            "path": str(path),
            "ok": False,
            "exit_code": 1,
            "output": "",
            "errors": [f"config not found: {path}"],
        }
        warnings.append(f"hyprland config not found: {path}")
        return core.result(data, warnings=warnings, text=f"{path}: missing")

    exe = core.which("Hyprland") or core.which("hyprland")
    if not exe:
        warnings.append("Hyprland binary not found; cannot verify config")
        data = {"path": str(path), "ok": False, "exit_code": 127, "output": "", "errors": []}
        return core.result(data, warnings=warnings, text=f"{path}: Hyprland binary not found")

    res = core.run([exe, "--verify-config", "-c", str(path)], timeout=VERIFY_TIMEOUT)
    output = "\n".join(part for part in (res.out.strip(), res.err.strip()) if part)
    output = _strip_ansi(output)
    ok = res.rc == 0
    data = {
        "path": str(path),
        "ok": ok,
        "exit_code": res.rc,
        "output": output,
        "errors": _verify_error_lines(output, ok),
    }
    if ok:
        text = f"Config {path}: valid"
    else:
        lines = [f"Config {path}: INVALID (exit {res.rc})"]
        lines.extend(f"  {e}" for e in data["errors"])
        text = "\n".join(lines)
    return core.result(data, warnings=warnings, text=text)


# ---------------------------------------------------------------- reload

@core.command("hyprland reload", help="Reload the running Hyprland config and report inherited errors")
def cmd_reload(argv: list[str], opts: dict) -> dict:
    parser = core.parser("hyprland reload", "Reload the live Hyprland config (hyprctl reload)")
    parser.parse_args(argv)

    inst = _discover_instance()
    if not inst:
        return core.result(
            {"reloaded": False, "inherited_errors": []},
            warnings=["Hyprland is not running; reload skipped"],
            text="Hyprland is not running — nothing to reload.",
        )

    sig, _idir = inst
    env = {"HYPRLAND_INSTANCE_SIGNATURE": sig}
    warnings: list[str] = []

    res = core.run(["hyprctl", "reload"], timeout=RELOAD_TIMEOUT, env=env)
    reloaded = res.rc == 0
    if not reloaded:
        detail = " ".join((res.err or res.out or "").split())[:200] or f"exit {res.rc}"
        warnings.append(f"hyprctl reload failed: {detail}")

    errors: list[str] = []
    ce = core.run(["hyprctl", "-j", "configerrors"], timeout=HYPRCTL_TIMEOUT, env=env)
    if ce.rc == 0:
        try:
            raw = json.loads(ce.out)
            if isinstance(raw, list):
                errors = [str(item).strip() for item in raw if isinstance(item, str) and str(item).strip()]
        except Exception:
            warnings.append("could not parse hyprctl configerrors output")
    else:
        warnings.append(f"hyprctl configerrors failed: {' '.join((ce.err or ce.out or '').split())[:200] or f'exit {ce.rc}'}")

    data = {"reloaded": reloaded, "inherited_errors": errors}
    if reloaded:
        text = "Hyprland config reloaded" + (f" — {len(errors)} inherited error(s)" if errors else " — no config errors")
    else:
        text = "Hyprland reload failed"
    return core.result(data, warnings=warnings, text=text)


# ---------------------------------------------------------------- guarded config writer

def _utc_stamp() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _backup_dir() -> Path:
    return core.STATE_ROOT / "backups"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _guard_write(config_path: Path, new_text: str) -> dict:
    """Backup, verify with `Hyprland --verify-config -c <temp>`, then atomic replace.

    The original file is never touched unless the headless verification exits 0.
    Refuses symlinked/non-regular configs and a missing Hyprland binary. Never
    reloads the running compositor.
    """
    out: dict[str, Any] = {
        "ok": False,
        "backup": None,
        "verified": False,
        "changed": False,
        "verify_errors": [],
        "error": None,
    }
    try:
        st = os.lstat(config_path)
    except FileNotFoundError:
        out["error"] = f"config not found: {config_path}"
        return out
    except OSError as exc:
        out["error"] = f"cannot inspect config: {exc}"
        return out
    if stat.S_ISLNK(st.st_mode):
        out["error"] = f"refusing to edit symlinked config: {config_path}"
        return out
    if not stat.S_ISREG(st.st_mode):
        out["error"] = f"refusing to edit non-regular config: {config_path}"
        return out
    exe = core.which("Hyprland") or core.which("hyprland")
    if not exe:
        out["error"] = "Hyprland binary not found; refusing to edit config without verify"
        return out
    try:
        original = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        out["error"] = f"cannot read config: {exc}"
        return out
    if new_text == original:
        out.update({"ok": True, "verified": True, "changed": False})
        return out

    mode = stat.S_IMODE(st.st_mode)
    bdir = _backup_dir()
    try:
        bdir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(bdir, 0o700)
        except OSError:
            pass
        stamp = _utc_stamp()
        backup = bdir / f"hyprland.lua.{stamp}.bak"
        n = 1
        while backup.exists():
            n += 1
            backup = bdir / f"hyprland.lua.{stamp}.{n}.bak"
        with open(backup, "wb") as fh:
            fh.write(original.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(backup, 0o600)
    except OSError as exc:
        out["error"] = f"backup failed: {exc}"
        return out
    out["backup"] = str(backup)

    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".hyprland-verify-", suffix=".lua", dir=str(config_path.parent)
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(new_text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        res = core.run([exe, "--verify-config", "-c", str(tmp_path)], timeout=VERIFY_TIMEOUT)
        output = _strip_ansi((res.out or "") + "\n" + (res.err or ""))
        if res.rc != 0:
            errs = _verify_error_lines(output, False)
            if not errs:
                fallback = [
                    ln.strip() for ln in output.splitlines()
                    if ln.strip() and "DEBUG" not in ln
                ]
                errs = fallback[-5:] or [f"Hyprland --verify-config failed (exit {res.rc})"]
            out["verify_errors"] = errs
            out["error"] = "config verification failed; original left untouched"
            return out
        try:
            st2 = os.lstat(config_path)
        except OSError as exc:
            out["error"] = f"cannot re-stat config before replace: {exc}"
            return out
        if st2.st_mtime_ns != st.st_mtime_ns or st2.st_size != st.st_size:
            out["error"] = "config changed on disk during edit; refusing to overwrite"
            return out
        os.replace(tmp_path, config_path)
        tmp_path = None
        out.update({"ok": True, "verified": True, "changed": True})
        return out
    except OSError as exc:
        out["error"] = f"write failed: {exc}"
        return out
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _no_write_result(path: Path, guard: dict | None, error: str, **extra: Any) -> dict:
    data: dict[str, Any] = {
        "ok": False,
        "error": error,
        "file": str(path),
        "backup": (guard or {}).get("backup"),
        "verified": bool((guard or {}).get("verified")),
        "changed": False,
        "verify_errors": list((guard or {}).get("verify_errors") or []),
        "applied": None,
    }
    data.update(extra)
    return core.result(data, warnings=[error], text=error)


# ---------------------------------------------------------------- live per-window apply

def _client_pos(client: dict) -> tuple[int, int] | None:
    at = client.get("at")
    if isinstance(at, list) and len(at) >= 2:
        return _to_int(at[0]), _to_int(at[1])
    return None


def _client_size(client: dict) -> tuple[int, int] | None:
    size = client.get("size")
    if isinstance(size, list) and len(size) >= 2:
        return _to_int(size[0]), _to_int(size[1])
    return None


def _get_client(sig: str, address: str) -> tuple[dict | None, str | None]:
    raw, res = _hyprctl(sig, "-j", "clients")
    if not isinstance(raw, list):
        return None, _hint(res)
    for client in raw:
        if isinstance(client, dict) and str(client.get("address") or "").lower() == address.lower():
            return client, None
    return None, f"window {address} not found"


def _find_monitor(sig: str, monitor_id: int) -> dict | None:
    raw, _res = _hyprctl(sig, "-j", "monitors")
    if not isinstance(raw, list):
        return None
    for mon in raw:
        if isinstance(mon, dict) and _to_int(mon.get("id"), -1) == monitor_id:
            return mon
    return None


def _expected_center(monitor: dict, size: tuple[int, int]) -> tuple[int, int] | None:
    w = _to_int(monitor.get("width"))
    h = _to_int(monitor.get("height"))
    if w <= 0 or h <= 0:
        return None
    scale = _to_float(monitor.get("scale"), 1.0) or 1.0
    transform = _to_int(monitor.get("transform"))
    swap = transform in (1, 3, 5, 7)
    logical_w = (h if swap else w) / scale
    logical_h = (w if swap else h) / scale
    mx = _to_int(monitor.get("x"))
    my = _to_int(monitor.get("y"))
    return (
        int(round(mx + (logical_w - size[0]) / 2.0)),
        int(round(my + (logical_h - size[1]) / 2.0)),
    )


def _dispatch_window(sig: str, address: str, call: str) -> tuple[bool, str]:
    """Run an address-scoped Lua dispatcher through `hyprctl dispatch`.

    The IIFE guards against `hl.get_window` returning nil (which would make the
    dispatcher fall back to the active window). Only a literal `ok` counts as
    success; any error text is reported verbatim.
    """
    expr = (
        '(function() local w = hl.get_window("address:' + address + '"); '
        'if not w then error("arch-c2: window not found") end return ' + call + ' end)()'
    )
    res = core.run(["hyprctl", "dispatch", expr], timeout=RELOAD_TIMEOUT,
                   env={"HYPRLAND_INSTANCE_SIGNATURE": sig})
    text = " ".join(_strip_ansi((res.out or "") + "\n" + (res.err or "")).split())
    if res.rc != 0:
        return False, text or f"hyprctl dispatch exit {res.rc}"
    low = text.lower()
    if low == "ok" or low.startswith("ok "):
        return True, ""
    return False, text or "hyprctl dispatch returned no result"


def _getprop_float(sig: str, address: str, prop: str) -> float | None:
    res = core.run(["hyprctl", "getprop", f"address:{address}", prop],
                   timeout=HYPRCTL_TIMEOUT, env={"HYPRLAND_INSTANCE_SIGNATURE": sig})
    if res.rc != 0:
        return None
    for line in reversed(_strip_ansi(res.out or "").splitlines()):
        s = line.strip()
        if not s:
            continue
        try:
            return float(s.split()[0])
        except ValueError:
            continue
    return None


def _apply_live(sig: str, address: str, props: dict) -> dict:
    """Apply requested properties to the window right now via hyprctl dispatch."""
    requested = [k for k in ("float", "pin", "center", "size", "opacity") if props.get(k)]
    res: dict[str, Any] = {"live": None, "requested": requested, "notes": []}

    def put(key: str, live: bool, note: str | None = None) -> None:
        res[key] = {"live": bool(live), "note": note}
        if note:
            res["notes"].append(f"{key}: {note}")

    def finish() -> dict:
        lives = [res[k]["live"] for k in requested]
        res["live"] = bool(lives) and all(lives)
        if res["live"]:
            res["note"] = "all requested properties applied live to this window"
        else:
            res["note"] = "some properties were not applied live; see per-property notes"
        return res

    client, err = _get_client(sig, address)
    if client is None:
        for key in requested:
            put(key, False, f"not applied live: {err}")
        return finish()

    floating = bool(client.get("floating"))

    if props.get("float"):
        if floating:
            put("float", True, "already floating")
        else:
            ok, msg = _dispatch_window(
                sig, address, 'hl.dsp.window.float({ action = "enable", window = w })'
            )
            if ok:
                client, err = _get_client(sig, address)
                if client is None:
                    put("float", False, f"window disappeared after float dispatch: {err}")
                elif bool(client.get("floating")):
                    floating = True
                    put("float", True)
                else:
                    put("float", False, "float dispatch reported ok but window is still tiled")
            else:
                put("float", False, msg)
            if client is None:
                for key in requested:
                    if key not in res:
                        put(key, False, "window disappeared during live apply")
                return finish()

    client, err = _get_client(sig, address)
    if client is None:
        for key in requested:
            if key not in res:
                put(key, False, f"window disappeared during live apply: {err}")
        return finish()
    floating = bool(client.get("floating"))

    if props.get("pin"):
        if bool(client.get("pinned")):
            put("pin", True, "already pinned")
        elif not floating:
            put("pin", False, "needs a floating window (add Float to the rule or pass --float)")
        else:
            ok, msg = _dispatch_window(
                sig, address, 'hl.dsp.window.pin({ action = "enable", window = w })'
            )
            if ok:
                client, err = _get_client(sig, address)
                if client is None:
                    put("pin", False, f"window disappeared after pin dispatch: {err}")
                elif bool(client.get("pinned")):
                    put("pin", True)
                else:
                    put("pin", False, "pin dispatch reported ok but window is not pinned")
            else:
                put("pin", False, msg)

    if props.get("center"):
        if not floating:
            put("center", False, "needs a floating window (add Float to the rule or pass --float)")
        else:
            size = _client_size(client)
            monitor = _find_monitor(sig, _to_int(client.get("monitor"), -1))
            ok, msg = _dispatch_window(sig, address, "hl.dsp.window.center({ window = w })")
            if ok:
                after, aerr = _get_client(sig, address)
                if after is None:
                    put("center", False, f"window disappeared after center dispatch: {aerr}")
                else:
                    expected = _expected_center(monitor, size) if (monitor and size) else None
                    pos = _client_pos(after)
                    if expected is not None and pos is not None:
                        if abs(pos[0] - expected[0]) <= 2 and abs(pos[1] - expected[1]) <= 2:
                            put("center", True)
                        else:
                            put("center", False, f"center dispatch ok but position is {pos}, expected {expected}")
                    else:
                        put("center", True, "dispatched; position not independently verified")
                    client = after
            else:
                put("center", False, msg)

    if props.get("size"):
        want = props["size"]
        if not floating:
            put("size", False, "needs a floating window (add Float to the rule or pass --float)")
        else:
            w, h = int(want[0]), int(want[1])
            ok, msg = _dispatch_window(
                sig, address,
                f"hl.dsp.window.resize({{ x = {w}, y = {h}, relative = false, window = w }})",
            )
            if ok:
                after, aerr = _get_client(sig, address)
                if after is None:
                    put("size", False, f"window disappeared after resize dispatch: {aerr}")
                else:
                    got = _client_size(after)
                    if got == (w, h):
                        put("size", True)
                    else:
                        put("size", False, f"resize dispatch ok but window size is {got}")
                    client = after
            else:
                put("size", False, msg)

    if props.get("opacity"):
        a, b = props["opacity"]
        ok_a, msg_a = _dispatch_window(
            sig, address,
            'hl.dsp.window.set_prop({ prop = "opacity", value = "' + _fmt_opacity(a) + '", window = w })',
        )
        ok_b, msg_b = _dispatch_window(
            sig, address,
            'hl.dsp.window.set_prop({ prop = "opacity_inactive", value = "' + _fmt_opacity(b) + '", window = w })',
        )
        if ok_a and ok_b:
            ra = _getprop_float(sig, address, "opacity")
            rb = _getprop_float(sig, address, "opacity_inactive")
            if ra is None or rb is None:
                put("opacity", True, "dispatched; properties not independently verified")
            elif abs(ra - float(a)) <= 0.011 and abs(rb - float(b)) <= 0.011:
                put("opacity", True)
            else:
                put("opacity", False, f"set_prop ok but readback is opacity={ra}, opacity_inactive={rb}")
        else:
            parts = []
            if not ok_a:
                parts.append(f"opacity: {msg_a}")
            if not ok_b:
                parts.append(f"opacity_inactive: {msg_b}")
            put("opacity", False, "; ".join(parts))

    return finish()


def _fmt_opacity(value: float) -> str:
    text = f"{float(value):.4f}".rstrip("0").rstrip(".")
    return text or "0"


# ---------------------------------------------------------------- windowrule add

def _unique_rule_name(klass: str, used: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", klass.lower()).strip("-")[:24] or "window"
    cand = base
    n = 1
    while cand in used:
        n += 1
        suffix = f"-{n}"
        cand = f"{base[: 32 - len(suffix)]}{suffix}"
    return cand


def _rule_match_regex(klass: str) -> str:
    return "^(" + re.escape(klass) + ")$"


def _render_window_rule_block(name: str, klass: str, props: dict) -> list[str]:
    regex = _rule_match_regex(klass)
    block = [
        "hl.window_rule({",
        f'    name = "{_lua_escape_text(name)}",',
        f'    match = {{ class = "{_lua_escape_text(regex)}" }},',
    ]
    if props.get("float"):
        block.append("    float = true,")
    if props.get("pin"):
        block.append("    pin = true,")
    if props.get("center"):
        block.append("    center = true,")
    if props.get("size"):
        w, h = props["size"]
        block.append(f"    size = {{ {int(w)}, {int(h)} }},")
    if props.get("opacity"):
        a, b = props["opacity"]
        block.append(f'    opacity = "{_fmt_opacity(a)} {_fmt_opacity(b)}",')
    block.append("})")
    return block


def _find_rule_insert_index(raw_lines: list[str]) -> int:
    """Index right after the last active `hl.window_rule(...)` block (or section header)."""
    code_lines = [_strip_lua_comment(ln) for ln in raw_lines]
    last_idx: int | None = None
    for i, ln in enumerate(code_lines):
        if _HL_WINDOW_RULE.search(ln):
            last_idx = i
    if last_idx is not None:
        m = _HL_WINDOW_RULE.search(code_lines[last_idx])
        _inner, end = _collect_call(code_lines, last_idx, m.end() - 1)
        return min(end + 1, len(raw_lines))
    for i, ln in enumerate(raw_lines):
        if re.search(r"WINDOW\s+RULES", ln, re.I):
            j = i + 1
            while j < len(raw_lines) and re.match(r"^\s*[-=]+\s*$", raw_lines[j]):
                j += 1
            return j
    return len(raw_lines)


def _safe_comment(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text).strip()[:60]


def _parse_size_arg(text: str) -> tuple[int, int] | None:
    m = re.match(r"^(\d{2,5})[xX](\d{2,5})$", (text or "").strip())
    if not m:
        return None
    w, h = int(m.group(1)), int(m.group(2))
    if not (50 <= w <= 10000 and 50 <= h <= 10000):
        return None
    return w, h


@core.command(
    "hyprland windowrule add",
    help="Add an hl.window_rule block for a client (backup + verify-gated) and apply it live",
)
def cmd_windowrule_add(argv: list[str], opts: dict) -> dict:
    parser = core.parser("hyprland windowrule add", "Add a window rule for an open client")
    parser.add_argument("--address", required=True, help="client address from `hyprland summary` (0x...)")
    parser.add_argument("--float", action="store_true", dest="float_")
    parser.add_argument("--pin", action="store_true")
    parser.add_argument("--center", action="store_true")
    parser.add_argument("--size", metavar="WxH", help="initial floating size, 50..10000 px")
    parser.add_argument("--opacity", nargs=2, type=float, metavar=("ACTIVE", "INACTIVE"))
    parser.add_argument("--name", help="rule name [a-z0-9-]{1,32} (auto-generated when omitted)")
    args = parser.parse_args(argv)

    path = _config_path()
    address = (args.address or "").strip().lower()
    if not re.match(r"^0x[0-9a-f]+$", address):
        return _no_write_result(path, None, f"invalid --address '{args.address}' (expected 0x<hex>)")

    props: dict[str, Any] = {
        "float": bool(args.float_),
        "pin": bool(args.pin),
        "center": bool(args.center),
        "size": None,
        "opacity": None,
    }
    if args.size:
        size = _parse_size_arg(args.size)
        if size is None:
            return _no_write_result(path, None, "--size must be WxH with 50..10000 px per side (e.g. 950x700)")
        props["size"] = size
    if args.opacity:
        a, b = args.opacity
        if not (0.0 <= a <= 1.0) or not (0.0 <= b <= 1.0):
            return _no_write_result(path, None, "--opacity values must be within 0.0..1.0")
        props["opacity"] = (a, b)
    if not any(props.values()):
        return _no_write_result(
            path, None,
            "nothing to add: pass at least one of --float, --pin, --center, --size, --opacity",
        )

    name_arg = (args.name or "").strip()
    if name_arg and not re.match(r"^[a-z0-9-]{1,32}$", name_arg):
        return _no_write_result(path, None, "--name must match [a-z0-9-]{1,32}")

    inst = _discover_instance()
    if not inst:
        return _no_write_result(path, None, "Hyprland is not running; cannot look up the client")
    sig, _idir = inst

    raw_clients, res_cl = _hyprctl(sig, "-j", "clients")
    if not isinstance(raw_clients, list):
        return _no_write_result(path, None, f"cannot list clients: {_hint(res_cl)}")
    client = None
    for cand in raw_clients:
        if isinstance(cand, dict) and str(cand.get("address") or "").lower() == address:
            client = cand
            break
    if client is None:
        return _no_write_result(path, None, f"window not found: {address} (it may have closed)")
    klass = str(client.get("class") or "")
    if not klass.strip():
        return _no_write_result(path, None, "client has an empty class; cannot build a class match")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in klass):
        return _no_write_result(path, None, "client class contains control characters; refusing")

    try:
        orig = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _no_write_result(path, None, f"config not found: {path}")
    except OSError as exc:
        return _no_write_result(path, None, f"cannot read config: {exc}")

    parsed = _parse_lua_config(orig)
    used = {
        str(r.get("name")) for r in (parsed.get("windowrules") or [])
        if isinstance(r, dict) and r.get("name")
    }
    if name_arg:
        if name_arg in used:
            return _no_write_result(path, None, f"window rule name '{name_arg}' already exists")
        name = name_arg
    else:
        name = _unique_rule_name(klass, used)

    raw_lines = orig.splitlines(keepends=True)
    ins_idx = _find_rule_insert_index(raw_lines)
    block = _render_window_rule_block(name, klass, props)
    ins_lines = ["", f"-- arch-c2: window rule for {_safe_comment(klass)}", *block]
    prefix = "".join(raw_lines[:ins_idx])
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    new_text = prefix + "\n".join(ins_lines) + "\n" + "".join(raw_lines[ins_idx:])

    new_parsed = _parse_lua_config(new_text)
    new_rule = None
    for r in new_parsed.get("windowrules") or []:
        if isinstance(r, dict) and r.get("name") == name:
            new_rule = r
    if new_rule is None:
        return _no_write_result(path, None, "internal error: generated rule could not be re-parsed")

    guard = _guard_write(path, new_text)
    if not guard["ok"]:
        err = guard.get("error") or "config edit failed"
        return _no_write_result(path, guard, err, proposed_rule=new_rule)

    if guard["changed"]:
        applied = _apply_live(sig, address, props)
    else:
        applied = {"live": None, "requested": [k for k in ("float", "pin", "center", "size", "opacity") if props.get(k)],
                   "notes": [], "note": "no change was written; live apply skipped"}
    applied["reload_required"] = True
    applied["reloaded"] = False
    applied["reload_note"] = "saved rule applies to future windows after manual Reload (never automatic)"

    client_norm = _norm_client(client)
    client_norm["has_rule"] = True
    data = {
        "ok": True,
        "error": None,
        "file": str(path),
        "backup": guard["backup"],
        "verified": guard["verified"],
        "changed": guard["changed"],
        "verify_errors": guard["verify_errors"],
        "applied": applied,
        "rule": {
            "name": new_rule.get("name"),
            "line": new_rule.get("line"),
            "match": new_rule.get("match"),
            "props": new_rule.get("props"),
            "raw": new_rule.get("raw"),
        },
        "client": client_norm,
    }
    text = (
        f"window rule '{name}' added at line {new_rule.get('line')} (backup {guard['backup']}); "
        f"live: {'ok' if applied.get('live') else 'partial/not applied'}; reload manually to persist"
    )
    warnings: list[str] = []
    for note in applied.get("notes") or []:
        warnings.append(note)
    return core.result(data, warnings=warnings, text=text)


# ---------------------------------------------------------------- windowrule set

def _fmt_rule_number(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _to_str(value)
    return str(value)


def _render_lua_literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _fmt_rule_number(value)
    if isinstance(value, str):
        return _lua_quote(value)
    if isinstance(value, list):
        return "{ " + ", ".join(_render_lua_literal(v) for v in value) + " }"
    if isinstance(value, dict):
        parts: list[str] = []
        for k, v in value.items():
            key = str(k)
            if _IDENT_KEY_RE.match(key):
                parts.append(f"{key} = {_render_lua_literal(v)}")
            else:
                parts.append(f"[{_lua_quote(key)}] = {_render_lua_literal(v)}")
        return "{ " + ", ".join(parts) + " }"
    return _lua_quote(_to_str(value))


def _parse_opacity_pair(value: Any) -> tuple[float, float] | None:
    if isinstance(value, str):
        parts = value.split()
        if len(parts) != 2:
            return None
        try:
            return float(parts[0]), float(parts[1])
        except ValueError:
            return None
    if isinstance(value, (list, tuple)) and len(value) == 2:
        try:
            return float(value[0]), float(value[1])
        except (TypeError, ValueError):
            return None
    return None


def _render_window_rule_edit_block(name: str | None, match: dict, props: dict) -> list[str]:
    """Render a rule in the same multi-line block style as `windowrule add`."""
    block = ["hl.window_rule({"]
    if isinstance(name, str):
        block.append(f'    name = "{_lua_escape_text(name)}",')
    if match:
        fields = ", ".join(f"{k} = {_render_lua_literal(v)}" for k, v in match.items())
        block.append(f"    match = {{ {fields} }},")
    for key in ("float", "pin", "center"):
        if props.get(key) is True:
            block.append(f"    {key} = true,")
    size = props.get("size")
    if isinstance(size, (list, tuple)) and len(size) == 2:
        block.append(f"    size = {{ {_fmt_rule_number(size[0])}, {_fmt_rule_number(size[1])} }},")
    if "opacity" in props and props.get("opacity") is not None:
        pair = _parse_opacity_pair(props.get("opacity"))
        if pair is not None:
            block.append(f'    opacity = "{_fmt_opacity(pair[0])} {_fmt_opacity(pair[1])}",')
        else:
            block.append(f"    opacity = {_render_lua_literal(props.get('opacity'))},")
    for key, value in props.items():
        if key in ("float", "pin", "center", "size", "opacity"):
            continue
        block.append(f"    {key} = {_render_lua_literal(value)},")
    block.append("})")
    return block


def _validate_rule_patch(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Validate a `--patch` JSON object; returns (patch, error)."""
    try:
        patch = json.loads(text)
    except Exception as exc:
        return None, f"--patch is not valid JSON: {exc}"
    if not isinstance(patch, dict):
        return None, "--patch must be a JSON object"
    if not patch:
        return None, "--patch must contain at least one field"
    allowed = {"name", "class", "title", "float", "pin", "center", "size", "opacity"}
    unknown = sorted(k for k in patch if k not in allowed)
    if unknown:
        return None, f"unknown patch field(s): {', '.join(unknown)}"
    out: dict[str, Any] = {}
    if "name" in patch:
        val = patch["name"]
        if not isinstance(val, str) or not re.match(r"^[a-z0-9-]{1,32}$", val):
            return None, "patch.name must match [a-z0-9-]{1,32}"
        out["name"] = val
    for field in ("class", "title"):
        if field in patch:
            val = patch[field]
            if (not isinstance(val, str) or not (1 <= len(val) <= 200)
                    or any(ord(ch) < 32 or ord(ch) == 127 for ch in val)):
                return None, f"patch.{field} must be 1..200 printable characters"
            out[field] = val
    for field in ("float", "pin", "center"):
        if field in patch:
            val = patch[field]
            if not isinstance(val, bool):
                return None, f"patch.{field} must be a boolean"
            out[field] = val
    if "size" in patch:
        val = patch["size"]
        if val is None:
            out["size"] = None
        else:
            if not isinstance(val, list) or len(val) != 2:
                return None, "patch.size must be [w, h] or null"
            dims: list[int] = []
            for num in val:
                if isinstance(num, bool) or not isinstance(num, int) or not (50 <= num <= 10000):
                    return None, "patch.size w/h must be integers 50..10000"
                dims.append(num)
            out["size"] = dims
    if "opacity" in patch:
        val = patch["opacity"]
        if val is None:
            out["opacity"] = None
        else:
            if not isinstance(val, list) or len(val) != 2:
                return None, "patch.opacity must be [active, inactive] or null"
            op: list[float] = []
            for num in val:
                if (isinstance(num, bool) or not isinstance(num, (int, float))
                        or not math.isfinite(float(num))
                        or not (0.0 <= float(num) <= 1.0)):
                    return None, "patch.opacity values must be numbers 0..1"
                op.append(float(num))
            out["opacity"] = op
    return out, None


@core.command(
    "hyprland windowrule set",
    help="Rewrite one existing hl.window_rule block (backup + verify-gated; never reloads Hyprland)",
)
def cmd_windowrule_set(argv: list[str], opts: dict) -> dict:
    parser = core.parser("hyprland windowrule set", "Edit one existing hl.window_rule({...}) call in hyprland.lua")
    parser.add_argument("--line", required=True, type=int, help="1-based line of the hl.window_rule call")
    parser.add_argument("--expect-raw", required=True, dest="expect_raw",
                        help="current raw rule (or sha256:<hex>) from `hyprland summary` windowrules[].raw")
    parser.add_argument("--patch", required=True, help="JSON object with the fields to change")
    args = parser.parse_args(argv)

    path = _config_path()
    line_no = args.line
    expect = (args.expect_raw or "").strip()
    base: dict[str, Any] = {
        "ok": False,
        "error": None,
        "file": str(path),
        "backup": None,
        "verified": False,
        "changed": False,
        "verify_errors": [],
        "applied": None,
        "line": line_no,
        "expect_raw": expect,
    }

    def fail(msg: str, **extra: Any) -> dict:
        data = dict(base)
        data["error"] = msg
        data.update(extra)
        return core.result(data, warnings=[msg], text=f"windowrule set refused: {msg}")

    if line_no < 1:
        return fail("--line must be >= 1")
    if not expect or len(expect) > 2000 or any(ord(ch) < 32 or ord(ch) == 127 for ch in expect):
        return fail("--expect-raw must be 1..2000 printable characters")
    patch, patch_err = _validate_rule_patch(args.patch)
    if patch_err is not None or patch is None:
        return fail(patch_err or "--patch must be a JSON object")

    if path.is_symlink():
        return fail(f"refusing to edit symlinked config: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return fail(f"config not found: {path}")
    except OSError as exc:
        return fail(f"cannot read config: {exc}")

    raw_lines = raw_text.splitlines(keepends=True)
    if line_no > len(raw_lines):
        return fail(f"line {line_no} out of range (1..{len(raw_lines)})")
    code_lines = [_strip_lua_comment(ln) for ln in raw_lines]

    parsed = _parse_lua_config(raw_text)
    candidates = [
        r for r in (parsed.get("windowrules") or [])
        if isinstance(r, dict) and r.get("line") == line_no
    ]
    if len(candidates) == 1:
        current = str(candidates[0].get("raw") or "")
    else:
        current = raw_lines[line_no - 1].rstrip("\r\n").strip()

    if expect.startswith("sha256:"):
        digest = expect[7:]
        if not re.match(r"^[0-9a-fA-F]{64}$", digest):
            return fail("invalid sha256 expect value")
        if _sha256_text(current) != digest.lower():
            return fail("stale: rule hash does not match expect_raw", stale=True, current_raw=current)
    else:
        if expect != current and " ".join(expect.split()) != current:
            return fail("stale: rule does not match expect_raw", stale=True, current_raw=current)

    if not candidates:
        return fail(f"line {line_no} is not a parsed hl.window_rule call", stale=True, current_raw=current)
    if len(candidates) != 1:
        reasons = {r.get("editable_reason") for r in candidates if not r.get("editable")}
        if len(reasons) == 1:
            reason = next(iter(reasons))
            return fail(f"line {line_no} is not editable: {reason}", stale=True, current_raw=current,
                        editable=False, editable_reason=reason)
        return fail(f"line {line_no} is not a single editable hl.window_rule call", stale=True, current_raw=current)
    old = candidates[0]
    if not old.get("editable"):
        reason = old.get("editable_reason") or "unsupported window rule"
        return fail(f"line {line_no} is not editable: {reason}", current_raw=current,
                    editable=False, editable_reason=reason)

    start_idx = line_no - 1
    m = _HL_WINDOW_RULE.search(code_lines[start_idx])
    if not m:
        return fail(f"line {line_no} is not a parseable hl.window_rule call", stale=True, current_raw=current)
    inner, end_idx, close_col = _collect_call_span(code_lines, start_idx, m.end() - 1)
    reason = _window_rule_editability(code_lines, start_idx, m, inner, end_idx, close_col, False)
    if reason is not None or close_col is None or end_idx >= len(raw_lines):
        reason = reason or "not a parseable hl.window_rule call"
        return fail(f"line {line_no} is not editable: {reason}", current_raw=current,
                    editable=False, editable_reason=reason)
    ok, table = _parse_strict_rule_call(inner)
    if not ok or table is None:
        reason = "not a parseable hl.window_rule table; not editable here"
        return fail(f"line {line_no} is not editable: {reason}", current_raw=current,
                    editable=False, editable_reason=reason)

    before_summary = {
        "name": old.get("name"),
        "line": old.get("line"),
        "match": old.get("match") or {},
        "props": old.get("props") or {},
        "raw": old.get("raw"),
    }
    before_name = table.get("name") if isinstance(table.get("name"), str) else None
    before_match = dict(table.get("match") or {}) if isinstance(table.get("match"), dict) else {}
    before_props = {k: v for k, v in table.items() if k not in ("name", "match")}

    new_name = patch["name"] if "name" in patch else before_name
    new_match = dict(before_match)
    if "class" in patch:
        new_match["class"] = patch["class"]
    if "title" in patch:
        new_match["title"] = patch["title"]
    new_props = dict(before_props)
    for key in ("float", "pin", "center"):
        if key in patch:
            if patch[key]:
                new_props[key] = True
            else:
                new_props.pop(key, None)
    for key in ("size", "opacity"):
        if key in patch:
            if patch[key] is None:
                new_props.pop(key, None)
            else:
                new_props[key] = list(patch[key])

    block = _render_window_rule_edit_block(new_name, new_match, new_props)
    code_start = code_lines[start_idx]
    indent = code_start[: len(code_start) - len(code_start.lstrip())]
    rendered = [indent + ln for ln in block]
    raw_start = raw_lines[start_idx]
    raw_end = raw_lines[end_idx]
    start_eol = raw_start[len(raw_start.rstrip("\r\n")):]
    end_eol = raw_end[len(raw_end.rstrip("\r\n")):]
    raw_end_body = raw_end.rstrip("\r\n")
    rendered[-1] += raw_end_body[close_col + 1:]
    line_ending = start_eol or "\n"
    new_segment = line_ending.join(rendered) + end_eol
    new_text = "".join(raw_lines[:start_idx]) + new_segment + "".join(raw_lines[end_idx + 1:])

    new_parsed = _parse_lua_config(new_text)
    new_rules = [
        r for r in (new_parsed.get("windowrules") or [])
        if isinstance(r, dict) and r.get("line") == line_no
    ]
    if len(new_rules) != 1:
        return fail("internal error: generated rule could not be re-parsed", current_raw=current)
    new_rule = new_rules[0]
    after_summary = {
        "name": new_rule.get("name"),
        "line": new_rule.get("line"),
        "match": new_rule.get("match") or {},
        "props": new_rule.get("props") or {},
        "raw": new_rule.get("raw"),
    }

    bad: str | None = None
    if new_rule.get("name") != new_name:
        bad = "internal error: rule name did not round-trip"
    elif any((new_rule.get("match") or {}).get(k) != v for k, v in new_match.items()):
        bad = "internal error: rule match fields did not round-trip"
    parsed_props = new_rule.get("props") or {}
    for key in ("float", "pin", "center"):
        if bad is None and new_props.get(key) is True and parsed_props.get(key) is not True:
            bad = f"internal error: property '{key}' did not round-trip"
    if bad is None and "size" in new_props and parsed_props.get("size") != list(new_props["size"]):
        bad = "internal error: property 'size' did not round-trip"
    if bad is None and "opacity" in new_props:
        got = _parse_opacity_pair(parsed_props.get("opacity"))
        want = _parse_opacity_pair(new_props["opacity"])
        if (got is None or want is None
                or abs(got[0] - want[0]) > 1e-6 or abs(got[1] - want[1]) > 1e-6):
            bad = "internal error: property 'opacity' did not round-trip"
    if bad is not None:
        return fail(bad, current_raw=current)

    guard = _guard_write(path, new_text)
    if not guard["ok"]:
        err = guard.get("error") or "config edit failed"
        data = dict(base)
        data.update({
            "error": err,
            "backup": guard.get("backup"),
            "verified": guard.get("verified", False),
            "changed": False,
            "verify_errors": guard.get("verify_errors", []),
            "before": before_summary,
            "after": after_summary,
            "edited": False,
            "editable": True,
            "editable_reason": None,
        })
        return core.result(data, warnings=[err], text=f"windowrule set refused: {err}")

    applied = {
        "live": False,
        "reload_required": True,
        "reloaded": False,
        "note": "saved to disk; Hyprland is NOT reloaded automatically — press Reload in the Hyprland panel to apply",
    }
    data = dict(base)
    data.update({
        "ok": True,
        "error": None,
        "backup": guard["backup"],
        "verified": guard["verified"],
        "changed": guard["changed"],
        "verify_errors": guard["verify_errors"],
        "applied": applied,
        "before": before_summary,
        "after": after_summary,
        "edited": bool(guard["changed"]),
        "editable": True,
        "editable_reason": None,
    })
    if guard["changed"]:
        text = f"window rule at line {line_no} rewritten (backup {guard['backup']}); reload manually to apply"
    else:
        text = f"window rule at line {line_no} unchanged"
    return core.result(data, text=text)


# ---------------------------------------------------------------- bind set

@core.command(
    "hyprland bind set",
    help="Rewrite one hl.bind line (backup + verify-gated; never reloads Hyprland)",
)
def cmd_bind_set(argv: list[str], opts: dict) -> dict:
    parser = core.parser("hyprland bind set", "Replace one hl.bind(...) line in hyprland.lua")
    parser.add_argument("--line", required=True, type=int, help="1-based line of the hl.bind call")
    parser.add_argument("--expect-raw", required=True, dest="expect_raw",
                        help="current raw line (or sha256:<hex>) from `hyprland summary` binds[].raw")
    parser.add_argument("--mods", default="", help="modifiers, e.g. 'SUPER SHIFT'")
    parser.add_argument("--key", required=True, help="key, e.g. K / mouse:272 / code:20")
    parser.add_argument("--dispatcher", required=True, help="hl.dsp.<dispatcher>")
    parser.add_argument("--arg", default="", help="normalised dispatcher arg")
    args = parser.parse_args(argv)

    path = _config_path()
    line_no = args.line
    base: dict[str, Any] = {
        "ok": False,
        "error": None,
        "file": str(path),
        "backup": None,
        "verified": False,
        "changed": False,
        "verify_errors": [],
        "applied": None,
        "line": line_no,
    }

    def fail(msg: str, **extra: Any) -> dict:
        data = dict(base)
        data["error"] = msg
        data.update(extra)
        return core.result(data, warnings=[msg], text=f"bind set refused: {msg}")

    if line_no < 1:
        return fail("--line must be >= 1")
    if "\n" in args.expect_raw or "\r" in args.expect_raw:
        return fail("--expect-raw must be a single line")

    try:
        mods_n, key_n = _normalise_mods_key(args.mods, args.key)
    except ValueError as exc:
        return fail(str(exc))
    dispatcher = (args.dispatcher or "").strip()
    if not _DISPATCHER_RE.match(dispatcher):
        return fail("invalid dispatcher name")
    arg = (args.arg or "").strip()
    if len(arg) > 1000:
        return fail("argument too long (max 1000 chars)")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in arg):
        return fail("argument must not contain control characters")
    try:
        _render_bind_line(mods_n, key_n, dispatcher, arg)
    except ValueError as exc:
        return fail(str(exc))

    if path.is_symlink():
        return fail(f"refusing to edit symlinked config: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return fail(f"config not found: {path}")
    except OSError as exc:
        return fail(f"cannot read config: {exc}")

    raw_lines = raw_text.splitlines(keepends=True)
    if line_no > len(raw_lines):
        return fail(f"line {line_no} out of range (1..{len(raw_lines)})")
    orig_line = raw_lines[line_no - 1]
    body = orig_line.rstrip("\r\n")
    eol = orig_line[len(body):]
    current = body.strip()

    expect = args.expect_raw.strip()
    if expect.startswith("sha256:"):
        digest = expect[7:]
        if not re.match(r"^[0-9a-fA-F]{64}$", digest):
            return fail("invalid sha256 expect value")
        if _sha256_text(current) != digest.lower():
            return fail("stale: line hash does not match expect_raw", stale=True, current_raw=current)
    else:
        if not expect or expect != current:
            return fail("stale: line does not match expect_raw", stale=True, current_raw=current)

    parsed = _parse_lua_config(raw_text)
    candidates = [
        b for b in (parsed.get("binds") or [])
        if isinstance(b, dict) and b.get("line") == line_no
    ]
    if not candidates:
        return fail(f"line {line_no} is not a parsed hl.bind call", stale=True, current_raw=current)
    if len(candidates) != 1:
        reasons = {b.get("editable_reason") for b in candidates if not b.get("editable")}
        if len(reasons) == 1:
            reason = next(iter(reasons))
            return fail(f"line {line_no} is not editable: {reason}",
                        stale=True, current_raw=current)
        return fail(f"line {line_no} is not a single editable hl.bind call",
                    stale=True, current_raw=current)
    old = candidates[0]
    if not old.get("editable"):
        return fail(
            f"line {line_no} is not editable: {old.get('editable_reason') or 'unsupported bind'}",
            current_raw=current,
        )
    opts_lua = str(old.get("opts") or "")
    try:
        new_call = _render_bind_line(mods_n, key_n, dispatcher, arg, opts_lua)
    except ValueError as exc:
        return fail(str(exc))

    indent = body[: len(body) - len(body.lstrip())]
    code = _strip_lua_comment(body)
    trailing_ws = code[len(code.rstrip()):]
    comment_suffix = body[len(code):]
    new_body = indent + new_call + trailing_ws + comment_suffix
    new_raw = new_body.strip()
    new_text = "".join(raw_lines[: line_no - 1]) + new_body + eol + "".join(raw_lines[line_no:])

    before = {
        "mods": old.get("mods"),
        "keys": old.get("keys"),
        "dispatcher": old.get("dispatcher"),
        "arg": old.get("arg"),
        "opts": opts_lua,
        "raw": current,
    }
    after = {
        "mods": mods_n,
        "keys": key_n,
        "dispatcher": dispatcher,
        "arg": arg,
        "opts": opts_lua,
        "raw": new_raw,
    }
    guard = _guard_write(path, new_text)
    if not guard["ok"]:
        err = guard.get("error") or "config edit failed"
        data = dict(base)
        data.update({
            "error": err,
            "backup": guard.get("backup"),
            "verified": guard.get("verified", False),
            "changed": False,
            "verify_errors": guard.get("verify_errors", []),
            "before": before,
            "after": after,
        })
        return core.result(data, warnings=[err], text=f"bind set refused: {err}")

    applied = {
        "live": False,
        "reload_required": True,
        "reloaded": False,
        "note": "saved to disk; Hyprland is NOT reloaded automatically — press Reload in the Hyprland panel to apply",
    }
    data = dict(base)
    data.update({
        "ok": True,
        "error": None,
        "backup": guard["backup"],
        "verified": guard["verified"],
        "changed": guard["changed"],
        "verify_errors": guard["verify_errors"],
        "applied": applied,
        "before": before,
        "after": after,
        "raw": new_raw,
    })
    if guard["changed"]:
        text = f"bind at line {line_no} rewritten (backup {guard['backup']}); reload manually to apply"
    else:
        text = f"bind at line {line_no} unchanged"
    return core.result(data, text=text)
