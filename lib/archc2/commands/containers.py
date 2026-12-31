"""Container engine commands for archctl: `containers` and `containers control`.

`containers` (read-only) queries whichever of `docker` / `podman` is installed:
engine status (`<engine> info`, timeout 4 s) and containers
(`ps -a --format '{{json .}}'`, one JSON object per line). Never starts engines,
never mutates containers.

`containers control` is the only mutating command here. It accepts engine
`docker|podman`, a container name/id and one allowlisted verb
(`start|stop|restart|pause|unpause`), re-reads that engine's container list to
prove the container exists there, then runs exactly `[engine_exe, op, ident]`
via `core.run` (argv only, never a shell, timeout 30 s). `reset` in the UI is
`restart`, never remove/recreate: no remove/kill/exec operations exist.
Hermes pods are managed elsewhere and are out of scope.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .. import core

ENGINES = ("docker", "podman")
CONTROL_OPS = ("start", "stop", "restart", "pause", "unpause")
VERSION_TIMEOUT = 3.0
INFO_TIMEOUT = 4.0
PS_TIMEOUT = 4.0
CONTROL_TIMEOUT = 30.0
STATE_TIMEOUT = 4.0
MAX_OUTPUT_CHARS = 2000

_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _engine_version(exe: str) -> str | None:
    res = core.run([exe, "--version"], timeout=VERSION_TIMEOUT)
    if res.rc != 0:
        return None
    lines = [ln.strip() for ln in (res.out or res.err).splitlines() if ln.strip()]
    if not lines:
        return None
    match = re.search(r"v?(\d+\.\d+(?:\.\d+)?[^\s,]*)", lines[0])
    if match:
        return match.group(1)
    return lines[0][:80] or None


def _pick(raw: dict, *keys: str) -> str:
    for key in keys:
        value: Any = raw.get(key)
        if value is None:
            continue
        if isinstance(value, str):
            if value.strip():
                return value.strip()
            continue
        if isinstance(value, (dict, list, bool)):
            continue
        return str(value)
    return ""


def _names(raw: dict) -> str:
    for key in ("Names", "Name", "names", "name"):
        value = raw.get(key)
        if isinstance(value, list):
            names = [str(v).strip() for v in value if str(v).strip()]
            if names:
                return ",".join(names)
        elif isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _ports(raw: dict) -> str:
    """Normalise ports: docker gives a string, podman gives a list of port dicts."""
    for key in ("Ports", "ports"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, list):
            rendered: list[str] = []
            for item in value:
                if isinstance(item, dict):
                    host_ip = str(item.get("host_ip") or item.get("HostIp") or "").strip()
                    host_port = item.get("host_port") or item.get("HostPort")
                    cont_port = item.get("container_port") or item.get("ContainerPort")
                    proto = item.get("protocol") or item.get("Protocol") or "tcp"
                    if host_port not in (None, "", 0):
                        prefix = f"{host_ip}:" if host_ip else ""
                        rendered.append(f"{prefix}{host_port}->{cont_port}/{proto}")
                    elif cont_port not in (None, "", 0):
                        rendered.append(f"{cont_port}/{proto}")
                elif isinstance(item, str) and item.strip():
                    rendered.append(item.strip())
            if rendered:
                return ", ".join(rendered)
    return ""


def _map_container(engine: str, raw: dict) -> dict:
    state = _pick(raw, "State", "state").lower()
    status = _pick(raw, "Status", "status")
    if not status:
        # podman's `{{json .}}` leaves Status empty; derive it like its table output.
        if state == "running":
            status = "Up"
        elif state == "exited":
            code = raw.get("ExitCode")
            status = f"Exited ({code})" if isinstance(code, int) and not isinstance(code, bool) else "Exited"
        elif state == "paused":
            status = "Paused"
        else:
            status = state or "unknown"
    return {
        "engine": engine,
        "id": _pick(raw, "ID", "Id", "id"),
        "name": _names(raw),
        "image": _pick(raw, "Image", "image", "ImageName"),
        "state": state,
        "status": status,
        "ports": _ports(raw),
        "created": _pick(raw, "CreatedAt", "Created", "created"),
    }


def _ps_containers(engine: str, exe: str) -> tuple[list[dict], str | None, list[str]]:
    """List containers for one engine.

    Returns (containers, list_error, parse_warnings). `list_error` is set when
    `ps` itself fails (engine unreachable / binary missing); `[]` with no error
    means the engine legitimately reported zero containers.
    """
    res = core.run([exe, "ps", "-a", "--format", "{{json .}}"], timeout=PS_TIMEOUT)
    if res.rc != 0:
        detail = " ".join((res.err or res.out or "").split())[:200] or f"exit {res.rc}"
        return [], f"{engine}: ps failed: {detail}", []

    containers: list[dict] = []
    bad_lines = 0
    for line in res.out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except Exception:
            bad_lines += 1
            continue
        if isinstance(raw, dict):
            containers.append(_map_container(engine, raw))
        else:
            bad_lines += 1
    parse_warnings: list[str] = []
    if bad_lines:
        parse_warnings.append(f"{engine}: ignored {bad_lines} unparseable `ps` line(s)")
    return containers, None, parse_warnings


def _engine_containers(engine: str, exe: str, warnings: list[str]) -> list[dict]:
    containers, list_error, parse_warnings = _ps_containers(engine, exe)
    if list_error:
        warnings.append(list_error)
        return []
    warnings.extend(parse_warnings)
    return containers


def _containers_text(data: dict) -> str:
    engines = data.get("engines") or []
    containers = data.get("containers") or []
    lines: list[str] = []
    if not engines:
        lines.append("No container engines installed (docker, podman).")
        return "\n".join(lines)
    lines.append("Engines:")
    for engine in engines:
        state = "running" if engine.get("running") else "unreachable"
        version = engine.get("version") or "version unknown"
        lines.append(f"  {engine.get('name'):<8} {state:<12} {version}")
    if containers:
        lines.append(f"Containers ({len(containers)}):")
        for c in containers:
            ports = f"  ports {c['ports']}" if c.get("ports") else ""
            lines.append(
                f"  [{c['engine']}] {c['name']} ({c['state']}) {c['image']} — {c['status']}{ports}"
            )
    else:
        lines.append("Containers (0): none")
    return "\n".join(lines)


@core.command("containers", help="Container engine status and container list (docker/podman, read-only)")
def cmd_containers(argv: list[str], opts: dict) -> dict:
    parser = core.parser("containers", "Container engines and containers")
    parser.parse_args(argv)

    warnings: list[str] = []
    engines: list[dict] = []
    containers: list[dict] = []

    for name in ENGINES:
        exe = core.which(name)
        if not exe:
            continue
        version = _engine_version(exe)
        info = core.run([exe, "info"], timeout=INFO_TIMEOUT)
        running = info.rc == 0
        if not running:
            detail = " ".join((info.err or info.out or "").split())[:200] or f"exit {info.rc}"
            warnings.append(f"{name}: engine not reachable: {detail}")
        engines.append({"name": name, "running": running, "version": version})
        if running:
            containers.extend(_engine_containers(name, exe, warnings))

    data = {"engines": engines, "containers": containers}
    if engines:
        try:
            core.cache_put("containers", data)
        except Exception:
            pass
    return core.result(data, warnings=warnings, text=_containers_text(data))


# ---------------------------------------------------------------- containers control

def _valid_container_ident(ident: Any) -> bool:
    if not isinstance(ident, str):
        return False
    return bool(_IDENT_RE.fullmatch(ident) or _HEX64_RE.fullmatch(ident))


def _cap_output(text: str | None) -> str:
    """Trim whitespace, redact secrets and cap free text at MAX_OUTPUT_CHARS."""
    cleaned = (text or "").strip()
    redacted = core.redact(cleaned)
    if len(redacted) > MAX_OUTPUT_CHARS:
        return redacted[:MAX_OUTPUT_CHARS] + "…"
    return redacted


def _find_container(containers_list: list[dict], ident: str) -> tuple[dict | None, str | None]:
    """Find a container by exact name, exact id or (hex) id prefix.

    Returns (match, error). `match` is None when nothing matched; `error` is
    set when the identifier is ambiguous. Engine list is authoritative.
    """
    exact: list[dict] = []
    prefixed: list[dict] = []
    hex_ident = bool(re.fullmatch(r"[0-9a-fA-F]+", ident))
    for container in containers_list:
        cid = str(container.get("id") or "")
        names = [n.strip() for n in str(container.get("name") or "").split(",") if n.strip()]
        if ident in names or (cid and cid.lower() == ident.lower()):
            exact.append(container)
        elif hex_ident and len(ident) >= 4 and cid.lower().startswith(ident.lower()):
            prefixed.append(container)
    if len(exact) == 1:
        return exact[0], None
    if len(exact) > 1:
        return None, f"container identifier {ident!r} is ambiguous on this engine"
    if len(prefixed) == 1:
        return prefixed[0], None
    if len(prefixed) > 1:
        return None, f"container id prefix {ident!r} is ambiguous on this engine"
    return None, None


def _inspect_state(exe: str, ident: str) -> str | None:
    """Best-effort post-op state query; None when unavailable."""
    res = core.run([exe, "inspect", "-f", "{{.State.Status}}", ident], timeout=STATE_TIMEOUT)
    if res.rc != 0:
        return None
    lines = [ln.strip() for ln in (res.out or "").splitlines() if ln.strip()]
    if not lines:
        return None
    return lines[-1].lower()


def _control_failure(
    engine: Any,
    container: dict | None,
    op: Any,
    error: str,
    *,
    exit_code: int | None = None,
    output: str = "",
    stderr: str = "",
    warnings: list[str] | None = None,
) -> dict:
    data = {
        "ok": False,
        "engine": engine,
        "container": container,
        "op": op,
        "exit_code": exit_code,
        "output": output,
        "stderr": stderr,
        "error": _cap_output(error) or "container control failed",
        "state_after": None,
    }
    return core.result(
        data,
        warnings=warnings if warnings is not None else [data["error"]],
        text=_control_text(data),
    )


def _control_text(data: dict) -> str:
    engine = data.get("engine") or "?"
    op = data.get("op") or "?"
    container = data.get("container") or {}
    name = container.get("name") or container.get("id") or "?"
    if data.get("ok"):
        line = f"{engine} {op} {name}: ok (exit 0)"
        after = data.get("state_after")
        before = container.get("state_before")
        if after:
            line += f" — {before or '?'} → {after}"
        if data.get("output"):
            line += f" — {data['output']}"
        return line
    return f"{engine} {op} {name}: FAILED — {data.get('error') or 'unknown error'}"


@core.command(
    "containers control",
    help="Start/stop/restart/pause/unpause one container (allowlisted, argv-only)",
)
def cmd_containers_control(argv: list[str], opts: dict) -> dict:
    parser = core.parser("containers control", "Control one existing container (docker/podman)")
    parser.add_argument("--engine", required=True, help="docker or podman")
    parser.add_argument("--container", required=True, help="container name or id")
    parser.add_argument("--op", required=True, help="start|stop|restart|pause|unpause")
    args = parser.parse_args(argv)

    engine = args.engine
    ident = args.container
    op = args.op

    if engine not in ENGINES:
        return _control_failure(
            engine, None, op,
            f"invalid --engine {engine!r}: expected one of {', '.join(ENGINES)}",
        )
    if not _valid_container_ident(ident):
        return _control_failure(
            engine, None, op,
            "--container must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ or be a 64-hex id",
        )
    if op not in CONTROL_OPS:
        return _control_failure(
            engine, None, op,
            f"invalid --op {op!r}: expected one of {', '.join(CONTROL_OPS)}",
        )

    exe = core.which(engine)
    if not exe:
        detail = f"{engine}: engine binary not found"
        return _control_failure(
            engine, None, op, detail,
            warnings=[f"{detail}; container not touched"],
        )

    containers, list_error, parse_warnings = _ps_containers(engine, exe)
    if list_error:
        return _control_failure(
            engine, None, op, f"cannot list {engine} containers: {list_error}",
            warnings=[list_error, *parse_warnings],
        )

    match, match_error = _find_container(containers, ident)
    if match is None:
        error = match_error or f"container {ident!r} not found on {engine}"
        return _control_failure(
            engine, None, op, error,
            warnings=[error, *parse_warnings],
        )

    container_info = {
        "id": str(match.get("id") or ""),
        "name": str(match.get("name") or ""),
        "state_before": str(match.get("state") or ""),
    }

    res = core.run([exe, op, ident], timeout=CONTROL_TIMEOUT)
    stdout = _cap_output(res.out)
    stderr = _cap_output(res.err)
    output = _cap_output("\n".join(part for part in (stdout, stderr) if part))

    if res.rc != 0:
        detail = stderr or output or f"exit {res.rc}"
        error = f"{engine} {op} {container_info['name'] or ident} failed (exit {res.rc}): {detail}"
        return _control_failure(
            engine, container_info, op, error,
            exit_code=res.rc, output=output, stderr=stderr,
            warnings=[_cap_output(error), *parse_warnings],
        )

    state_after = _inspect_state(exe, ident)
    data = {
        "ok": True,
        "engine": engine,
        "container": container_info,
        "op": op,
        "exit_code": 0,
        "output": output,
        "stderr": stderr,
        "error": None,
        "state_after": state_after,
    }
    return core.result(data, warnings=parse_warnings or None, text=_control_text(data))
