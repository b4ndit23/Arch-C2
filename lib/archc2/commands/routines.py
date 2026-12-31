"""routines — routine definitions, in-process execution and the report store.

Implements `archctl routines list`, `archctl routines run` and
`archctl routines reports` per docs/cli.md.  Stdlib only.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import re
import sys
from typing import Any

from .. import core

ROUTINES_DIR = core.REPO_ROOT / "routines"
DEFAULT_KEEP = 30
DEFAULT_LIMIT = 12
MAX_FINDINGS = 200
_SEVERITIES = ("crit", "warn", "info", "ok")
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


# ---------------------------------------------------------------- routines

def _load_routines() -> tuple[list[dict[str, Any]], list[str]]:
    """Read routines/*.json (sorted by id). Bad files are skipped with a warning."""
    routines: list[dict[str, Any]] = []
    warnings: list[str] = []
    try:
        files = sorted(ROUTINES_DIR.glob("*.json"))
    except Exception as exc:
        return [], [f"cannot read routines directory: {exc}"]

    seen: set[str] = set()
    for path in files:
        raw = core.read_json(path)
        if not isinstance(raw, dict):
            warnings.append(f"skipped invalid routine file: {path.name}")
            continue
        rid = str(raw.get("id") or path.stem).strip()
        if not _SAFE_ID.match(rid):
            warnings.append(f"skipped routine with unsafe id in {path.name}")
            continue
        if rid in seen:
            warnings.append(f"duplicate routine id {rid!r} ignored ({path.name})")
            continue
        seen.add(rid)

        raw_cmd = raw.get("command")
        command = [str(part) for part in raw_cmd] if isinstance(raw_cmd, list) else []

        keep = raw.get("keep", DEFAULT_KEEP)
        try:
            keep = int(keep)
        except (TypeError, ValueError):
            keep = DEFAULT_KEEP
        if keep < 1:
            keep = DEFAULT_KEEP

        routines.append({
            "id": rid,
            "name": str(raw.get("name") or rid),
            "description": str(raw.get("description") or ""),
            "schedule": str(raw.get("schedule") or ""),
            "command": command,
            "save_report": bool(raw.get("save_report", True)),
            "keep": keep,
        })

    routines.sort(key=lambda routine: routine["id"])
    return routines, warnings


# ---------------------------------------------------------------- helpers

def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _counts_from_findings(findings: list) -> dict[str, int]:
    counts = {key: 0 for key in _SEVERITIES}
    for item in findings:
        if isinstance(item, dict):
            severity = item.get("severity")
            if severity in counts:
                counts[severity] += 1
    return counts


def _normalise_counts(raw: Any, findings: list) -> dict[str, int]:
    """Normalise data.counts when present, otherwise derive from findings."""
    if isinstance(raw, dict):
        counts: dict[str, int] = {}
        for key in _SEVERITIES:
            try:
                counts[key] = max(0, int(raw.get(key, 0) or 0))
            except (TypeError, ValueError):
                counts[key] = 0
        return counts
    return _counts_from_findings(findings)


def _one_line(text: Any, limit: int = 200) -> str:
    return " ".join(str(text).split())[:limit]


def _summary(report: dict[str, Any], counts: dict[str, int]) -> str:
    """One-line report summary: data.summary, else counts, else failure reason."""
    data = report.get("data")
    if isinstance(data, dict):
        summary = data.get("summary")
        if isinstance(summary, str) and summary.strip():
            return _one_line(summary)
    if report.get("ok") is False:
        warnings = report.get("warnings")
        if isinstance(warnings, list):
            for warning in warnings:
                line = _one_line(warning)
                if line:
                    return f"failed: {line}"
        return "run failed"
    parts = [f"{counts[key]} {key}" for key in ("crit", "warn", "info") if counts.get(key)]
    if parts:
        return ", ".join(parts)
    return "all clear" if counts.get("ok") else "no findings"


def _nonneg_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return number


# ---------------------------------------------------------------- execution

def _execute_routine(routine: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Run the routine's command argv in-process; never raises."""
    saved_at = core.now_iso()
    argv = list(routine.get("command") or [])
    findings: list[dict] = []
    warnings: list[str] = []
    data: dict[str, Any] = {}
    error: str | None = None
    ok = True

    if not argv:
        ok = False
        error = "routine has no command"
    else:
        name, rest = core.resolve_command(argv)
        if name is None:
            ok = False
            error = f"command not available: {' '.join(argv)}"
        else:
            handler = core.COMMANDS[name]["fn"]
            try:
                res = handler(rest, {"json": True})
                if not isinstance(res, dict):
                    raise TypeError(
                        f"handler for {name} returned {type(res).__name__}, expected dict"
                    )
                raw_findings = res.get("findings")
                if isinstance(raw_findings, list):
                    findings = [item for item in raw_findings if isinstance(item, dict)]
                raw_warnings = res.get("warnings")
                if isinstance(raw_warnings, list):
                    warnings.extend(str(w) for w in raw_warnings if str(w))
                raw_data = res.get("data")
                if isinstance(raw_data, dict):
                    data = raw_data
                elif raw_data is not None:
                    data = {"value": raw_data}
                if res.get("ok") is False:
                    ok = False
                    error = f"handler for {name} reported failure"
            except SystemExit as exc:
                ok = False
                code = exc.code if isinstance(exc.code, int) else 2
                error = f"command {name} exited with usage error ({code})"
            except Exception as exc:
                ok = False
                error = f"{type(exc).__name__}: {exc}"

    if error:
        warnings.insert(0, error)

    score = data.get("score") if isinstance(data, dict) else None
    if not _is_number(score):
        score = None
    counts = _normalise_counts(data.get("counts") if isinstance(data, dict) else None, findings)

    report = {
        "routine": routine["id"],
        "name": routine.get("name") or routine["id"],
        "saved_at": saved_at,
        "ok": bool(ok),
        "score": score,
        "counts": counts,
        "findings": findings,
        "warnings": warnings,
        "data": data,
    }
    return report, error


def _stamp_from_iso(saved_at: str) -> str:
    try:
        return _dt.datetime.fromisoformat(saved_at).strftime("%Y%m%d-%H%M%S")
    except Exception:
        return core.now_stamp()


def _save_report(routine: dict[str, Any], report: dict[str, Any]) -> tuple[str | None, list[str]]:
    """Atomically save REPORT_DIR/<id>/<YYYYMMDD-HHMMSS>.json and prune beyond keep."""
    warnings: list[str] = []
    if not routine.get("save_report", True):
        return None, warnings
    rid = routine["id"]
    if not _SAFE_ID.match(rid):
        return None, [f"refused to save report: unsafe routine id {rid!r}"]

    routine_dir = core.REPORT_DIR / rid
    path = routine_dir / f"{_stamp_from_iso(report['saved_at'])}.json"
    try:
        core.write_json_atomic(path, report)
    except Exception as exc:
        return None, [f"could not save report: {exc}"]
    report_path = str(path.resolve())

    keep = routine.get("keep") or DEFAULT_KEEP
    try:
        keep = int(keep)
    except (TypeError, ValueError):
        keep = DEFAULT_KEEP
    if keep < 1:
        keep = DEFAULT_KEEP
    try:
        files = sorted(routine_dir.glob("*.json"))
    except Exception as exc:
        warnings.append(f"could not list reports for pruning: {exc}")
        return report_path, warnings
    excess = len(files) - keep
    for old in files[:max(0, excess)]:
        try:
            old.unlink()
        except Exception as exc:
            warnings.append(f"could not prune {old.name}: {exc}")
    return report_path, warnings


def _fail(message: str, quiet: bool, opts: dict, *, data: Any = None,
          findings: list | None = None, warnings: list | None = None) -> dict:
    """Failure path: quiet wrappers get a short stderr line + exit 1; JSON gets an error envelope."""
    if quiet:
        if opts.get("json"):
            raise RuntimeError(message)
        print(f"archctl routines run: {message}", file=sys.stderr)
        return {
            "_silent": True,
            "ok": False,
            "data": data,
            "findings": findings or [],
            "warnings": warnings or [message],
        }
    raise RuntimeError(message)


# ---------------------------------------------------------------- handlers

@core.command("routines list", help="List routine definitions from routines/*.json")
def cmd_list(argv: list[str], opts: dict) -> dict:
    parser = core.parser("routines list", "List routine definitions")
    parser.parse_args(argv)

    routines, warnings = _load_routines()
    lines = ["ROUTINES", ""]
    for routine in routines:
        command = " ".join(routine["command"]) or "(no command)"
        lines.append(
            f"{routine['id']:<10} {routine['schedule']:<14} {routine['name']} [{command}]"
        )
        if routine["description"]:
            lines.append(f"           {routine['description']}")
    if not routines:
        lines.append("(no routines in routines/*.json)")
    return core.result({"routines": routines}, warnings=warnings or None, text="\n".join(lines))


@core.command("routines run", help="Run a routine by id, save its report and prune old reports")
def cmd_run(argv: list[str], opts: dict) -> dict:
    parser = core.parser("routines run", "Run a routine and save its report")
    parser.add_argument("id", help="Routine id (see `archctl routines list`)")
    parser.add_argument("--quiet", action="store_true",
                        help="Print nothing on success; short stderr line on failure")
    args = parser.parse_args(argv)

    routines, _load_warnings = _load_routines()
    routine = next((item for item in routines if item["id"] == args.id), None)
    if routine is None:
        return _fail(f"unknown routine: {args.id}", args.quiet, opts)

    report, error = _execute_routine(routine)
    report_path, save_warnings = _save_report(routine, report)
    warnings = list(report["warnings"]) + list(save_warnings)
    data = {
        "routine": report["routine"],
        "ok": report["ok"],
        "report_path": report_path,
        "score": report["score"],
        "counts": report["counts"],
        "findings": report["findings"],
        "saved_at": report["saved_at"],
    }

    if not report["ok"]:
        detail = error or (warnings[0] if warnings else "unknown error")
        return _fail(
            f"routine {report['routine']} failed: {detail}", args.quiet, opts,
            data=data, findings=report["findings"], warnings=warnings,
        )

    if args.quiet:
        return {
            "_silent": True,
            "ok": True,
            "data": data,
            "findings": report["findings"],
            "warnings": warnings,
        }

    lines = [f"{report['routine']}: ok"]
    if report["score"] is not None:
        lines[0] += f" — score {report['score']}"
    lines[0] += f" — {_summary(report, report['counts'])}"
    if report_path:
        lines.append(f"report: {report_path}")
    return core.result(data, findings=report["findings"], warnings=warnings or None,
                       text="\n".join(lines))


@core.command("routines reports", help="List saved routine reports, newest first")
def cmd_reports(argv: list[str], opts: dict) -> dict:
    parser = core.parser("routines reports", "List saved routine reports")
    parser.add_argument("--limit", type=_nonneg_int, default=DEFAULT_LIMIT,
                        help=f"Max reports to return (default {DEFAULT_LIMIT})")
    parser.add_argument("--id", dest="routine_id", default=None,
                        help="Only reports for this routine id")
    args = parser.parse_args(argv)

    warnings: list[str] = []
    entries: list[tuple[float, str, dict[str, Any]]] = []
    try:
        files = sorted(core.REPORT_DIR.glob("*/*.json"))
    except Exception as exc:
        files = []
        warnings.append(f"cannot scan report directory: {exc}")

    for path in files:
        raw = core.read_json(path)
        if not isinstance(raw, dict):
            warnings.append(f"skipped unreadable report: {path.parent.name}/{path.name}")
            continue
        routine = str(raw.get("routine") or path.parent.name)
        if args.routine_id is not None and routine != args.routine_id:
            continue

        raw_findings = raw.get("findings")
        findings = [f for f in raw_findings if isinstance(f, dict)] if isinstance(raw_findings, list) else []
        if len(findings) > MAX_FINDINGS:
            warnings.append(f"findings truncated to {MAX_FINDINGS} for {routine}/{path.name}")
            findings = findings[:MAX_FINDINGS]
        counts = _normalise_counts(raw.get("counts"), findings)

        try:
            mtime = path.stat().st_mtime
        except Exception:
            mtime = 0.0
        raw_saved_at = raw.get("saved_at")
        saved_at_ts: float | None = None
        saved_at: str
        if isinstance(raw_saved_at, str) and raw_saved_at.strip():
            saved_at = raw_saved_at
            try:
                saved_at_ts = _dt.datetime.fromisoformat(saved_at).timestamp()
            except Exception:
                saved_at_ts = None
        else:
            saved_at = _dt.datetime.fromtimestamp(mtime).astimezone().isoformat(timespec="seconds")
        ts = saved_at_ts if saved_at_ts is not None else mtime

        score = raw.get("score")
        if not _is_number(score):
            score = None
        raw_ok = raw.get("ok")
        ok = True if raw_ok is None else bool(raw_ok)
        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            name = routine
        summary = _summary(
            {"ok": ok, "data": raw.get("data"), "warnings": raw.get("warnings")}, counts
        )

        row = {
            "routine": routine,
            "id": path.stem,
            "name": name,
            "saved_at": saved_at,
            "ok": ok,
            "score": score,
            "counts": counts,
            "counts_summary": dict(counts),
            "summary": summary,
            "findings": findings,
            "path": str(path.resolve()),
        }
        entries.append((ts, path.name, row))

    entries.sort(key=lambda item: (item[0], item[1]), reverse=True)
    reports = [entry[2] for entry in entries[:max(0, args.limit)]]

    if reports:
        lines = [f"reports ({len(reports)}, newest first)", ""]
        for row in reports:
            state = "ok" if row["ok"] else "FAIL"
            score = f" score={row['score']}" if row["score"] is not None else ""
            lines.append(
                f"{row['saved_at']}  {row['routine']:<10} {state:<4}{score}  {row['summary']}"
            )
    else:
        lines = ["reports: none"]
    return core.result({"count": len(reports), "reports": reports},
                       warnings=warnings or None, text="\n".join(lines))
