"""`archctl security` (alias: opsec) — read-only OPSEC sweep with findings.

Checks: exposed listening sockets, firewall state, VPN/DNS, SSH posture
(config + ~/.ssh permissions, stat only), failed SSH logins, pending updates
(from the updates cache only — never runs checkupdates), foreign packages.

Finding ids are stable (see docs/cli.md). Root-only checks degrade to
info-level notes instead of fake warnings.
"""

from __future__ import annotations

import concurrent.futures
import glob
import grp
import ipaddress
import json
import os
import pwd
import re
import shlex
import stat
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from .. import core
from . import network as net
from . import packages as pkg_audit

# Ports whose exposure on a wildcard/public address is critical.
CRIT_PORTS = {22, 23, 445, 3389, 3306, 5432, 6379}
SEV_ORDER = {"crit": 0, "warn": 1, "info": 2, "ok": 3}
SEV_WEIGHT = {"crit": 25, "warn": 8, "info": 1, "ok": 0}


# ---------------------------------------------------------------- address helpers

def _is_wildcard(addr: str | None) -> bool:
    return (addr or "").strip() in ("", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0")


def _is_public_addr(addr: str | None) -> bool:
    try:
        ip = ipaddress.ip_address(str(addr or "").strip().strip("[]"))
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _is_private_dns(addr: str) -> bool:
    """Tunnel/private ranges: RFC1918, loopback, link-local, CGNAT 100.64/10, ULA."""
    try:
        ip = ipaddress.ip_address(addr.strip().strip("[]"))
    except ValueError:
        return True  # unparsable → do not claim a leak
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return True
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


# ---------------------------------------------------------------- firewall

def _is_active_unit(unit: str) -> tuple[bool | None, str]:
    """Return (active | None when unknown, state text) for a systemd unit."""
    if core.which("systemctl") is None:
        return None, "systemctl unavailable"
    r = core.run(["systemctl", "is-active", unit], timeout=3.0)
    out_lines = r.out.strip().splitlines()
    state = out_lines[0].strip() if out_lines else ""
    if not state:
        err_lines = r.err.strip().splitlines()
        state = err_lines[0].strip() if err_lines else ""
    text = f"{r.out} {r.err}".lower()
    if "not been booted with systemd" in text or "failed to connect to bus" in text:
        return None, "systemd not available"
    if r.rc == 0 and state == "active":
        return True, state
    if r.rc in (1, 2, 3, 4):
        return False, state or "inactive"
    return None, state or f"rc={r.rc}"


def _ufw_conf_enabled() -> bool | None:
    text = core.read_text("/etc/ufw/ufw.conf", "")
    if not text:
        return None
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^ENABLED\s*=\s*['\"]?(yes|no)['\"]?$", s, re.I)
        if m:
            return m.group(1).lower() == "yes"
    return None


def _firewall() -> tuple[dict, list[str]]:
    warnings: list[str] = []
    ufw_act, ufw_state = _is_active_unit("ufw")
    fd_act, fd_state = _is_active_unit("firewalld")
    ufw_conf = _ufw_conf_enabled()
    conf_txt = "ufw.conf ENABLED=" + ("yes" if ufw_conf else "no" if ufw_conf is False else "unknown")

    if ufw_act:
        return {"active": True, "backend": "ufw",
                "detail": f"ufw.service active; {conf_txt}"}, warnings
    if fd_act:
        return {"active": True, "backend": "firewalld",
                "detail": f"firewalld.service active; ufw.service {ufw_state}; {conf_txt}"}, warnings

    base = f"ufw: {ufw_state}; firewalld: {fd_state}; {conf_txt}"
    services_known = ufw_act is not None or fd_act is not None
    if core.which("nft") is None:
        if not services_known:
            return {"active": None, "backend": None,
                    "detail": f"firewall state unknown (systemctl unavailable, nft not installed); {base}"}, warnings
        return {"active": False, "backend": None,
                "detail": f"no active ufw/firewalld service ({base}); nft not installed"}, warnings

    r = core.run(["nft", "list", "ruleset"], timeout=3.0)
    err = f"{r.err} {r.out}".lower()
    if r.rc == 0:
        rules = [ln for ln in r.out.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if rules:
            return {"active": True, "backend": "nftables",
                    "detail": f"nftables ruleset loaded ({len(rules)} lines); ufw/firewalld services inactive"}, warnings
        if not services_known:
            return {"active": None, "backend": "nftables",
                    "detail": f"firewall state unknown (systemctl unavailable; nftables ruleset is empty); {base}"}, warnings
        return {"active": False, "backend": "nftables",
                "detail": f"nftables loaded but ruleset is empty; {base}"}, warnings

    if any(tok in err for tok in ("operation not permitted", "must be root", "permission denied",
                                  "cache initialization failed")):
        # Non-root cannot read nftables: report unknown as an info note, never a fake warn.
        return {"active": None, "backend": None,
                "detail": f"nftables state unknown without root (nft list ruleset: permission denied); {base}"}, warnings

    warnings.append(f"nft list ruleset failed: {r.err_short or ('rc=%d' % r.rc)}")
    if not services_known:
        return {"active": None, "backend": None,
                "detail": f"firewall state unknown (systemctl unavailable, nft ruleset unreadable); {base}"}, warnings
    return {"active": False, "backend": None,
            "detail": f"no active ufw/firewalld service ({base}); nft ruleset unreadable"}, warnings


def _no_firewall_fix() -> str:
    if core.which("ufw"):
        return "sudo ufw enable"
    if core.which("firewall-cmd"):
        return "sudo systemctl enable --now firewalld"
    return "sudo pacman -S ufw && sudo ufw enable"


# ---------------------------------------------------------------- SSH

def _parse_sshd_config() -> dict[str, str]:
    """Parse sshd_config + sshd_config.d/*.conf, last value wins. Match blocks ignored."""
    settings: dict[str, str] = {}
    paths = ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf"))
    for path in paths:
        if not (os.path.isfile(path) or os.path.islink(path)):
            continue
        text = core.read_text(path, "")
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.*)$", line)
            if not m:
                continue
            key = m.group(1).lower()
            if key == "match":
                break  # conditional block: not the global default
            settings[key] = m.group(2).strip()
    return settings


def _first_token(value: str | None) -> str:
    parts = (value or "").split()
    return parts[0].lower() if parts else ""


def _unit_active(unit: str) -> bool:
    if core.which("systemctl") is None:
        return False
    r = core.run(["systemctl", "is-active", unit], timeout=3.0)
    return r.rc == 0 and r.out.strip().splitlines()[:1] == ["active"]


def _ssh_perms() -> dict:
    """Stat-only inspection of ~/.ssh (never reads key contents)."""
    info: dict[str, Any] = {"perms_ok": None, "authorized_keys": None, "dir_mode": None, "bad": []}
    ssh_dir = core.HOME / ".ssh"
    try:
        st = os.stat(ssh_dir)
    except OSError:
        return info
    if not stat.S_ISDIR(st.st_mode):
        return info
    dir_mode = stat.S_IMODE(st.st_mode)
    info["dir_mode"] = f"{dir_mode:04o}"
    perms_ok = (dir_mode & 0o077) == 0
    bad: list[dict] = []
    if dir_mode & 0o077:
        bad.append({"path": "~/.ssh", "mode": f"{dir_mode:04o}", "expected": "0700"})

    try:
        with os.scandir(ssh_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        entries = []
    for ent in entries:
        name = ent.name
        if not name.startswith("id_") or name.endswith(".pub"):
            continue
        try:
            kst = ent.stat(follow_symlinks=True)
        except OSError:
            continue
        if not stat.S_ISREG(kst.st_mode):
            continue
        mode = stat.S_IMODE(kst.st_mode)
        if mode & 0o077:
            perms_ok = False
            bad.append({"path": f"~/.ssh/{name}", "mode": f"{mode:04o}", "expected": "0600"})
    info["perms_ok"] = perms_ok
    info["bad"] = bad

    ak = ssh_dir / "authorized_keys"
    try:
        if ak.is_file():
            count = 0
            for ln in core.read_text(ak).splitlines():
                s = ln.strip()
                if s and not s.startswith("#"):
                    count += 1
            info["authorized_keys"] = count
    except OSError:
        pass
    return info


def _ssh_posture() -> tuple[dict, list[dict], list[str]]:
    warnings: list[str] = []
    findings: list[dict] = []
    settings = _parse_sshd_config()

    active = any(_unit_active(u) for u in ("sshd", "ssh", "sshd.socket"))
    port = 22
    if "port" in settings:
        try:
            port = int(_first_token(settings.get("port")))
        except ValueError:
            port = 22

    pw_val = _first_token(settings.get("passwordauthentication"))
    # OpenSSH default is yes when the directive is unset.
    password_auth = False if pw_val == "no" else True
    rl_val = _first_token(settings.get("permitrootlogin"))
    root_login = rl_val == "yes"

    perms = _ssh_perms()
    ssh_data = {
        "active": active,
        "port": port,
        "password_auth": password_auth,
        "root_login": root_login,
        "authorized_keys": perms["authorized_keys"],
        "perms_ok": perms["perms_ok"],
    }

    if active and password_auth:
        findings.append(core.finding(
            "ssh.password_auth", "warn", "ssh",
            "SSH password authentication is not disabled",
            "sshd is active and PasswordAuthentication is not explicitly 'no' "
            "(directive unset means OpenSSH default: yes).",
            "sudoedit /etc/ssh/sshd_config",
            {"password_authentication": pw_val or "unset (default yes)"},
        ))

    if root_login:
        findings.append(core.finding(
            "ssh.root_login", "warn", "ssh",
            "SSH root login is explicitly enabled",
            "PermitRootLogin yes is set in /etc/ssh/sshd_config or sshd_config.d/*.conf.",
            "sudoedit /etc/ssh/sshd_config",
            {"permit_root_login": "yes"},
        ))

    if perms["perms_ok"] is False:
        parts = []
        fix_cmds = []
        for b in perms["bad"]:
            parts.append(f"{b['path']} is {b['mode']} (expected {b['expected']})")
            chmod = "700" if b["path"] == "~/.ssh" else "600"
            fix_cmds.append(f"chmod {chmod} {b['path']}")
        findings.append(core.finding(
            "ssh.perms", "crit", "ssh",
            "SSH directory or private key permissions are too open",
            "Group/other permission bits set: " + "; ".join(parts) + ".",
            " && ".join(fix_cmds),
            {"ssh_dir_mode": perms["dir_mode"], "bad": perms["bad"]},
        ))

    if perms["authorized_keys"]:
        findings.append(core.finding(
            "ssh.authorized_keys", "info", "ssh",
            f"{perms['authorized_keys']} authorized SSH key(s) in ~/.ssh/authorized_keys",
            f"~/.ssh/authorized_keys currently authorizes {perms['authorized_keys']} key(s). "
            "Review that every entry is still trusted.",
            "",
            {"count": perms["authorized_keys"]},
        ))

    return ssh_data, findings, warnings


# ---------------------------------------------------------------- failed logins

_FAILED_LOGIN_RE = re.compile(
    r"(?i)failed (?:password|publickey|keyboard-interactive)|invalid user|authentication failure"
)


def _failed_logins() -> tuple[dict, list[str]]:
    warnings: list[str] = []
    base = ["journalctl", "-b", "--no-pager", "-o", "short-iso"]
    r = core.run(base + ["_COMM=sshd"], timeout=4.0)
    if r.rc != 0:
        r2 = core.run(base + ["-u", "sshd"], timeout=4.0)
        if r2.rc == 0:
            r = r2
        else:
            msg = r2.err_short or r.err_short or f"rc={r2.rc}"
            warnings.append(f"failed-login check unavailable: {msg[:200]}")
            return {"count": 0, "recent": []}, warnings

    matches = []
    for ln in r.out.splitlines():
        s = ln.strip()
        if not s or s.startswith("-- "):  # "-- No entries --" / "-- Logs begin at ..."
            continue
        if _FAILED_LOGIN_RE.search(s):
            matches.append(s)
    recent = [core.redact(ln)[:200] for ln in matches[-5:]]
    return {"count": len(matches), "recent": recent}, warnings


# ---------------------------------------------------------------- updates / packages

def _updates_pending() -> tuple[int | None, list[str]]:
    """Pending official updates from the cached `updates` result only (no network probe)."""
    warnings: list[str] = []
    for key in ("updates", "updates_data"):
        data = core.cache_get(key, None)
        if isinstance(data, dict) and ("official" in data or "aur" in data):
            official = data.get("official")
            pending: int | None = None
            if isinstance(official, dict):
                val = official.get("count")
                if isinstance(val, (int, float)):
                    pending = int(val)
            elif isinstance(official, (int, float)):
                pending = int(official)
            if pending is None:
                warnings.append("updates cache has no official update count — run `archctl updates`")
                return None, warnings
            return pending, warnings
    warnings.append("updates cache empty — run `archctl updates` to enable pending-update findings")
    return None, warnings


def _pkg_foreign() -> tuple[int | None, list[str]]:
    warnings: list[str] = []
    if core.which("pacman") is None:
        warnings.append("pacman not available — foreign package count skipped")
        return None, warnings
    r = core.run(["pacman", "-Qm"], timeout=5.0)
    if r.rc != 0:
        warnings.append(f"pacman -Qm failed: {r.err_short or ('rc=%d' % r.rc)}")
        return None, warnings
    return len([ln for ln in r.out.splitlines() if ln.strip()]), warnings


# ---------------------------------------------------------------- exposure map

EXPOSURE_SCOPES = ["loopback", "lan", "wildcard", "public"]
EXPOSURE_CLASSES = ["critical", "service", "registered", "ephemeral"]


def _scope_of(addr: str | None) -> str:
    """Classify a bind address into loopback / lan / wildcard / public."""
    if net.is_loopback(addr or ""):
        return "loopback"
    if _is_wildcard(addr):
        return "wildcard"
    if _is_public_addr(addr):
        return "public"
    return "lan"


def _port_risk(port: int) -> str:
    """Port risk class used by the exposure matrix (deterministic, no IANA fetch)."""
    if port in CRIT_PORTS:
        return "critical"
    if port < 1024:
        return "service"
    if port < 32768:
        return "registered"
    return "ephemeral"


def _merge_listeners(entries: list[dict]) -> list[dict]:
    """Merge duplicate (proto, addr, port) listener rows.

    ss reports one row per file descriptor, so a single bound socket (mDNS,
    for example) can show up several times. Count it once; keep whichever row
    carries a process name.
    """
    merged: dict[tuple[str, str, int], dict] = {}
    for item in entries:
        key = (str(item.get("proto") or ""), str(item.get("addr") or ""), int(item.get("port") or 0))
        existing = merged.get(key)
        if existing is None:
            merged[key] = item
        elif not existing.get("process") and item.get("process"):
            existing["process"] = item["process"]
    return list(merged.values())


def _exposure(listening: list[dict], firewall: dict) -> dict:
    """Build the matrix-friendly exposure breakdown from already-collected listeners."""
    matrix = [[0 for _ in EXPOSURE_CLASSES] for _ in EXPOSURE_SCOPES]
    scope_counts = {s: 0 for s in EXPOSURE_SCOPES}
    class_counts = {c: 0 for c in EXPOSURE_CLASSES}
    critical_exposed = 0
    enriched: list[dict] = []
    for row in listening:
        item = dict(row)
        scope = item.get("scope") or _scope_of(str(item.get("addr") or ""))
        risk = item.get("risk") or _port_risk(int(item.get("port") or 0))
        critical = item.get("critical")
        if critical is None:
            critical = risk == "critical" and scope in ("wildcard", "public")
        critical = bool(critical)
        matrix[EXPOSURE_SCOPES.index(scope)][EXPOSURE_CLASSES.index(risk)] += 1
        scope_counts[scope] += 1
        class_counts[risk] += 1
        if critical:
            critical_exposed += 1
        enriched.append({
            "proto": item.get("proto"),
            "addr": item.get("addr"),
            "port": item.get("port"),
            "process": item.get("process"),
            "exposed": bool(item.get("exposed")),
            "scope": scope,
            "risk": risk,
            "critical": critical,
        })
    return {
        "scopes": list(EXPOSURE_SCOPES),
        "classes": list(EXPOSURE_CLASSES),
        "matrix": matrix,
        "counts": {
            **scope_counts,
            "total": len(listening),
            "exposed": sum(1 for l in listening if l.get("exposed")),
            "critical": critical_exposed,
        },
        "class_counts": class_counts,
        "listeners": enriched,
        "firewall": {
            "active": firewall.get("active"),
            "backend": firewall.get("backend"),
        },
    }


# ---------------------------------------------------------------- CVE audit (Arch Security Tracker)

def _iso_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _cve_unavailable(warnings: list[str], reason: str = "") -> dict:
    """Honest empty CVE block: no fabricated data."""
    if reason:
        warnings.append(reason)
    return {
        "available": False,
        "offline": True,
        "generated_at": _iso_now(),
        "note": "Arch Security Tracker covers official repository packages only; AUR/foreign packages are not covered.",
        "note_aur": "AUR/foreign packages are not covered by the Arch Security Tracker.",
        "feed": {
            "url": pkg_audit.AUDIT_FEED_URL,
            "source": "unavailable",
            "available": False,
            "cache_used": False,
            "stale": False,
            "fetched_at": None,
            "last_modified": None,
            "cache_age_s": None,
            "ttl_s": pkg_audit.AUDIT_TTL_S,
            "entries": 0,
        },
        "counts": {
            "checked": 0, "matched": 0, "vulnerable": 0, "vulnerable_issues": 0,
            "unfixed": 0, "unfixed_issues": 0, "tracker_entries": 0, "uncomparable": 0,
        },
        "vulnerable": [],
        "unfixed": [],
        "unfixed_total": 0,
        "links": {"tracker": "https://security.archlinux.org/"},
    }


def _cve_scan(
    warnings: list[str],
    *,
    feed: dict | None = None,
    installed_map: dict[str, str] | None = None,
    vercmp_fn=None,
) -> tuple[dict, list[dict]]:
    """Reuse the `packages audit` cache/match helpers (cache-only, no network).

    Returns (cve_block, findings). Tests inject `feed`, `installed_map` and
    `vercmp_fn` so no network or pacman invocation happens.
    """
    if feed is None:
        feed = pkg_audit._load_audit_feed(False, warnings, allow_network=False)
    if installed_map is None:
        installed_map = pkg_audit._installed_map()
    if not installed_map:
        warnings.append("cannot read installed packages (pacman -Q); CVE match skipped")

    entries = list(feed.get("issues") or [])
    vulnerable: list[dict] = []
    unfixed: list[dict] = []
    mentioned: set[str] = set()
    uncomparable = 0
    if feed.get("available") and installed_map and entries:
        try:
            vmap, umap, mentioned, _checked, uncomparable = pkg_audit._match_tracker(
                entries, installed_map, vercmp_fn=vercmp_fn
            )
            vulnerable = pkg_audit._format_findings(vmap)
            unfixed = pkg_audit._format_findings(umap)
        except Exception as exc:  # noqa: BLE001 - defensive: matcher must never crash the sweep
            warnings.append(f"CVE tracker match failed: {type(exc).__name__}: {exc}")
    if uncomparable:
        warnings.append(f"{uncomparable} tracker comparison(s) could not be evaluated (vercmp unavailable)")

    top_unfixed = unfixed[:12]
    feed_source = feed.get("source") or "unavailable"
    cve = {
        "available": bool(feed.get("available")),
        # Cache-only probe: "offline" means the tracker could not be consulted at all.
        "offline": feed_source == "unavailable",
        "generated_at": _iso_now(),
        "note": "Arch Security Tracker covers official repository packages only; AUR/foreign packages are not covered.",
        "note_aur": "AUR/foreign packages are not covered by the Arch Security Tracker.",
        "feed": {
            "url": pkg_audit.AUDIT_FEED_URL,
            "source": feed_source,
            "available": bool(feed.get("available")),
            "cache_used": feed_source in ("cache", "stale-cache"),
            "stale": feed_source == "stale-cache",
            "fetched_at": feed.get("fetched_at"),
            "last_modified": feed.get("last_modified"),
            "cache_age_s": feed.get("cache_age_s"),
            "ttl_s": pkg_audit.AUDIT_TTL_S,
            "entries": len(entries),
        },
        "counts": {
            "checked": len(installed_map),
            "matched": len(mentioned),
            "vulnerable": len(vulnerable),
            "vulnerable_issues": sum(len(p["issues"]) for p in vulnerable),
            "unfixed": len(unfixed),
            "unfixed_issues": sum(len(p["issues"]) for p in unfixed),
            "tracker_entries": len(entries),
            "uncomparable": uncomparable,
        },
        "vulnerable": vulnerable,
        "unfixed": top_unfixed,
        "unfixed_total": len(unfixed),
        "links": {"tracker": "https://security.archlinux.org/"},
    }
    return cve, _cve_findings(cve)


def _cve_findings(cve: dict) -> list[dict]:
    out: list[dict] = []
    if not cve.get("available"):
        return out
    for pkg in cve.get("vulnerable") or []:
        issues = pkg.get("issues") or []
        if not issues:
            continue
        name = str(pkg.get("package") or "")
        installed = str(pkg.get("installed") or "")
        best_rank = max((pkg_audit._severity_rank(i.get("severity")) for i in issues), default=0)
        # Consistent with the existing scheme: High/Critical -> crit; Medium/Low -> warn.
        # Unknown severities stay informational to avoid inflating the score.
        severity = "crit" if best_rank >= 3 else ("warn" if best_rank >= 1 else "info")
        top = issues[0]
        cve_ids = [c for c in (top.get("cve") or []) if c]
        top_label = f"{top.get('id')}" + (f" ({', '.join(cve_ids[:3])})" if cve_ids else "")
        more = f" and {len(issues) - 1} more tracker issue(s)" if len(issues) > 1 else ""
        detail = (
            f"Installed {name} {installed} is older than the fixed version for {top_label} "
            f"[{top.get('severity') or 'Unknown'}]; fixed in {top.get('fixed') or 'unknown'}{more}. "
            f"Tracker: {top.get('url') or pkg.get('url')}"
        )
        out.append(core.finding(
            "cve.vulnerable_package", severity, "cve",
            f"Vulnerable package: {name} {installed} ({len(issues)} issue(s))",
            detail,
            f"sudo pacman -Syu {shlex.quote(name)}",
            {
                "package": name,
                "installed": installed,
                "package_url": pkg.get("url"),
                "issues": [
                    {
                        "id": i.get("id"), "cve": i.get("cve") or [],
                        "severity": i.get("severity"), "fixed": i.get("fixed"),
                        "url": i.get("url"),
                    }
                    for i in issues
                ],
            },
        ))
    return out


# ---------------------------------------------------------------- MAC (SELinux / AppArmor)

def _selinux_state(enforce_file: str = "/sys/fs/selinux/enforce") -> dict:
    raw = ""

    if os.path.exists(enforce_file):
        raw = core.read_text(enforce_file, "").strip()
    if raw in ("0", "1"):
        enforcing = raw == "1"
        return {
            "available": True,
            "enforcing": enforcing,
            "mode": "enforcing" if enforcing else "permissive",
            "source": "sysfs",
            "detail": (
                "SELinux is enforcing." if enforcing
                else "SELinux is present but permissive (logs only, no enforcement)."
            ),
        }
    if core.which("getenforce"):
        r = core.run(["getenforce"], timeout=2.0)
        token = (r.out or "").strip().lower()
        if r.ok and token in ("enforcing", "permissive", "disabled"):
            return {
                "available": token != "disabled",
                "enforcing": token == "enforcing",
                "mode": token,
                "source": "getenforce",
                "detail": f"getenforce reports: {token}.",
            }
    return {
        "available": False,
        "enforcing": None,
        "mode": "unavailable",
        "source": "none",
        "detail": "SELinux not detected: /sys/fs/selinux/enforce absent and getenforce unavailable.",
    }


def _apparmor_state(
    enabled_file: str = "/sys/module/apparmor/parameters/enabled",
    profiles_dir: str = "/sys/kernel/security/apparmor/policy/profiles",
) -> tuple[dict, list[str]]:
    warnings: list[str] = []
    raw = core.read_text(enabled_file, "").strip().upper()
    if not raw:
        return {
            "available": False,
            "enabled": None,
            "enforcing": None,
            "complain": None,
            "profiles": None,
            "source": "none",
            "detail": "AppArmor kernel module not loaded (enabled parameter absent).",
        }, warnings
    if raw not in ("Y", "N"):
        return {
            "available": False,
            "enabled": None,
            "enforcing": None,
            "complain": None,
            "profiles": None,
            "source": "sysfs",
            "detail": f"AppArmor enabled parameter has unexpected value ({raw!r}).",
        }, warnings
    enabled = raw == "Y"
    state = {
        "available": True,
        "enabled": enabled,
        "enforcing": None,
        "complain": None,
        "profiles": None,
        "source": "sysfs",
        "detail": "AppArmor module loaded and enabled." if enabled else "AppArmor module loaded but disabled (N).",
    }
    if not enabled:
        return state, warnings

    # Prefer aa-status --json (needs root for full visibility; failure is normal).
    if core.which("aa-status"):
        r = core.run(["aa-status", "--json"], timeout=2.0)
        if r.ok and r.out.strip():
            try:
                doc = json.loads(r.out)
                prof = doc.get("profiles") if isinstance(doc, dict) else None
                if isinstance(prof, dict):
                    def _int(name: str) -> int | None:
                        val = prof.get(name)
                        try:
                            return int(val)
                        except (TypeError, ValueError):
                            return None
                    enforce = _int("enforce")
                    complain = _int("complain")
                    total = _int("total")
                    kill = _int("kill") or 0
                    if total is None:
                        total = sum(v for v in (enforce, complain) if isinstance(v, int)) + kill
                    state.update({
                        "enforcing": enforce, "complain": complain,
                        "profiles": total, "source": "aa-status",
                        "detail": f"AppArmor enabled; {enforce or 0} enforcing / {complain or 0} complain profile(s) (aa-status).",
                    })
                    return state, warnings
            except (ValueError, TypeError):
                pass

    # Fallback: enumerate apparmorfs profile entries if readable.
    entries: list[str] = []
    try:
        if os.path.isdir(profiles_dir):
            entries = sorted(n for n in os.listdir(profiles_dir) if not n.startswith("."))
    except OSError:
        entries = []
    if entries:
        enforce = 0
        complain = 0
        seen_mode = 0
        for entry in entries:
            mode_txt = core.read_text(os.path.join(profiles_dir, entry, "mode"), "").strip().lower()
            if mode_txt == "enforce" or mode_txt == "enforcing":
                enforce += 1
                seen_mode += 1
            elif mode_txt == "complain":
                complain += 1
                seen_mode += 1
        state.update({
            "profiles": len(entries),
            "enforcing": enforce if seen_mode else None,
            "complain": complain if seen_mode else None,
            "source": "sysfs",
            "detail": (
                f"AppArmor enabled; {len(entries)} profile(s) visible, {enforce} enforcing / {complain} complain."
                if seen_mode else
                f"AppArmor enabled; {len(entries)} profile(s) listed but modes unreadable (root required)."
            ),
        })
        return state, warnings

    # Enabled but no visibility into policy.
    warnings.append("AppArmor is enabled but profile counts are unreadable without root")
    state.update({
        "source": "sysfs",
        "detail": "AppArmor enabled; profile policy unreadable (securityfs not mounted or root required).",
    })
    return state, warnings


def _mac() -> tuple[dict, list[dict], list[str]]:
    warnings: list[str] = []
    selinux = _selinux_state()
    apparmor, w = _apparmor_state()
    warnings += w
    active_sel = bool(selinux.get("available")) and selinux.get("mode") == "enforcing"
    active_aa = bool(apparmor.get("available")) and apparmor.get("enabled") is True and (apparmor.get("enforcing") or 0) > 0
    data = {
        "selinux": selinux,
        "apparmor": apparmor,
        "active": bool(active_sel or active_aa),
        "note": "LSM probes are read-only sysfs/aa-status checks; Arch does not enable SELinux or AppArmor by default.",
    }
    if active_sel or active_aa:
        bits = []
        if active_sel:
            bits.append("SELinux is enforcing")
        if active_aa:
            bits.append(f"AppArmor is enforcing {apparmor.get('enforcing')} profile(s)")
        findings = [core.finding(
            "mac.lsm", "ok", "mac",
            "Mandatory access control is active",
            "; ".join(bits) + ".",
            "",
            {
                "selinux": selinux.get("mode"),
                "apparmor_enabled": apparmor.get("enabled"),
                "apparmor_enforcing": apparmor.get("enforcing"),
            },
        )]
    elif apparmor.get("available") and apparmor.get("enabled") is True:
        findings = [core.finding(
            "mac.lsm", "info", "mac",
            "AppArmor is enabled without enforcing profiles",
            "AppArmor module is enabled, but no profile is in enforce mode; confinement is not active.",
            "",
            {"selinux": selinux.get("mode"), "apparmor_enabled": True,
             "apparmor_enforcing": apparmor.get("enforcing"),
             "apparmor_complain": apparmor.get("complain")},
        )]
    else:
        findings = [core.finding(
            "mac.lsm", "info", "mac",
            "No SELinux or AppArmor enforcement detected",
            "Neither SELinux nor AppArmor is enforcing on this system. This is the Arch Linux default; "
            "mandatory access control is an optional hardening layer, not a misconfiguration by itself.",
            "",
            {"selinux": selinux.get("mode"), "apparmor_enabled": apparmor.get("enabled"),
             "apparmor_available": apparmor.get("available")},
        )]
    return data, findings, warnings


# ---------------------------------------------------------------- sensitive paths / rc lint / env

_SECRET_NAME_RE = re.compile(
    r"(?:^|_)(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD|PASS|API|AUTH|CREDENTIALS?|PRIVATE)(?:_|$)",
    re.IGNORECASE,
)
_SECRET_SAFE_SUFFIX_RE = re.compile(
    r"(?:_FILE|_PATH|_DIR|_SOCK|_URL|_HOST|_USER|_NAME|_TIMEOUT|_TTL|_LEN|_LENGTH)$", re.IGNORECASE
)
_RC_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_RC_STATIC_PREFIXES = ("$", "`", "(", "~")  # ~ isn't a secret usually; handled below
_RC_CURL_PIPE_RE = re.compile(r"\b(?:curl|wget)\b[^|#\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b")
_RC_EVAL_CURL_RE = re.compile(r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b")
_RC_PROC_CURL_RE = re.compile(r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b")
_RC_CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-\S+\s+)*0?777\b")
_RC_PATH_RE = re.compile(r"^\s*(?:export\s+)?PATH=(.+)$")
_RC_ENV_HIJACK_RE = re.compile(r"^\s*(?:export\s+)?(LD_PRELOAD|BASH_ENV)\s*=(.*)$")
_RC_ALIAS_SUDO_RE = re.compile(r"^\s*alias\s+sudo\s*=")


def _mode_str(mode: int) -> str:
    return f"{stat.S_IMODE(mode):04o}"


def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OSError):
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, OSError):
        return str(gid)


def _age_days(mtime: float, now: float | None = None) -> float:
    return round(max(0.0, ((now if now is not None else time.time()) - mtime) / 86400.0), 1)


def _eval_sensitive_path(
    path: Path,
    display: str,
    kind: str,
    expected: str,
    current_uid: int,
    *,
    expected_uid: int | None = None,
) -> dict:
    """Stat a single sensitive path (never reads contents) and evaluate its issues."""
    entry: dict[str, Any] = {
        "path": display,
        "kind": kind,
        "expected": expected,
        "exists": False,
        "mode": None,
        "uid": None,
        "gid": None,
        "user": None,
        "group": None,
        "owner_ok": None,
        "group_writable": False,
        "world_writable": False,
        "group_readable": False,
        "world_readable": False,
        "size": None,
        "mtime": None,
        "age_days": None,
        "issues": [],
    }
    try:
        st = os.stat(path)
    except OSError:
        return entry
    mode = stat.S_IMODE(st.st_mode)
    uid = st.st_uid
    gid = st.st_gid
    world_w = bool(mode & 0o002)
    group_w = bool(mode & 0o020)
    world_r = bool(mode & 0o004)
    group_r = bool(mode & 0o040)
    want_uid = current_uid if expected_uid is None else expected_uid
    owner_ok = uid == want_uid
    entry.update({
        "exists": True,
        "mode": _mode_str(st.st_mode),
        "uid": uid,
        "gid": gid,
        "user": _user_name(uid),
        "group": _group_name(gid),
        "owner_ok": owner_ok,
        "group_writable": group_w,
        "world_writable": world_w,
        "group_readable": group_r,
        "world_readable": world_r,
        "size": st.st_size,
        "mtime": datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds"),
        "age_days": _age_days(st.st_mtime),
        "is_dir": stat.S_ISDIR(st.st_mode),
    })
    issues: list[dict] = []

    def add(code: str, severity: str, text: str, fix: str) -> None:
        issues.append({"code": code, "severity": severity, "text": text, "fix": fix})

    mode_txt = entry["mode"]
    if kind in ("ssh_dir", "gpg_dir"):
        if mode & 0o022:
            sev = "crit" if world_w else "warn"
            add("perms", sev, f"directory is group/world writable (mode {mode_txt}, expected {expected})",
                f"chmod 700 {display}")
        elif mode & 0o077:
            add("perms", "warn", f"directory is accessible by group/others (mode {mode_txt}, expected {expected})",
                f"chmod 700 {display}")
    elif kind in ("private_key", "secret"):
        if mode & 0o022:
            sev = "crit" if world_w else "warn"
            add("perms", sev, f"group/world writable (mode {mode_txt}, expected {expected})",
                f"chmod 600 {display}")
        elif mode & 0o044:
            add("readable", "warn", f"group/world readable (mode {mode_txt}, expected {expected})",
                f"chmod 600 {display}")
    elif kind in ("ssh_perm", "rc"):
        if world_w:
            add("perms", "crit", f"world writable (mode {mode_txt}, expected {expected})",
                f"chmod go-w {display}")
        elif group_w:
            add("perms", "warn", f"group writable (mode {mode_txt}, expected {expected})",
                f"chmod go-w {display}")
    elif kind == "shadow":
        world_any = bool(mode & 0o007)
        readable_by_me = False
        if current_uid != 0:
            try:
                readable_by_me = os.access(path, os.R_OK)
            except OSError:
                readable_by_me = False
        if world_any:
            add("shadow", "crit", f"/etc/shadow is world-accessible (mode {mode_txt})",
                "sudo chown root:root /etc/shadow && sudo chmod 0600 /etc/shadow")
        elif readable_by_me:
            add("shadow", "crit", f"/etc/shadow is readable by the current user (uid {current_uid})",
                "sudo chown root:root /etc/shadow && sudo chmod 0600 /etc/shadow")
    elif kind == "sudoers":
        if mode & 0o022:
            sev = "crit" if world_w else "warn"
            add("perms", sev, f"/etc/sudoers is group/world writable (mode {mode_txt}, expected {expected})",
                "sudo chown root:root /etc/sudoers && sudo chmod 0440 /etc/sudoers")
        if uid != 0:
            add("owner", "crit", f"/etc/sudoers is owned by {entry['user']} (uid {uid}), expected root",
                "sudo chown root:root /etc/sudoers && sudo chmod 0440 /etc/sudoers")
        elif mode & 0o004:
            add("readable", "warn", f"/etc/sudoers is world readable (mode {mode_txt})",
                "sudo chmod 0440 /etc/sudoers")

    # Ownership checks for user-owned paths (system paths were handled above).
    if kind not in ("shadow", "sudoers") and expected_uid is None and not owner_ok:
        add("owner", "warn", f"owned by {entry['user']} (uid {uid}), expected current user uid {current_uid}",
            f"sudo chown {current_uid}:{current_uid} {display}")

    entry["issues"] = issues
    return entry


def _sensitive_specs(home: Path, include_system: bool) -> list[tuple[Path, str, str, str, int | None]]:
    """Fixed list of user-sensitive paths: (path, display, kind, expected, expected_uid)."""
    home_txt = str(home)
    specs: list[tuple[Path, str, str, str, int | None]] = [
        (home / ".ssh", "~/.ssh", "ssh_dir", "0700", None),
        (home / ".ssh" / "config", "~/.ssh/config", "ssh_perm", "not group/world writable", None),
        (home / ".ssh" / "authorized_keys", "~/.ssh/authorized_keys", "ssh_perm", "not group/world writable", None),
        (home / ".ssh" / "known_hosts", "~/.ssh/known_hosts", "ssh_perm", "not group/world writable", None),
    ]
    if os.path.isdir(home / ".ssh"):
        for name in sorted(os.listdir(home / ".ssh")):
            if name.startswith("id_") and not name.endswith(".pub"):
                p = home / ".ssh" / name
                if os.path.isfile(p):
                    specs.append((p, f"~/.ssh/{name}", "private_key", "0600", None))
    specs += [
        (home / ".gnupg", "~/.gnupg", "gpg_dir", "0700", None),
        (home / ".netrc", "~/.netrc", "secret", "0600", None),
        (home / ".git-credentials", "~/.git-credentials", "secret", "0600", None),
        (home / ".npmrc", "~/.npmrc", "secret", "0600", None),
        (home / ".pgpass", "~/.pgpass", "secret", "0600", None),
        (home / ".aws" / "credentials", "~/.aws/credentials", "secret", "0600", None),
        (home / ".docker" / "config.json", "~/.docker/config.json", "secret", "0600", None),
        (home / ".kube" / "config", "~/.kube/config", "secret", "0600", None),
        (home / ".config" / "gh" / "hosts.yml", "~/.config/gh/hosts.yml", "secret", "0600", None),
        (home / ".bashrc", "~/.bashrc", "rc", "not group/world writable", None),
        (home / ".zshrc", "~/.zshrc", "rc", "not group/world writable", None),
        (home / ".zshenv", "~/.zshenv", "rc", "not group/world writable", None),
        (home / ".zprofile", "~/.zprofile", "rc", "not group/world writable", None),
        (home / ".profile", "~/.profile", "rc", "not group/world writable", None),
    ]
    if include_system:
        specs.append((Path("/etc/shadow"), "/etc/shadow", "shadow", "root-only (0600 root:root)", 0))
        specs.append((Path("/etc/sudoers"), "/etc/sudoers", "sudoers", "0440 root:root", 0))
    del home_txt
    return specs


def _sensitive_audit(
    home: Path | None = None,
    include_system: bool = True,
    include_env: bool = True,
) -> tuple[dict, list[str]]:
    warnings: list[str] = []
    home = home or core.HOME
    current_uid = os.getuid()
    entries: list[dict] = []
    for path, display, kind, expected, expected_uid in _sensitive_specs(home, include_system):
        entry = _eval_sensitive_path(
            path, display, kind, expected, current_uid, expected_uid=expected_uid
        )
        if display == "~/.ssh" or display.startswith("~/.ssh/id_"):
            entry["covered_by"] = "ssh.perms"
        entries.append(entry)

    rc = _rc_lint(home)
    path_env, env_warnings = _path_env_audit() if include_env else (
        {"note": "PATH audit skipped", "entries": [], "issues": [], "risky_vars": [], "risky_issues": []},
        [],
    )
    warnings += env_warnings
    warnings += rc.get("warnings") or []

    present = [e for e in entries if e["exists"]]
    path_issues = sum(len(e["issues"]) for e in present)
    data = {
        "note": (
            "Stat-only inspection: file contents are never read. Shell rc files are linted "
            "statically by archctl and secret values are redacted to ***."
        ),
        "checked": len(present),
        "listed": len(entries),
        "paths": entries,
        "rc_lint": rc,
        "path_env": path_env,
        "counts": {
            "listed": len(entries),
            "present": len(present),
            "paths_with_issues": sum(1 for e in present if e["issues"]),
            "path_issues": path_issues,
            "rc_issues": len(rc.get("issues") or []),
            "path_env_issues": len(path_env.get("issues") or []),
            "risky_vars": len([v for v in path_env.get("risky_vars") or [] if v.get("present")]),
        },
    }
    return data, warnings


def _rc_lint_file(display: str, text: str, home: Path, current_uid: int) -> list[dict]:
    """Static, deterministic shell-rc lint. Secret values are never returned."""
    issues: list[dict] = []

    def add(rule: str, line_no: int, severity: str, snippet: str, detail: str) -> None:
        issues.append({
            "path": display,
            "line": line_no,
            "rule": rule,
            "severity": severity,
            # Defense in depth: every snippet goes through core.redact + hard truncation.
            "snippet": core.redact(str(snippet))[:160],
            "detail": detail,
            "fix": f"$EDITOR {display}",
        })

    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Hardcoded secret assignments: only NAME=literal, never $VAR/$(...)/backticks.
        m = _RC_ASSIGN_RE.match(line)
        if m:
            name, raw_val = m.group(1), m.group(2).strip()
            exported = bool(re.match(r"^\s*export\s+", line))
            if (
                _SECRET_NAME_RE.search(name)
                and not _SECRET_SAFE_SUFFIX_RE.search(name)
            ):
                val = raw_val
                if len(val) >= 2 and val[0] in ("'", '"') and val[-1] == val[0]:
                    val = val[1:-1]
                dynamic = (
                    not val
                    or val.startswith("$")
                    or val.startswith("`")
                    or val.startswith("(")
                    or "$(" in val
                    or "`" in val
                    or re.search(r"\$\{?[A-Za-z_]", val)
                )
                # paths/numbers are still literals; a secret-looking name with a literal is flagged
                if not dynamic:
                    snippet = f"{'export ' if exported else ''}{name}=***"
                    add(
                        "rc.secret", idx, "crit", snippet,
                        f"Hardcoded credential assignment for {name}; value redacted. "
                        "Move it to a secret manager or an untracked file outside the rc.",
                    )

        # Remote content piped/executed by the shell.
        if _RC_CURL_PIPE_RE.search(line):
            add("rc.remote_exec", idx, "warn", stripped,
                "Pipes remote content directly into a shell; a compromised endpoint executes arbitrary code.")
        elif _RC_EVAL_CURL_RE.search(line) or _RC_PROC_CURL_RE.search(line):
            add("rc.remote_exec", idx, "warn", stripped,
                "Evaluates remote content in the shell; a compromised endpoint executes arbitrary code.")

        if _RC_CHMOD_777_RE.search(line):
            add("rc.chmod777", idx, "warn", stripped,
                "chmod 777 makes files/directories world-writable.")
        if _RC_ALIAS_SUDO_RE.search(line):
            add("rc.sudo_alias", idx, "warn", stripped,
                "Shadowing `sudo` with an alias can silently change privilege-escalation behaviour.")

        m_env = _RC_ENV_HIJACK_RE.match(line)
        if m_env:
            name, val = m_env.group(1), m_env.group(2).strip()
            if val and not val.startswith("$"):
                add("rc.env_hijack", idx, "warn", stripped,
                    f"{name} is set in the rc: injects code/libraries into every spawned shell or process.")

        m_path = _RC_PATH_RE.match(line)
        if m_path:
            raw = m_path.group(1).strip()
            if len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
                raw = raw[1:-1]
            for seg in raw.split(":"):
                seg = seg.strip().strip("'\"")
                if not seg or "$" in seg or seg == "~":
                    continue
                if seg.startswith("~/"):
                    p = home / seg[2:]
                elif seg.startswith("/"):
                    p = Path(seg)
                else:
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if not stat.S_ISDIR(st.st_mode):
                    continue
                mode = stat.S_IMODE(st.st_mode)
                uid = st.st_uid
                if mode & 0o022:
                    add("rc.path_writable", idx, "warn", stripped,
                        f"PATH entry {seg} is group/world writable (mode {_mode_str(st.st_mode)}); "
                        "an attacker could drop binaries there.")
                elif uid not in (0, current_uid):
                    add("rc.path_writable", idx, "warn", stripped,
                        f"PATH entry {seg} is owned by {_user_name(uid)} (uid {uid}).")
    return issues


def _rc_lint(home: Path) -> dict:
    warnings: list[str] = []
    files: list[dict] = []
    issues: list[dict] = []
    current_uid = os.getuid()
    names = [".bashrc", ".zshrc", ".zshenv", ".zprofile", ".profile"]
    checked = 0
    for name in names:
        path = home / name
        if not os.path.isfile(path):
            continue
        display = f"~/{name}"
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(512_000)
        except OSError as exc:
            warnings.append(f"cannot read {display} for rc lint: {exc.strerror or exc}")
            continue
        checked += 1
        files.append({"path": display, "lines": len(text.splitlines()), "truncated": len(text) >= 512_000})
        issues += _rc_lint_file(display, text, home, current_uid)
    issues.sort(key=lambda i: (i["severity"] != "crit", i["path"], i["line"], i["rule"]))
    return {
        "files_checked": checked,
        "files": files,
        "issues": issues,
        "counts": {
            "crit": sum(1 for i in issues if i["severity"] == "crit"),
            "warn": sum(1 for i in issues if i["severity"] == "warn"),
        },
        "warnings": warnings,
    }


RISKY_ENV_VARS: list[tuple[str, str, str]] = [
    ("LD_PRELOAD", "warn", "preloads a shared library into every newly spawned process"),
    ("LD_LIBRARY_PATH", "info", "overrides the dynamic loader library search path"),
    ("BASH_ENV", "warn", "points bash to a startup file for non-interactive shells"),
    ("ENV", "warn", "startup file for POSIX shells"),
    ("ZDOTDIR", "warn", "changes where zsh loads its startup files"),
]


_SHELL_PROBE_MARK = "ARCHC2_SHELL_ENV"
_SHELL_PROBE_TTL_S = 120
_SHELL_PROBE_TIMEOUT_S = 4


def _probe_login_shell() -> dict[str, str] | None:
    """PATH and risky-var presence as the user's interactive login shell has them.

    The deck's server runs under a systemd user unit, whose PATH is systemd's
    default (`/usr/local/bin:/usr/bin`) — not the PATH the user's shell
    actually searches. Ask the login shell instead: print marker lines, keep
    PATH and ZDOTDIR verbatim (ZDOTDIR needs its value for the inside-home
    check) and a plain presence flag for every other variable. Cached briefly
    because `/api/security` re-runs this command on every refresh. Returns None
    when the shell cannot be probed.
    """
    cached = core.cache_get("shell_env", _SHELL_PROBE_TTL_S)
    if cached is not None:
        return cached if isinstance(cached, dict) else None
    shell = os.environ.get("SHELL") or ""
    if not shell:
        try:
            shell = pwd.getpwuid(os.getuid()).pw_shell
        except KeyError:
            shell = ""
    result: dict[str, str] | None = None
    if shell and os.path.isfile(shell):
        names = [name for name, _sev, _detail in RISKY_ENV_VARS]
        lines = [f'printf "%s\\n" "{_SHELL_PROBE_MARK}"', 'printf "PATH=%s\\n" "$PATH"']
        lines += [f'printf "{name}=%s\\n" "${{{name}:-}}"' for name in names]
        env = dict(os.environ)
        env.setdefault("TERM", "dumb")
        env["NO_COLOR"] = "1"
        try:
            proc = subprocess.run(
                [shell, "-ilc", "; ".join(lines)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=str(core.HOME),
                env=env,
                text=True,
                timeout=_SHELL_PROBE_TIMEOUT_S,
            )
            out = proc.stdout or ""
            if _SHELL_PROBE_MARK in out:
                seen: dict[str, str] = {}
                for line in out.split(_SHELL_PROBE_MARK, 1)[1].splitlines():
                    key, sep, value = line.partition("=")
                    if sep and (key == "PATH" or key in names):
                        seen[key] = value
                if seen.get("PATH"):
                    result = {"PATH": seen["PATH"]}
                    for name in names:
                        value = seen.get(name, "")
                        if not value:
                            continue
                        result[name] = value if name == "ZDOTDIR" else "1"
        except (OSError, subprocess.SubprocessError):
            result = None
    core.cache_put("shell_env", result if result is not None else False)
    return result


def _path_env_audit(environ: dict[str, str] | None = None, home: Path | None = None) -> tuple[dict, list[str]]:
    source = "process"
    if environ is None:
        probed = _probe_login_shell()
        if probed is not None:
            environ = probed
            source = "shell"
    env: dict[str, str] = dict(os.environ if environ is None else environ)
    home = home or core.HOME
    current_uid = os.getuid()
    entries: list[dict] = []
    issues: list[dict] = []
    seen: set[str] = set()
    for raw in str(env.get("PATH") or "").split(":"):
        if not raw or raw in seen:
            continue
        seen.add(raw)
        path = Path(raw)
        item: dict[str, Any] = {
            "path": raw,
            "exists": False,
            "is_dir": False,
            "mode": None,
            "uid": None,
            "user": None,
            "writable": False,
            "foreign_owner": False,
            "issues": [],
        }
        try:
            st = os.stat(path)
        except OSError:
            entries.append(item)
            continue
        mode = stat.S_IMODE(st.st_mode)
        uid = st.st_uid
        writable = bool(mode & 0o022)
        foreign = uid not in (0, current_uid)
        item.update({
            "exists": True,
            "is_dir": stat.S_ISDIR(st.st_mode),
            "mode": _mode_str(st.st_mode),
            "uid": uid,
            "user": _user_name(uid),
            "writable": writable,
            "foreign_owner": foreign,
        })
        if writable:
            text = f"group/world writable PATH entry {raw} (mode {item['mode']})"
            item["issues"].append(text)
            issues.append({"path": raw, "severity": "warn", "code": "writable", "issue": text,
                           "fix": f"chmod go-w {raw}"})
        if foreign:
            text = f"PATH entry {raw} owned by {item['user']} (uid {uid})"
            item["issues"].append(text)
            issues.append({"path": raw, "severity": "warn", "code": "foreign_owner", "issue": text,
                           "fix": f"sudo chown root:root {raw}"})
        entries.append(item)

    risky: list[dict] = []
    risky_issues: list[dict] = []
    home_str = os.path.normpath(str(home))
    for name, base_sev, detail in RISKY_ENV_VARS:
        val = str(env.get(name) or "")
        present = bool(val)
        sev = base_sev
        var_detail = detail if present else "not set"
        if present and name == "ZDOTDIR":
            expanded = os.path.normpath(os.path.expanduser(val))
            inside = expanded == home_str or expanded.startswith(home_str + os.sep)
            if inside:
                sev = "info"
                var_detail = "ZDOTDIR is set inside the home directory"
            else:
                sev = "warn"
                var_detail = "ZDOTDIR is set outside the home directory"
        risky.append({
            "name": name,
            "present": present,
            "severity": sev if present else "ok",
            "detail": var_detail,
        })
        if present:
            risky_issues.append({"name": name, "severity": sev, "detail": var_detail})

    data = {
        "note": (
            "PATH and environment are read from your interactive login shell "
            "(the archctl/server process under systemd only has its minimal PATH); values are never rendered."
            if source == "shell"
            else "PATH and environment are read from the archctl/server process, not from an interactive shell; values are never rendered."
        ),
        "entries": entries,
        "issues": issues,
        "risky_vars": risky,
        "risky_issues": risky_issues,
    }
    return data, []


def _sensitive_findings(sens: dict) -> list[dict]:
    out: list[dict] = []
    perm_items: list[dict] = []
    owner_items: list[dict] = []
    for entry in sens.get("paths") or []:
        if not entry.get("exists"):
            continue
        covered = entry.get("covered_by") == "ssh.perms"
        for iss in entry.get("issues") or []:
            if covered and iss.get("code") != "owner":
                continue  # already reported by the existing ssh.perms finding
            item = {
                "path": entry["path"], "mode": entry.get("mode"),
                "issue": iss["text"], "severity": iss["severity"],
                "fix": iss.get("fix") or "",
            }
            if iss.get("code") == "owner":
                owner_items.append(item)
            else:
                perm_items.append(item)
    if perm_items:
        sev = "crit" if any(i["severity"] == "crit" for i in perm_items) else "warn"
        parts = [f"{i['path']}: {i['issue']}" for i in perm_items]
        out.append(core.finding(
            "sensitive.perms", sev, "sensitive",
            f"Sensitive file permissions need attention ({len(perm_items)} issue(s))",
            "; ".join(parts),
            perm_items[0]["fix"],
            {"issues": perm_items},
        ))
    if owner_items:
        parts = [f"{i['path']}: {i['issue']}" for i in owner_items]
        out.append(core.finding(
            "sensitive.owner", "warn", "sensitive",
            f"Sensitive file ownership is unexpected ({len(owner_items)} issue(s))",
            "; ".join(parts),
            owner_items[0]["fix"],
            {"issues": owner_items},
        ))

    rc_ids = {
        "rc.secret": ("sensitive.rc_secret", "crit", "Hardcoded secret in shell rc"),
        "rc.remote_exec": ("sensitive.rc_remote_exec", "warn", "Shell rc executes remote content"),
        "rc.chmod777": ("sensitive.rc_chmod777", "warn", "World-writable chmod in shell rc"),
        "rc.sudo_alias": ("sensitive.rc_sudo_alias", "warn", "Sudo alias in shell rc"),
        "rc.env_hijack": ("sensitive.rc_env", "warn", "Shell rc sets a loader/shell hijack variable"),
        "rc.path_writable": ("sensitive.rc_path", "warn", "Shell rc puts a writable directory in PATH"),
    }
    for iss in (sens.get("rc_lint") or {}).get("issues") or []:
        fid, default_sev, title = rc_ids.get(iss["rule"], ("sensitive.rc", "warn", "Shell rc lint issue"))
        sev = iss.get("severity") or default_sev
        loc = f"{iss['path']}:{iss['line']}"
        out.append(core.finding(
            fid, sev, "sensitive",
            f"{title}: {loc}",
            f"{loc}: {iss.get('detail') or ''} Snippet: {iss.get('snippet') or ''}",
            iss.get("fix") or "",
            {"path": iss["path"], "line": iss["line"], "rule": iss["rule"],
             "snippet": iss.get("snippet"), "snippet_redacted": True},
        ))

    env = sens.get("path_env") or {}
    env_items = env.get("issues") or []
    writable = [i for i in env_items if i.get("code") == "writable"]
    foreign = [i for i in env_items if i.get("code") == "foreign_owner"]
    if writable:
        parts = [i["issue"] for i in writable]
        out.append(core.finding(
            "env.path_writable", "warn", "sensitive",
            f"PATH contains group/world-writable directory ({len(writable)})",
            "; ".join(parts) + ". PATH is from the archctl/server process environment.",
            writable[0].get("fix") or "",
            {"entries": writable},
        ))
    if foreign:
        parts = [i["issue"] for i in foreign]
        out.append(core.finding(
            "env.path_foreign", "warn", "sensitive",
            f"PATH contains directory owned by another user ({len(foreign)})",
            "; ".join(parts) + ". PATH is from the archctl/server process environment.",
            foreign[0].get("fix") or "",
            {"entries": foreign},
        ))
    for ri in env.get("risky_issues") or []:
        out.append(core.finding(
            "env.risky_var", ri.get("severity") or "warn", "sensitive",
            f"Environment variable {ri.get('name')} is set",
            f"{ri.get('name')}: {ri.get('detail')}. Value is not shown (environment audit never prints values).",
            "",
            {"name": ri.get("name"), "detail": ri.get("detail")},
        ))
    return out


# ---------------------------------------------------------------- hardening checks

SYSCTL_SPECS: list[dict] = [
    {"key": "kernel.kptr_restrict", "op": "ge", "target": 1, "expected": ">= 1", "status": "warn",
     "why": "kernel pointers in /proc and dmesg leak layout addresses useful to exploit developers"},
    {"key": "kernel.dmesg_restrict", "op": "eq", "target": 1, "expected": "== 1", "status": "warn",
     "why": "unprivileged dmesg exposes kernel addresses and driver details"},
    {"key": "kernel.yama.ptrace_scope", "op": "ge", "target": 1, "expected": ">= 1", "status": "warn",
     "why": "ptrace_scope 0 lets any same-uid process read/inject memory into other processes"},
    {"key": "kernel.unprivileged_bpf_disabled", "op": "ge", "target": 1, "expected": ">= 1", "status": "warn",
     "why": "unprivileged eBPF is a large kernel attack surface (2 = disabled until reboot)"},
    {"key": "kernel.perf_event_paranoid", "op": "ge", "target": 2, "expected": ">= 2", "status": "warn",
     "why": "perf events can leak kernel memory and side channels to unprivileged users"},
    {"key": "kernel.randomize_va_space", "op": "eq", "target": 2, "expected": "== 2", "status": "warn",
     "why": "full ASLR mitigates memory-corruption exploits"},
    {"key": "fs.protected_hardlinks", "op": "eq", "target": 1, "expected": "== 1", "status": "warn",
     "why": "protects against hardlink-based privilege escalation"},
    {"key": "fs.protected_symlinks", "op": "eq", "target": 1, "expected": "== 1", "status": "warn",
     "why": "protects against symlink-following attacks in sticky directories"},
    {"key": "fs.protected_fifos", "op": "eq", "target": 1, "expected": "== 1", "status": "warn",
     "why": "prevents writing to FIFOs you do not own in sticky world-writable directories"},
    {"key": "fs.suid_dumpable", "op": "eq", "target": 0, "expected": "== 0", "status": "warn",
     "why": "core dumps of setuid binaries can leak privileged memory"},
    {"key": "dev.tty.ldisc_autoload", "op": "eq", "target": 0, "expected": "== 0", "status": "warn",
     "why": "autoloading tty line disciplines lets unprivileged users load kernel modules"},
    {"key": "net.core.bpf_jit_harden", "op": "ge", "target": 1, "expected": ">= 1", "status": "warn",
     "why": "hardens the eBPF JIT against spraying attacks (2 = harden for all callers)"},
    {"key": "kernel.kexec_load_disabled", "op": "eq", "target": 1, "expected": "== 1", "status": "warn",
     "why": "disables loading a new kernel at runtime (persistence / kexec attacks)"},
    {"key": "kernel.sysrq", "op": "in", "target": [0, 176], "expected": "0 or 176", "status": "warn",
     "why": "SysRq exposes debug/memory-dump and reboot functions; 0 disables, 176 allows only sync/remount-ro/SIGTERM"},
    {"key": "net.ipv4.ip_forward", "op": "eq", "target": 0, "expected": "== 0", "status": "warn",
     "why": "IP forwarding turns the host into a router; expected 1 when running Docker/libvirt/VPN gateways",
     "caveat": True},
    {"key": "kernel.core_pattern", "op": "no_pipe", "target": None, "expected": "not a pipe (|) handler", "status": "warn",
     "why": "a piped core handler is legitimate (systemd-coredump) but runs code on every crash; review it"},
    {"key": "kernel.unprivileged_userns_clone", "op": "note", "target": None, "expected": "note only", "status": "info",
     "why": "1 allows unprivileged user namespaces (needed by containers/browsers, also exploit surface); informational only"},
]


def _read_sysctl(key: str) -> str | None:
    path = "/proc/sys/" + key.replace(".", "/")
    if not os.path.exists(path):
        return None
    raw = core.read_text(path, "").strip()
    return raw if raw != "" else None


def _eval_sysctl_spec(spec: dict, raw: str | None) -> dict:
    key = spec["key"]
    op = spec["op"]
    target = spec.get("target")
    check = {
        "key": key,
        "value": None,
        "expected": spec["expected"],
        "status": "info",
        "detail": "",
        "fix": "",
    }
    if raw is None:
        check["detail"] = "sysctl not present on this kernel (may be unsupported/compiled out)"
        check["missing"] = True
        return check
    value = str(raw).strip()
    check["value"] = value[:120]

    if op == "note":
        check["detail"] = spec["why"] + f" (value: {value[:60]})"
        return check

    if op == "no_pipe":
        if value.startswith("|"):
            check["status"] = "warn"
            check["detail"] = spec["why"]
            check["fix"] = "sudo sysctl -w kernel.core_pattern=core"
        else:
            check["status"] = "ok"
            check["detail"] = "core_pattern is a plain path, not a piped handler"
        return check

    try:
        num = int(value)
    except (TypeError, ValueError):
        check["detail"] = f"non-numeric value {value[:60]!r}; cannot evaluate (expected {spec['expected']})"
        return check

    ok = False
    if op == "ge":
        ok = num >= int(target)
    elif op == "eq":
        ok = num == int(target)
    elif op == "in":
        ok = num in list(target or [])
    if ok:
        check["status"] = "ok"
        check["detail"] = "meets recommendation" + (f" ({spec['why']})" if spec.get("caveat") else "")
        return check
    check["status"] = spec["status"]
    check["detail"] = spec["why"]
    if op == "in":
        fix_val = 0
    else:
        fix_val = target
    if spec.get("caveat"):
        check["detail"] += " — verify this is intentional if you run containers or a VPN gateway"
    check["fix"] = f"sudo sysctl -w {key}={fix_val}"
    return check


def _sysctl_values(keys: list[str], reader=None) -> dict[str, str | None]:
    read = reader or _read_sysctl
    return {key: read(key) for key in keys}


def _sysctl_checks(values: dict[str, str | None]) -> list[dict]:
    return [_eval_sysctl_spec(spec, values.get(spec["key"])) for spec in SYSCTL_SPECS]


def _ld_so_preload_check() -> tuple[dict, dict]:
    path = "/etc/ld.so.preload"
    info = {"path": path, "exists": False, "entries": 0, "size": 0}
    if not os.path.exists(path):
        return {
            "key": "etc.ld_so_preload", "value": "absent", "expected": "absent or empty",
            "status": "ok", "detail": "/etc/ld.so.preload not present",
            "fix": "",
        }, info
    try:
        st = os.stat(path)
        info.update({"exists": True, "size": st.st_size})
    except OSError:
        pass
    raw = core.read_text(path, "")
    entries = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    info["entries"] = len(entries)
    if entries:
        return {
            "key": "etc.ld_so_preload", "value": f"present ({len(entries)} entr{'y' if len(entries) == 1 else 'ies'})",
            "expected": "absent or empty", "status": "crit",
            "detail": "ld.so.preload forces shared libraries into every dynamically linked process; "
                      "often used for persistence/tampering. Review it (contents not shown).",
            "fix": "sudoedit /etc/ld.so.preload",
        }, info
    return {
        "key": "etc.ld_so_preload", "value": "present (empty)", "expected": "absent or empty",
        "status": "ok", "detail": "/etc/ld.so.preload exists but has no active entries", "fix": "",
    }, info


def _mount_checks(mounts_text: str | None) -> list[dict]:
    """Evaluate /tmp and /var/tmp mount options from /proc/mounts text."""
    mounts: dict[str, dict] = {}
    for line in (mounts_text or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        mp = parts[1].replace("\\040", " ")
        mounts[mp] = {"source": parts[0], "fstype": parts[2], "options": parts[3]}
    checks: list[dict] = []
    for mp in ("/tmp", "/var/tmp"):
        key = f"mount.{mp}"
        entry = mounts.get(mp)
        if entry is None:
            checks.append({
                "key": key, "value": "not a separate mount", "expected": "noexec,nosuid,nodev",
                "status": "info", "detail": f"no dedicated mount entry for {mp} in /proc/mounts",
                "fix": "", "missing": [],
            })
            continue
        opts = [o for o in entry["options"].split(",") if o]
        missing = [o for o in ("noexec", "nosuid", "nodev") if o not in opts]
        check = {
            "key": key,
            "value": ",".join(opts)[:160],
            "expected": "noexec,nosuid,nodev",
            "status": "ok" if not missing else "warn",
            "detail": "noexec,nosuid,nodev present" if not missing else "missing: " + ", ".join(missing),
            "fix": "" if not missing else
                   f"sudo mount -o remount,{','.join(missing)} {mp}  # persist in /etc/fstab",
            "missing": missing,
            "mount": mp,
        }
        checks.append(check)
    return checks


def _profile_d_check() -> dict:
    base = Path("/etc/profile.d")
    check = {
        "key": "etc.profile_d", "value": "absent", "expected": "no group/world-writable entries",
        "status": "ok", "detail": "/etc/profile.d not present", "fix": "",
        "world_writable": [], "group_writable": [], "checked": 0,
    }
    if not base.is_dir():
        return check
    world: list[dict] = []
    group: list[dict] = []
    checked = 0
    try:
        entries = sorted(os.listdir(base))
    except OSError:
        entries = []
    for name in entries[:500]:
        p = base / name
        try:
            st = os.stat(p)  # follow symlinks: target perms matter
        except OSError:
            continue
        checked += 1
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o002:
            world.append({"path": str(p), "mode": _mode_str(st.st_mode)})
        elif mode & 0o020:
            group.append({"path": str(p), "mode": _mode_str(st.st_mode)})
    # Directory itself.
    try:
        dmode = stat.S_IMODE(os.stat(base).st_mode)
        if dmode & 0o002:
            world.insert(0, {"path": str(base), "mode": _mode_str(dmode)})
        elif dmode & 0o020:
            group.insert(0, {"path": str(base), "mode": _mode_str(dmode)})
    except OSError:
        pass
    check["checked"] = checked
    check["world_writable"] = world[:20]
    check["group_writable"] = group[:20]
    check["value"] = f"{len(world)} world-writable, {len(group)} group-writable of {checked} entries"
    if world:
        check["status"] = "crit"
        check["detail"] = "profile.d entries are world-writable; login shells source these files: " + \
                          ", ".join(i["path"] for i in world[:5])
        check["fix"] = f"sudo chmod go-w {world[0]['path']}"
    elif group:
        check["status"] = "warn"
        check["detail"] = "profile.d entries are group-writable: " + ", ".join(i["path"] for i in group[:5])
        check["fix"] = f"sudo chmod go-w {group[0]['path']}"
    else:
        check["detail"] = f"no group/world-writable entries among {checked} entries"
    return check


def _suid_inventory() -> tuple[dict, list[str]]:
    """Bounded SUID/SGID inventory (find with timeouts). Skip cleanly if it times out."""
    warnings: list[str] = []
    started = time.monotonic()
    commands = [
        ["find", "/usr/bin", "/usr/sbin", "-xdev",
         "-type", "f", "-perm", "/6000", "-printf", "%p %m\n"],
        ["find", "/usr/lib", "/opt", "-xdev", "-maxdepth", "3",
         "-type", "f", "-perm", "/6000", "-printf", "%p %m\n"],
    ]
    files: dict[str, int] = {}
    timed_out = False
    for argv in commands:
        r = core.run(argv, timeout=2.5)
        if r.rc == 124:
            timed_out = True
            break
        if r.rc != 0 and not r.out.strip():
            continue
        for line in r.out.splitlines():
            parts = line.strip().rsplit(" ", 1)
            if len(parts) != 2:
                continue
            try:
                mode = int(parts[1], 8)
            except ValueError:
                continue
            files[parts[0]] = mode
    elapsed_ms = int((time.monotonic() - started) * 1000)
    if timed_out or not os.path.isdir("/usr/bin"):
        warnings.append("SUID/SGID inventory skipped (find timed out or /usr/bin unavailable)")
        return {
            "available": False, "count": None, "suid": None, "sgid": None,
            "world_writable": [], "files": [], "truncated": False, "elapsed_ms": elapsed_ms,
            "note": "Bounded find timed out after 2.5s; no inventory claimed.",
        }, warnings
    items = [
        {"path": p, "mode": _mode_str(m)} for p, m in sorted(files.items())
    ]
    suid = [i for i in items if int(i["mode"], 8) & 0o4000]
    sgid = [i for i in items if int(i["mode"], 8) & 0o2000]
    ww = [i for i in items if int(i["mode"], 8) & 0o002 and int(i["mode"], 8) & 0o6000]
    return {
        "available": True,
        "count": len(items),
        "suid": len(suid),
        "sgid": len(sgid),
        "world_writable": ww,
        "files": items[:80],
        "truncated": len(items) > 80,
        "elapsed_ms": elapsed_ms,
        "note": "Scanned /usr/bin and /usr/sbin fully, plus /usr/lib and /opt to depth 3, with a 2.5s find timeout; deeper paths and other filesystems are not covered.",
    }, warnings


def _hardening() -> tuple[dict, list[dict], list[str]]:
    warnings: list[str] = []
    checks: list[dict] = _sysctl_checks(_sysctl_values([s["key"] for s in SYSCTL_SPECS]))
    ld_check, ld_info = _ld_so_preload_check()
    checks.append(ld_check)
    checks += _mount_checks(core.read_text("/proc/mounts", ""))
    profile_check = _profile_d_check()
    checks.append(profile_check)
    suid_data, w = _suid_inventory()
    warnings += w
    checks.append({
        "key": "suid.world_writable",
        "value": f"{len(suid_data['world_writable'])} world-writable of {suid_data.get('count') if suid_data.get('available') else 'n/a'} SUID/SGID",
        "expected": "none world-writable",
        "status": ("crit" if suid_data["world_writable"] else ("ok" if suid_data.get("available") else "info")),
        "detail": (
            "world-writable SUID/SGID files: " + ", ".join(i["path"] for i in suid_data["world_writable"][:5])
            if suid_data["world_writable"] else
            (suid_data.get("note") or "no world-writable SUID/SGID files found")
        ),
        "fix": (f"sudo chmod go-w {suid_data['world_writable'][0]['path']}"
                if suid_data["world_writable"] else ""),
    })
    counts = {"ok": 0, "warn": 0, "crit": 0, "info": 0}
    for c in checks:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    data = {
        "note": "Read-only probes: /proc/sys, /proc/mounts, /etc/ld.so.preload metadata, /etc/profile.d stat, bounded SUID find. No sysctl is modified.",
        "checks": checks,
        "counts": counts,
        "ld_so_preload": ld_info,
        "profile_d": {
            "checked": profile_check["checked"],
            "world_writable": profile_check["world_writable"],
            "group_writable": profile_check["group_writable"],
        },
        "suid": suid_data,
    }
    return data, _hardening_findings(data), warnings


def _hardening_findings(h: dict) -> list[dict]:
    out: list[dict] = []
    sysctl_keys = {s["key"] for s in SYSCTL_SPECS}
    bad_sysctls = [
        c for c in h.get("checks") or []
        if c["key"] in sysctl_keys and c["status"] in ("warn", "crit")
    ]
    if bad_sysctls:
        sev = "crit" if any(c["status"] == "crit" for c in bad_sysctls) else "warn"
        parts = [f"{c['key']}={c['value']} (expected {c['expected']})" for c in bad_sysctls]
        out.append(core.finding(
            "hardening.sysctl", sev, "hardening",
            f"{len(bad_sysctls)} kernel hardening setting(s) below recommendation",
            "; ".join(parts),
            bad_sysctls[0].get("fix") or "",
            {"checks": [
                {"key": c["key"], "value": c["value"], "expected": c["expected"],
                 "status": c["status"], "detail": c["detail"], "fix": c["fix"]}
                for c in bad_sysctls
            ]},
        ))
    ld = next((c for c in h.get("checks") or [] if c["key"] == "etc.ld_so_preload"), None)
    if ld and ld["status"] == "crit":
        out.append(core.finding(
            "hardening.ld_preload", "crit", "hardening",
            "/etc/ld.so.preload has active entries",
            str(ld.get("detail") or ""),
            str(ld.get("fix") or ""),
            {"value": ld.get("value"), "entries": (h.get("ld_so_preload") or {}).get("entries")},
        ))
    bad_mounts = [
        c for c in h.get("checks") or []
        if str(c.get("key", "")).startswith("mount.") and "noexec" in (c.get("missing") or [])
    ]
    if bad_mounts:
        out.append(core.finding(
            "hardening.mount_opts", "warn", "hardening",
            f"Temporary mount(s) allow executables: {', '.join(c.get('mount', '') for c in bad_mounts)}",
            "; ".join(f"{c.get('mount')}: missing {', '.join(c.get('missing') or [])}" for c in bad_mounts),
            bad_mounts[0].get("fix") or "",
            {"mounts": [
                {"mount": c.get("mount"), "options": c.get("value"), "missing": c.get("missing")}
                for c in bad_mounts
            ]},
        ))
    prof = next((c for c in h.get("checks") or [] if c["key"] == "etc.profile_d"), None)
    if prof and prof["status"] in ("warn", "crit"):
        out.append(core.finding(
            "hardening.profile_d", prof["status"], "hardening",
            "/etc/profile.d contains writable entries",
            str(prof.get("detail") or ""),
            str(prof.get("fix") or ""),
            {"value": prof.get("value"),
             "world_writable": prof.get("world_writable"),
             "group_writable": prof.get("group_writable")},
        ))
    suid = h.get("suid") or {}
    ww = suid.get("world_writable") or []
    if ww:
        out.append(core.finding(
            "hardening.suid_world_writable", "crit", "hardening",
            f"{len(ww)} world-writable SUID/SGID file(s) found",
            "World-writable privilege-escalation binary: " + ", ".join(i["path"] for i in ww[:5]),
            f"sudo chmod go-w {ww[0]['path']}",
            {"files": ww[:20]},
        ))
    return out


# ---------------------------------------------------------------- text renderer

def _security_text(d: dict) -> str:
    counts = d.get("counts") or {}
    lines = [f"OPSEC score {d.get('score')}/100 — crit {counts.get('crit', 0)} · "
             f"warn {counts.get('warn', 0)} · info {counts.get('info', 0)}"]
    findings = d.get("findings") or []
    if findings:
        for f in findings:
            fix = f"  → {f['fix']}" if f.get("fix") else ""
            lines.append(f"  [{f.get('severity')}] {f.get('id')}: {f.get('title')}{fix}")
    else:
        lines.append("  no findings")
    fw = d.get("firewall") or {}
    fw_state = {True: "active", False: "inactive", None: "unknown"}.get(fw.get("active"), "unknown")
    lines.append(f"Firewall: {fw_state}" + (f" ({fw.get('backend')})" if fw.get("backend") else ""))
    ssh = d.get("ssh") or {}
    lines.append(f"SSH: {'active' if ssh.get('active') else 'inactive'} on port {ssh.get('port')}, "
                 f"password_auth={ssh.get('password_auth')}, root_login={ssh.get('root_login')}, "
                 f"perms_ok={ssh.get('perms_ok')}")
    vpn = d.get("vpn") or {}
    lines.append(f"VPN: {'active via ' + str(vpn.get('iface')) if vpn.get('active') else 'inactive'}")
    listening = d.get("listening") or []
    exposed = sum(1 for l in listening if l.get("exposed"))
    lines.append(f"Listening sockets: {len(listening)} ({exposed} exposed)")
    fl = d.get("failed_logins") or {}
    lines.append(f"Failed SSH logins this boot: {fl.get('count', 0)}")
    pending = (d.get("updates") or {}).get("pending")
    lines.append(f"Pending official updates: {'unknown (no cache)' if pending is None else pending}")
    cve = d.get("cve") or {}
    if cve.get("available"):
        cc = cve.get("counts") or {}
        lines.append(f"CVE: {cc.get('checked', 0)} packages checked · {cc.get('vulnerable', 0)} vulnerable · "
                     f"{cc.get('unfixed', 0)} unfixed · feed {((cve.get('feed') or {}).get('source'))}")
    else:
        lines.append("CVE: unavailable (tracker cache missing or offline)")
    mac = d.get("mac") or {}
    sel = mac.get("selinux") or {}
    aa = mac.get("apparmor") or {}
    lines.append(f"MAC: SELinux={sel.get('mode', 'unknown')} · AppArmor=" +
                 (f"enabled ({aa.get('enforcing')} enforcing)" if aa.get("enabled") else
                  ("disabled" if aa.get("available") else "unavailable")))
    sens = d.get("sensitive") or {}
    sc = sens.get("counts") or {}
    lines.append(f"Sensitive paths: {sc.get('present', 0)}/{sc.get('listed', 0)} present · "
                 f"{sc.get('path_issues', 0)} path issue(s) · {sc.get('rc_issues', 0)} rc lint issue(s) · "
                 f"{sc.get('path_env_issues', 0)} PATH issue(s)")
    hard = d.get("hardening") or {}
    hc = hard.get("counts") or {}
    lines.append(f"Hardening: {hc.get('ok', 0)} ok · {hc.get('warn', 0)} warn · {hc.get('crit', 0)} crit · {hc.get('info', 0)} info")
    exp = d.get("exposure") or {}
    ec = exp.get("counts") or {}
    lines.append(f"Exposure map: loopback {ec.get('loopback', 0)} · lan {ec.get('lan', 0)} · "
                 f"wildcard {ec.get('wildcard', 0)} · public {ec.get('public', 0)}")
    return "\n".join(lines)


# ---------------------------------------------------------------- handler

@core.command("security", help="OPSEC sweep: exposed ports, firewall, SSH posture, VPN/DNS, failed logins, updates, AUR packages.")
def cmd_security(argv: list[str], opts: dict) -> dict:
    p = core.parser("security", "Read-only OPSEC summary with stable findings (alias: opsec).")
    p.parse_args(argv)

    warnings: list[str] = []
    findings: list[dict] = []

    # --- CVE audit (Arch Security Tracker cache via packages audit) runs concurrently:
    # the vercmp matching costs ~3s warm, so overlap it with the network/LSM/file probes.
    cve_warnings: list[str] = []
    cve_box: dict[str, Any] = {}

    def _cve_worker() -> None:
        try:
            cve_data, cve_findings = _cve_scan(cve_warnings)
            cve_box["data"] = cve_data
            cve_box["findings"] = cve_findings
        except Exception as exc:  # noqa: BLE001 - defensive: a probe must never crash the sweep
            cve_box["data"] = _cve_unavailable([])
            cve_box["findings"] = []
            cve_warnings.append(f"CVE scan failed: {type(exc).__name__}: {exc}")

    cve_thread = threading.Thread(target=_cve_worker, name="security-cve", daemon=True)
    cve_thread.start()

    # --- network facts (shared with `archctl network status`)
    interfaces, w = net.collect_interfaces()
    warnings += w
    default_iface, w = net.get_default_iface()
    warnings += w
    dns, w = net.get_dns()
    warnings += w
    vpn = net.vpn_info(interfaces, default_iface, dns)
    rows, w = net.ss_rows()
    warnings += w

    # --- listening sockets (same direction rule as `network connections`)
    listening: list[dict] = []
    for row in rows:
        if row.get("direction") != "listen":
            continue
        addr = str(row.get("local_addr") or "")
        port = int(row.get("local_port") or 0)
        scope = _scope_of(addr)
        listening.append({
            "proto": row["proto"],
            "addr": addr,
            "port": port,
            "process": row.get("process"),
            "exposed": not net.is_loopback(addr),
            "scope": scope,
            "risk": _port_risk(port),
            "critical": port in CRIT_PORTS and scope in ("wildcard", "public"),
        })
    listening = _merge_listeners(listening)
    listening.sort(key=lambda l: (not l["exposed"], l["port"], l["proto"], l["addr"]))

    exposed = [l for l in listening if l["exposed"]]
    for sock in exposed:
        proto = str(sock.get("proto") or "")
        addr = str(sock.get("addr") or "")
        port = int(sock.get("port") or 0)
        proc = sock.get("process")
        critical_port = bool(sock.get("critical"))
        scope = str(sock.get("scope") or _scope_of(addr))
        title = f"{'Critical' if critical_port else 'Exposed'} port {port}/{proto} listening on {addr}"
        detail = f"{proto.upper()} socket {net.fmt_endpoint(addr, port)} is listening on a {scope} address."
        if critical_port:
            detail += f" Port {port} is in the critical set (22, 23, 445, 3389, 3306, 5432, 6379)."
        detail += (f" Owning process: {proc}." if proc
                   else " Owning process is not visible (root-owned socket).")
        findings.append(core.finding(
            "net.exposed_port", "crit" if critical_port else "warn", "network",
            title, detail,
            f"sudo ufw deny {port}/{proto}" if core.which("ufw") else "",
            {"proto": proto, "addr": addr, "port": port, "process": proc,
             "critical_port": critical_port},
        ))

    # --- firewall
    firewall, w = _firewall()
    warnings += w
    if firewall.get("active") is False:
        findings.append(core.finding(
            "net.no_firewall", "warn", "network",
            "No active firewall detected",
            str(firewall.get("detail") or ""),
            _no_firewall_fix(),
            {"backend": firewall.get("backend"), "detail": firewall.get("detail")},
        ))
    elif firewall.get("active") is None:
        findings.append(core.finding(
            "net.no_firewall", "info", "network",
            "Firewall state unknown (needs root to inspect nftables)",
            str(firewall.get("detail") or ""),
            "",
            {"backend": firewall.get("backend"), "detail": firewall.get("detail")},
        ))
    exposure = _exposure(listening, firewall)

    # --- VPN / DNS
    if not vpn.get("active"):
        findings.append(core.finding(
            "net.vpn_off", "warn", "network",
            "VPN is not active",
            f"Default route is via {default_iface or 'unknown'} and no ProtonVPN/WireGuard/tun "
            "interface carries the default route.",
            "",
            {"default_iface": default_iface, "dns": dns},
        ))
    else:
        public_dns = [d for d in dns if not _is_private_dns(d)]
        if public_dns:
            findings.append(core.finding(
                "net.dns_leak", "info", "network",
                f"DNS may leak outside the VPN: {', '.join(public_dns[:4])}",
                f"VPN is active via {vpn.get('iface') or 'unknown'}, but DNS servers are not in "
                "tunnel/private ranges.",
                "",
                {"vpn_iface": vpn.get("iface"), "dns": dns, "public_dns": public_dns},
            ))

    # --- SSH
    ssh_data, ssh_findings, w = _ssh_posture()
    warnings += w
    findings += ssh_findings

    # --- failed logins
    failed, w = _failed_logins()
    warnings += w
    if failed["count"] > 20:
        recent_txt = "; ".join(failed["recent"][-3:]) if failed["recent"] else "n/a"
        findings.append(core.finding(
            "auth.failed_logins", "warn", "auth",
            f"{failed['count']} failed SSH login attempts since boot",
            "Repeated failures suggest brute-force attempts. Recent: " + recent_txt,
            "journalctl -b _COMM=sshd",
            {"count": failed["count"], "recent": failed["recent"]},
        ))

    # --- pending updates (cache only)
    pending, w = _updates_pending()
    warnings += w
    if pending is not None and pending > 0:
        findings.append(core.finding(
            "updates.pending", "warn", "packages",
            f"{pending} official package update(s) pending",
            "Cached update check reports pending official updates (read from cache; no network probe run).",
            "sudo pacman -Syu",
            {"pending": pending},
        ))

    # --- foreign packages
    foreign, w = _pkg_foreign()
    warnings += w
    if foreign is not None and foreign > 20:
        findings.append(core.finding(
            "pkg.foreign", "info", "packages",
            f"{foreign} foreign (AUR) packages installed",
            "Foreign/AUR packages are user-submitted and not audited by Arch; review them periodically.",
            "archctl packages list --foreign --json",
            {"count": foreign},
        ))

    # --- LSM telemetry (SELinux / AppArmor)
    mac_data, mac_findings, w = _mac()
    warnings += w
    findings += mac_findings

    # --- sensitive files, shell rc lint, PATH/env audit
    sens_data, w = _sensitive_audit()
    warnings += w
    sens_findings = _sensitive_findings(sens_data)
    findings += sens_findings

    # --- kernel/OS hardening checks
    hardening_data, hardening_findings, w = _hardening()
    warnings += w
    findings += hardening_findings

    # --- CVE audit result (thread joined here so runtime is bounded)
    cve_thread.join(timeout=5.0)
    if cve_thread.is_alive():
        warnings.append("CVE scan timed out after 5s; cve section marked unavailable")
        cve_data = _cve_unavailable([])
        cve_findings = []
    else:
        cve_data = cve_box.get("data") or _cve_unavailable([])
        cve_findings = cve_box.get("findings") or []
    warnings += cve_warnings
    findings += cve_findings

    # --- score / counts
    findings.sort(key=lambda f: (SEV_ORDER.get(str(f.get("severity")), 9), str(f.get("id"))))
    counts = {"crit": 0, "warn": 0, "info": 0, "ok": 0}
    for f in findings:
        sev = f.get("severity") if f.get("severity") in counts else "info"
        counts[sev] += 1
    score = max(0, 100 - sum(SEV_WEIGHT[k] * counts[k] for k in ("crit", "warn", "info")))

    data = {
        "score": score,
        "counts": counts,
        "findings": findings,
        "listening": listening,
        "firewall": firewall,
        "ssh": ssh_data,
        "vpn": {"active": bool(vpn.get("active")), "iface": vpn.get("iface")},
        "updates": {"pending": pending},
        "failed_logins": failed,
        "exposure": exposure,
        "cve": cve_data,
        "mac": mac_data,
        "sensitive": sens_data,
        "hardening": hardening_data,
    }
    return core.result(data, findings=findings, warnings=warnings, text=_security_text(data))
