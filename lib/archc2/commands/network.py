"""Network commands for archctl: `network status|connections|wifi|bluetooth|speedtest`.

Read-only probes, stdlib only. Every external tool call goes through core.run()
so a missing binary or a timeout degrades to a warning instead of a crash.
The helpers in this module (interfaces, DNS, VPN, ss parsing, socket direction)
are reused by security.py so both commands report the same facts.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import statistics
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from .. import core

# Names used by ProtonVPN / WireGuard / Tailscale and generic tun devices.
VPN_PREFIXES = ("proton", "pvpn", "wg", "tun", "tailscale", "tap", "mullvad")
# ProtonVPN hands out 10.2.0.1 over the tunnel; CLI.md treats it as a VPN hint.
TUNNEL_DNS_HINTS = ("10.2.0.1",)
LISTEN_STATES = ("LISTEN", "UNCONN")
WILDCARD_ADDRS = ("", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0")


# ---------------------------------------------------------------- small helpers

def is_loopback(addr: str | None) -> bool:
    """True for 127.0.0.0/8, ::1 and IPv4-mapped loopback addresses."""
    if not addr:
        return False
    a = str(addr).strip().lower()
    if a.startswith("[") and a.endswith("]"):
        a = a[1:-1]
    if a in ("::1", "localhost", "0:0:0:0:0:0:0:1"):
        return True
    if a.startswith("::ffff:"):
        a = a[7:]
    return a.startswith("127.")


def is_vpn_iface(name: str | None) -> bool:
    if not name:
        return False
    return str(name).lower().startswith(VPN_PREFIXES)


def fmt_endpoint(addr: str | None, port: int | None) -> str:
    """Display an address:port, bracketing IPv6 literals."""
    a = str(addr or "")
    if ":" in a and not (a.startswith("[") and a.endswith("]")):
        a = f"[{a}]"
    return f"{a}:{port if port is not None else 0}"


def _sysfs_names() -> list[str]:
    try:
        return sorted(os.listdir("/sys/class/net"))
    except OSError:
        return []


def _iface_type(name: str, flags: list[str] | None = None, link_type: str = "") -> str:
    low = name.lower()
    flags = flags or []
    sysdir = f"/sys/class/net/{name}"
    if low == "lo" or "LOOPBACK" in flags or link_type == "loopback":
        return "loopback"
    if (os.path.exists(f"{sysdir}/wireless") or os.path.exists(f"{sysdir}/phy80211")
            or low.startswith(("wl", "wlan", "wifi"))):
        return "wireless"
    if is_vpn_iface(low) or os.path.exists(f"{sysdir}/tun_flags"):
        return "tunnel"
    if low.startswith(("docker", "veth", "podman")):
        return "docker"
    if os.path.exists(f"{sysdir}/bridge") or low.startswith(("br", "virbr")):
        return "bridge"
    if low.startswith(("en", "eth")) or link_type == "ether":
        return "ethernet"
    return "other"


def _iface_state(operstate: str | None, flags: list[str]) -> str:
    oper = (operstate or "").strip().lower()
    if oper and oper != "unknown":
        return oper
    # lo and tunnels report "unknown" operstate while being UP + LOWER_UP.
    return "up" if "UP" in flags else "down"


# ---------------------------------------------------------------- interfaces / routes

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", re.IGNORECASE)


def _mac_fields(address: Any, *, loopback: bool, link_type: str = "") -> tuple[str | None, bool | None]:
    """Return (MAC uppercase or None, mac_randomized bool or None) from `ip -j addr` fields.

    Only non-loopback links with a valid colon MAC are reported; `link_type: "none"`
    (tunnels/wwan0) and missing/loopback addresses yield (None, None). `mac_randomized`
    is the locally-administered bit (0x02 of the first octet), the privacy-MAC hallmark.
    """
    addr = str(address or "").strip()
    if loopback or link_type == "none" or not _MAC_RE.match(addr):
        return None, None
    mac = addr.upper()
    return mac, bool(int(mac[:2], 16) & 0x02)


_ETHTOOL_PERM_RE = re.compile(
    r"^Permanent address:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s*$",
    re.IGNORECASE | re.MULTILINE,
)


def _parse_ethtool_permanent(out: str) -> str | None:
    """Permanent MAC (uppercase) from `ethtool -P` output, else None."""
    m = _ETHTOOL_PERM_RE.search(out or "")
    return m.group(1).upper() if m else None


def _permanent_mac(name: str) -> str | None:
    r = core.run(["ethtool", "-P", name], timeout=2.0)
    if r.rc != 0:
        return None
    return _parse_ethtool_permanent(r.out)


def _parse_nm_active(out: str) -> dict[str, tuple[str, str]]:
    """Parse `nmcli -t -f UUID,DEVICE,TYPE connection show --active` -> dev -> (uuid, type)."""
    active: dict[str, tuple[str, str]] = {}
    for ln in (out or "").splitlines():
        if not ln.strip():
            continue
        fields = _split_terse(ln, 3)
        if len(fields) < 3:
            continue
        uuid, dev, ctype = (f.strip() for f in fields[:3])
        if not uuid or not dev:
            continue
        active.setdefault(dev, (uuid, ctype))
    return active


def _nm_active_connections() -> dict[str, tuple[str, str]]:
    r = core.run(["nmcli", "-t", "-f", "UUID,DEVICE,TYPE", "connection", "show", "--active"],
                 timeout=3.0)
    if r.rc != 0:
        return {}
    return _parse_nm_active(r.out)


def _nm_mac_policy(uuid: str) -> str | None:
    r = core.run(["nmcli", "-g", "802-11-wireless.cloned-mac-address",
                  "connection", "show", "uuid", uuid], timeout=3.0)
    if r.rc != 0:
        return None
    val = r.out.strip().lower()
    if not val or val == "--":
        return None
    return val


def collect_interfaces() -> tuple[list[dict], list[str]]:
    """Return [{name,state,type,addresses,mac,mac_randomized,mac_permanent,
    mac_is_permanent,nm_uuid,mac_policy}] from `ip -j addr` + /sys/class/net."""
    warnings: list[str] = []
    r = core.run(["ip", "-j", "addr"], timeout=3.0)
    parsed: list[Any] | None = None
    if r.rc == 0 and r.out.strip():
        try:
            data = json.loads(r.out)
            if isinstance(data, list):
                parsed = data
            else:
                warnings.append("ip -j addr returned unexpected JSON")
        except (ValueError, TypeError):
            warnings.append("ip -j addr returned invalid JSON")
    elif r.rc != 0:
        warnings.append(f"ip -j addr failed: {r.err_short or ('rc=%d' % r.rc)}")

    ipmap: dict[str, dict] = {}
    for entry in parsed or []:
        if isinstance(entry, dict) and entry.get("ifname"):
            ipmap[str(entry["ifname"])] = entry
    names = set(_sysfs_names()) | set(ipmap)

    interfaces: list[dict] = []
    nm_active: dict[str, tuple[str, str]] | None = None
    for name in sorted(names):
        entry = ipmap.get(name, {})
        flags = [str(f) for f in (entry.get("flags") or [])]
        oper = entry.get("operstate")
        if not oper:
            oper = core.read_text(f"/sys/class/net/{name}/operstate", "").strip()
        addresses: list[str] = []
        for ai in entry.get("addr_info") or []:
            if not isinstance(ai, dict):
                continue
            if ai.get("family") not in ("inet", "inet6"):
                continue
            local = ai.get("local")
            if not local:
                continue
            plen = ai.get("prefixlen")
            addresses.append(f"{local}/{plen}" if plen is not None else str(local))
        link_type = str(entry.get("link_type") or "")
        itype = _iface_type(name, flags, link_type)
        mac, mac_randomized = _mac_fields(entry.get("address"),
                                          loopback=(itype == "loopback"), link_type=link_type)
        mac_permanent = _permanent_mac(name) if mac else None
        mac_is_permanent = (mac_permanent == mac) if (
            mac_permanent is not None and mac is not None) else None
        nm_uuid: str | None = None
        mac_policy: str | None = None
        if itype == "wireless":
            if nm_active is None:
                nm_active = _nm_active_connections()
            nm_entry = nm_active.get(name)
            if nm_entry:
                nm_uuid = nm_entry[0]
                mac_policy = _nm_mac_policy(nm_uuid)
        interfaces.append({
            "name": name,
            "state": _iface_state(oper, flags),
            "type": itype,
            "addresses": addresses,
            "mac": mac,
            "mac_randomized": mac_randomized,
            "mac_permanent": mac_permanent,
            "mac_is_permanent": mac_is_permanent,
            "nm_uuid": nm_uuid,
            "mac_policy": mac_policy,
        })
    return interfaces, warnings


def get_default_iface() -> tuple[str | None, list[str]]:
    """Default route device from `ip -j route` (lowest metric), /proc/net/route fallback."""
    warnings: list[str] = []
    r = core.run(["ip", "-j", "route"], timeout=3.0)
    routes: Any = None
    if r.rc == 0 and r.out.strip():
        try:
            routes = json.loads(r.out)
        except (ValueError, TypeError):
            warnings.append("ip -j route returned invalid JSON")
    elif r.rc != 0:
        warnings.append(f"ip -j route failed: {r.err_short or ('rc=%d' % r.rc)}")

    if isinstance(routes, list):
        defaults = [x for x in routes if isinstance(x, dict) and x.get("dst") == "default" and x.get("dev")]

        def _metric(entry: dict) -> float:
            try:
                return float(entry.get("metric", 0) or 0)
            except (TypeError, ValueError):
                return 0.0

        if defaults:
            defaults.sort(key=_metric)
            return str(defaults[0]["dev"]), warnings

    for ln in core.read_text("/proc/net/route").splitlines()[1:]:
        parts = ln.split()
        if len(parts) >= 2 and parts[1] == "00000000":
            return parts[0], warnings
    return None, warnings


# ---------------------------------------------------------------- DNS

# Leading whitespace is optional: resolvectl right-aligns fields to 18 columns, so
# long keys such as `Current DNS Server:` start at column 0 inside a link section.
_RESOLVECTL_KV_RE = re.compile(r"^\s{0,40}((?:[A-Z][A-Za-z0-9 ./_-]*)|resolv\.conf mode):\s*(.*)$")


def _parse_resolvectl(text: str) -> list[dict]:
    """Parse `resolvectl status` into [{title, link, kv:{key:[values...]}}]."""
    sections: list[dict] = []
    cur: dict | None = None
    last_key: str | None = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        m = _RESOLVECTL_KV_RE.match(raw)
        if m is None and not raw[:1].isspace():
            title = raw.strip()
            cur = {"title": title, "link": title.lower().startswith("link"), "kv": {}}
            sections.append(cur)
            last_key = None
            continue
        if cur is None:
            continue
        if m:
            key = m.group(1).strip()
            val = m.group(2).strip()
            cur["kv"].setdefault(key, [])
            if val:
                cur["kv"][key].append(val)
            last_key = key
        elif last_key:
            # Wrapped value line (e.g. continued Fallback/DNS Servers list).
            cur["kv"].setdefault(last_key, []).append(raw.strip())
    return sections


def _kv_dns(kv: dict) -> list[str]:
    out: list[str] = []
    for key in ("Current DNS Server", "DNS Servers"):
        for chunk in kv.get(key) or []:
            for tok in str(chunk).split():
                cand = tok.split("#", 1)[0].strip().strip("[]")
                if not cand:
                    continue
                try:
                    ipaddress.ip_address(cand)
                except ValueError:
                    continue
                if cand not in out:
                    out.append(cand)
    return out


_DOT_VALUES = ("yes", "no", "opportunistic")


def _resolvectl_link_name(title: str) -> str | None:
    """Link name from a `Link N (name)` section title."""
    m = re.search(r"\(([^()]+)\)\s*$", title.strip())
    return m.group(1).strip() if m else None


def _posture_from_kv(kv: dict) -> tuple[str | None, str | None]:
    """Return (dns_over_tls, dnssec) for one resolvectl section's kv dict.

    `Protocols:` tokens win; legacy `DNSOverTLS setting:` / `DNSSEC setting:`
    keys only fill fields the Protocols line left missing.
    """
    dot: str | None = None
    dnssec: str | None = None

    for chunk in kv.get("Protocols") or []:
        for tok in str(chunk).split():
            low = tok.strip().lower()
            if low == "+dnsovertls":
                dot = "yes"
            elif low == "-dnsovertls":
                dot = "no"
            elif low.startswith("dnsovertls="):
                val = low.split("=", 1)[1]
                if val in _DOT_VALUES:
                    dot = val
            elif low.startswith("dnssec="):
                val = low.split("=", 1)[1]
                if val:
                    dnssec = val

    if dot is None:
        for chunk in kv.get("DNSOverTLS setting") or []:
            toks = str(chunk).split()
            if not toks:
                continue
            val = toks[0].lower()
            if val in _DOT_VALUES:
                dot = val
                break
    if dnssec is None:
        for chunk in kv.get("DNSSEC setting") or []:
            val = str(chunk).strip().lower()
            if val:
                dnssec = val
                break
    return dot, dnssec


def _dns_posture_from_sections(sections: list[dict], default_iface: str | None = None) -> dict:
    """Build the `dns_posture` payload from `_parse_resolvectl()` sections.

    Effective values: link with `Default Route: yes`, else the `default_iface`
    link when it reports a value, else the `Global` section (`link: null`).
    """
    if not sections:
        return {"available": False, "link": None, "dns_over_tls": None,
                "dnssec": None, "links": []}

    global_dot: str | None = None
    global_dnssec: str | None = None
    link_rows: list[dict] = []
    for sec in sections:
        kv = sec.get("kv") or {}
        dot, dnssec = _posture_from_kv(kv)
        if sec.get("link"):
            name = _resolvectl_link_name(str(sec.get("title") or ""))
            if not name:
                continue
            default_route = any(str(v).strip().lower() == "yes"
                                for v in (kv.get("Default Route") or []))
            link_rows.append({"name": name, "dns_over_tls": dot, "dnssec": dnssec,
                              "default_route": default_route})
        elif str(sec.get("title") or "").strip().lower() == "global":
            global_dot, global_dnssec = dot, dnssec

    links = [
        {"name": row["name"], "dns_over_tls": row["dns_over_tls"], "dnssec": row["dnssec"]}
        for row in link_rows
        if row["dns_over_tls"] is not None or row["dnssec"] is not None
    ]
    links.sort(key=lambda row: row["name"])

    chosen: dict | None = next((row for row in link_rows if row["default_route"]), None)
    if chosen is None and default_iface:
        cand = next((row for row in link_rows if row["name"] == default_iface), None)
        if cand is not None and (cand["dns_over_tls"] is not None or cand["dnssec"] is not None):
            chosen = cand

    if chosen is not None and (chosen["dns_over_tls"] is not None or chosen["dnssec"] is not None):
        return {"available": True, "link": chosen["name"],
                "dns_over_tls": chosen["dns_over_tls"], "dnssec": chosen["dnssec"],
                "links": links}
    return {"available": True, "link": None, "dns_over_tls": global_dot,
            "dnssec": global_dnssec, "links": links}


def get_dns_posture(default_iface: str | None = None) -> tuple[dict, list[str]]:
    """Resolver posture (DoT/DNSSEC) from `resolvectl status`; read-only probe."""
    warnings: list[str] = []
    r = core.run(["resolvectl", "status"], timeout=3.0)
    sections: list[dict] = []
    if r.rc == 0 and r.out.strip():
        sections = _parse_resolvectl(r.out)
    elif r.rc not in (0, 127):  # 127 == binary missing → posture unavailable, no warning
        warnings.append(f"resolvectl status failed: {r.err_short or ('rc=%d' % r.rc)}")
    return _dns_posture_from_sections(sections, default_iface), warnings


def get_dns() -> tuple[list[str], list[str]]:
    """Active DNS servers: resolvectl status, /etc/resolv.conf fallback."""
    warnings: list[str] = []
    r = core.run(["resolvectl", "status"], timeout=3.0)
    sections: list[dict] = []
    if r.rc == 0 and r.out.strip():
        sections = _parse_resolvectl(r.out)
    elif r.rc not in (0, 127):  # 127 == binary missing → silent fallback
        warnings.append(f"resolvectl status failed: {r.err_short or ('rc=%d' % r.rc)}")

    servers: list[str] = []
    if sections:
        global_kv: dict = {}
        links: list[dict] = []
        for sec in sections:
            if sec["link"]:
                links.append(sec)
            elif sec["title"].lower() == "global":
                global_kv = sec["kv"]

        def add_from(kv: dict) -> None:
            for ip in _kv_dns(kv):
                if ip not in servers:
                    servers.append(ip)

        add_from(global_kv)
        for sec in links:
            default_route = any(str(v).strip().lower().startswith("yes")
                                for v in sec["kv"].get("Default Route") or [])
            if default_route:
                add_from(sec["kv"])
        if not servers:
            for sec in links:
                add_from(sec["kv"])

    if not servers:
        for ln in core.read_text("/etc/resolv.conf").splitlines():
            line = ln.split("#", 1)[0].strip()
            parts = line.split()
            if len(parts) >= 2 and parts[0].lower() == "nameserver":
                cand = parts[1].strip("[]")
                try:
                    ipaddress.ip_address(cand)
                except ValueError:
                    continue
                if cand not in servers:
                    servers.append(cand)

    if not servers:
        warnings.append("could not determine DNS servers (resolvectl and /etc/resolv.conf empty)")
    return servers, warnings


_WG_ENDPOINT_RE = re.compile(r"endpoint=(\S+)")


def _endpoint_host(token: str) -> str | None:
    """Host IP from a wireguard peer `endpoint=` value: `ipv4:port`, `[v6]:port` or bare IP."""
    # nmcli terse output escapes ':' as '\:' (e.g. `195.242.214.162\:443`).
    tok = (token or "").strip().replace("\\:", ":").rstrip(",")
    if not tok:
        return None
    if tok.startswith("["):
        inner = tok[1:].split("]", 1)[0]
        try:
            ipaddress.ip_address(inner)
        except ValueError:
            return None
        return inner
    try:
        ipaddress.ip_address(tok)
    except ValueError:
        pass
    else:
        return tok
    host = tok.rsplit(":", 1)[0]
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host


def vpn_endpoint_ip() -> str | None:
    """Endpoint host IP of the active NetworkManager wireguard connection (port stripped).

    Reads active connections for the first TYPE=wireguard UUID, then its peers' `endpoint=`
    values. Returns the first valid IP host, or None when absent/invalid/nmcli fails.
    """
    try:
        r = core.run(["nmcli", "-t", "-f", "UUID,DEVICE,TYPE", "connection", "show", "--active"],
                     timeout=3.0)
        if r.rc != 0:
            return None
        uuid: str | None = None
        for ln in (r.out or "").splitlines():
            if not ln.strip():
                continue
            fields = _split_terse(ln, 3)
            if len(fields) < 3:
                continue
            conn_uuid = fields[0].strip()
            ctype = fields[2].strip()
            if ctype == "wireguard" and conn_uuid:
                uuid = conn_uuid
                break
        if not uuid:
            return None
        r2 = core.run(["nmcli", "-g", "wireguard.peers", "connection", "show", "uuid", uuid],
                      timeout=3.0)
        if r2.rc != 0:
            return None
        for token in _WG_ENDPOINT_RE.findall(r2.out or ""):
            host = _endpoint_host(token)
            if host:
                return host
        return None
    except Exception:  # noqa: BLE001 - probe must never raise
        return None


def vpn_info(interfaces: list[dict], default_iface: str | None, dns: list[str],
             endpoint_ip: str | None = None) -> dict:
    """{active, iface, dns, endpoint_ip}: VPN is active when the default route/tunnel iface is a VPN device."""
    by_name = {str(i.get("name")): i for i in interfaces if i.get("name")}
    iface: str | None = None
    default_obj = by_name.get(default_iface or "")
    if default_iface and (is_vpn_iface(default_iface) or (default_obj or {}).get("type") == "tunnel"):
        iface = default_iface
    else:
        for i in interfaces:
            if i.get("type") == "tunnel" or is_vpn_iface(i.get("name")):
                iface = str(i.get("name"))
                break
    active = bool(iface) or any(d in TUNNEL_DNS_HINTS for d in dns)
    return {"active": active, "iface": iface, "dns": list(dns) if active else [],
            "endpoint_ip": endpoint_ip or None}


# ---------------------------------------------------------------- leak check (egress / DNS)

VPN_LINK_KINDS = ("wireguard", "tun", "vti", "ip6tnl", "ppp")
PHYSICAL_IFACE_TYPES = ("ethernet", "wireless")
LEAK_PROBE = "1.1.1.1"


def classify(dev: str | None, kinds: dict[str, str] | None = None,
             iface_types: dict[str, str] | None = None) -> str:
    """Classify a device as vpn | physical | blocked | unknown."""
    if not dev:
        return "unknown"
    kind = (kinds or {}).get(dev, "")
    if kind in VPN_LINK_KINDS:
        return "vpn"
    if kind == "dummy":
        return "blocked"
    if (iface_types or {}).get(dev) in PHYSICAL_IFACE_TYPES:
        return "physical"
    return "unknown"


def _parse_link_kinds(text: str) -> dict[str, str]:
    """Parse `ip -d -j link` JSON into ifname -> info_kind/info_slave_kind ('')."""
    try:
        data = json.loads(text or "")
    except (ValueError, TypeError):
        return {}
    out: dict[str, str] = {}
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("ifname")
        if not name:
            continue
        linkinfo = entry.get("linkinfo")
        if not isinstance(linkinfo, dict):
            linkinfo = {}
        kind = linkinfo.get("info_kind") or linkinfo.get("info_slave_kind") or ""
        out[str(name)] = str(kind)
    return out


def _link_kinds() -> dict[str, str]:
    r = core.run(["ip", "-d", "-j", "link"], timeout=3.0)
    if r.rc != 0:
        return {}
    return _parse_link_kinds(r.out)


def _parse_route_get(text: str) -> tuple[str | None, str | None]:
    """(dev, src) from the first line of `ip route get` output."""
    lines = (text or "").splitlines()
    first = lines[0] if lines else ""
    m_dev = re.search(r"\bdev\s+(\S+)", first)
    m_src = re.search(r"\bsrc\s+(\S+)", first)
    return (m_dev.group(1) if m_dev else None, m_src.group(1) if m_src else None)


def _egress(kinds: dict[str, str], iface_types: dict[str, str]) -> dict:
    r = core.run(["ip", "route", "get", LEAK_PROBE], timeout=2.0)
    if r.rc != 0 or not r.out.strip():
        return {"dev": None, "src": None, "kind": "unknown", "probe": LEAK_PROBE}
    dev, src = _parse_route_get(r.out)
    return {"dev": dev, "src": src, "kind": classify(dev, kinds, iface_types),
            "probe": LEAK_PROBE}


def _dns_servers_from_sections(sections: list[dict]) -> list[str]:
    """Current DNS Server + DNS Servers values from ALL resolvectl sections, deduped."""
    servers: list[str] = []
    for sec in sections or []:
        if not isinstance(sec, dict):
            continue
        for server in _kv_dns(sec.get("kv") or {}):
            if server not in servers:
                servers.append(server)
    return servers


def _dns_server_entry(server: str, kinds: dict[str, str], iface_types: dict[str, str]) -> dict:
    if is_loopback(server):
        return {"server": server, "dev": None, "kind": "stub"}
    r = core.run(["ip", "route", "get", server], timeout=2.0)
    dev: str | None = None
    if r.rc == 0 and r.out.strip():
        dev, _ = _parse_route_get(r.out)
    return {"server": server, "dev": dev, "kind": classify(dev, kinds, iface_types)}


def _dns_kind(servers: list[dict]) -> str:
    """ok | leak | stub | unknown from the per-server classification."""
    if not servers:
        return "unknown"
    non_stub = [str(s.get("kind") or "unknown") for s in servers if s.get("kind") != "stub"]
    if not non_stub:
        return "stub"
    if any(k == "physical" for k in non_stub):
        return "leak"
    if all(k == "vpn" for k in non_stub):
        return "ok"
    return "unknown"


def _leak_verdict(vpn_active: bool, egress_kind: str, dns_kind: str) -> str:
    """ok | leak | blocked | vpn-off | unknown (first matching rule wins)."""
    if not vpn_active:
        return "vpn-off"
    if egress_kind == "physical" or dns_kind == "leak":
        return "leak"
    if egress_kind == "blocked":
        return "blocked"
    if egress_kind == "vpn" and dns_kind in ("ok", "stub"):
        return "ok"
    return "unknown"


def collect_leak(interfaces: list[dict], vpn_active: bool,
                 sections: list[dict] | None = None) -> dict:
    """Egress + DNS leak check payload; `sections` overrides the resolvectl probe."""
    iface_types = {str(i.get("name")): str(i.get("type") or "")
                   for i in interfaces or [] if i.get("name")}
    kinds = _link_kinds()
    egress = _egress(kinds, iface_types)
    if sections is None:
        r = core.run(["resolvectl", "status"], timeout=3.0)
        if r.rc == 0 and r.out.strip():
            sections = _parse_resolvectl(r.out)
        else:
            sections = []
    servers = [_dns_server_entry(server, kinds, iface_types)
               for server in _dns_servers_from_sections(sections)]
    dns_kind = _dns_kind(servers)
    return {
        "vpn_active": bool(vpn_active),
        "egress": egress,
        "dns": {"kind": dns_kind, "servers": servers},
        "verdict": _leak_verdict(bool(vpn_active), egress["kind"], dns_kind),
    }


# ---------------------------------------------------------------- sockets (ss)

_SS_PROC_RE = re.compile(r'users:\(\("(.*?)",pid=(\d+)')
_ENDPOINT_PORT_RE = re.compile(r":(\d+)$")
_SS_BYTES_SENT_RE = re.compile(r"\bbytes_sent:(\d+)")
_SS_BYTES_RECV_RE = re.compile(r"\bbytes_received:(\d+)")
RATES_CACHE_KEY = "connections_rates"


def _split_endpoint(ep: str) -> tuple[str, int]:
    """Split `addr:port` (IPv6 in brackets, optional %scope, `*` wildcards) → (addr, port)."""
    ep = (ep or "").strip()
    if not ep:
        return "", 0
    host, sep, port_s = ep.rpartition(":")
    if not sep:
        return ep, 0
    if "%" in host:
        host = host.split("%", 1)[0]
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        port = int(port_s)
    except (TypeError, ValueError):
        port = 0
    return host, port


def _parse_ss_line(line: str) -> dict | None:
    parts = line.split(None, 6)
    if len(parts) < 6:
        return None
    proto = parts[0].lower()
    if proto not in ("tcp", "udp"):
        return None
    state = parts[1].upper()
    laddr, lport = _split_endpoint(parts[4])
    raddr, rport = _split_endpoint(parts[5])
    proc_field = parts[6] if len(parts) > 6 else ""
    pid: int | None = None
    process: str | None = None
    m = _SS_PROC_RE.search(proc_field)
    if m:
        process = m.group(1)
        try:
            pid = int(m.group(2))
        except ValueError:
            pid = None
    return {
        "proto": proto,
        "state": state,
        "local_addr": laddr,
        "local_port": lport,
        "remote_addr": raddr,
        "remote_port": rport,
        "pid": pid,
        "process": process,
        "bytes_sent": None,
        "bytes_received": None,
    }


def _direction(row: dict, listen_ports: dict[str, set[int]]) -> str:
    state = row.get("state") or ""
    raddr = row.get("remote_addr") or ""
    if state in LISTEN_STATES:
        return "listen"
    if is_loopback(raddr) or raddr in WILDCARD_ADDRS:
        return "local"
    lport = row.get("local_port")
    if lport is not None and lport in listen_ports.get(row.get("proto") or "", set()):
        return "in"
    return "out"


def ss_rows(timeout: float = 5.0) -> tuple[list[dict], list[str]]:
    """Parse `ss -H -tunapi` into socket rows with proto/state/endpoints/process/direction.

    TCP rows carry kernel byte counters (bytes_sent/bytes_received) merged from
    the indented `-i` info lines; UDP rows (and sockets without counters) keep None.
    """
    warnings: list[str] = []
    r = core.run(["ss", "-H", "-tunapi"], timeout=timeout)
    if r.rc != 0 and not r.out.strip():
        warnings.append(f"ss -H -tunapi failed: {r.err_short or ('rc=%d' % r.rc)}")
        return [], warnings

    rows: list[dict] = []
    for ln in r.out.splitlines():
        if not ln.strip():
            continue
        if ln[:1].isspace():
            # `ss -i` continuation info line: bytes belong to the previous socket row.
            if rows:
                m = _SS_BYTES_SENT_RE.search(ln)
                if m:
                    rows[-1]["bytes_sent"] = int(m.group(1))
                m = _SS_BYTES_RECV_RE.search(ln)
                if m:
                    rows[-1]["bytes_received"] = int(m.group(1))
            continue
        row = _parse_ss_line(ln)
        if row is not None:
            rows.append(row)

    # Listening local ports per protocol: an established socket whose local port
    # is also a listening port is an inbound connection.
    listen_ports: dict[str, set[int]] = {}
    for row in rows:
        if row["state"] in LISTEN_STATES and row["local_port"]:
            listen_ports.setdefault(row["proto"], set()).add(int(row["local_port"]))
    for row in rows:
        row["direction"] = _direction(row, listen_ports)
    return rows, warnings


# ---------------------------------------------------------------- traffic rates

def _net_rates(iface: str | None, interval: float = 0.2) -> tuple[int, int]:
    """rx/tx bytes per second for the default iface (aggregate non-lo fallback)."""
    def read() -> dict[str, tuple[int, int]]:
        out: dict[str, tuple[int, int]] = {}
        for ln in core.read_text("/proc/net/dev").splitlines()[2:]:
            if ":" not in ln:
                continue
            name, rest = ln.split(":", 1)
            fields = rest.split()
            if len(fields) >= 9:
                try:
                    out[name.strip()] = (int(fields[0]), int(fields[8]))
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
        # flat counters on the default iface (policy-routed tunnel): use the busiest non-lo iface
        best = (0, 0, 0)
        for name in first:
            if name in second and name != "lo":
                a, b = delta(first[name], second[name])
                if a + b > best[0] + best[1]:
                    best = (a, b, a + b)
        return int(best[0] / dt), int(best[1] / dt)
    drx = dtx = 0
    for name in first:
        if name in second and name != "lo":
            a, b = delta(first[name], second[name])
            drx += a
            dtx += b
    return int(drx / dt), int(dtx / dt)


# ---------------------------------------------------------------- Wi-Fi (nmcli)

def _split_terse(line: str, max_fields: int) -> list[str]:
    """Split nmcli terse output on unescaped ':' (nmcli escapes ':' as '\\:')."""
    fields: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            buf.append(line[i + 1])
            i += 2
            continue
        if ch == ":" and len(fields) < max_fields - 1:
            fields.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    fields.append("".join(buf))
    return fields


def _nmcli_wifi_rows(scan: bool = False) -> tuple[list[dict], list[str]]:
    warnings: list[str] = []
    argv = ["nmcli", "-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY,RATE",
            "device", "wifi", "list", "--rescan", "yes" if scan else "no"]
    r = core.run(argv, timeout=12.0 if scan else 5.0)
    if r.rc != 0 and not r.out.strip():
        warnings.append(f"nmcli wifi list failed: {r.err_short or ('rc=%d' % r.rc)}")
        return [], warnings

    rows: list[dict] = []
    for ln in r.out.splitlines():
        if not ln.strip():
            continue
        fields = _split_terse(ln, 5)
        if len(fields) < 5:
            fields += [""] * (5 - len(fields))
        in_use = fields[0].strip()
        ssid = fields[1].strip()
        sig_s = fields[2].strip()
        security = fields[3].strip()
        rate = fields[4].strip()
        try:
            signal: int | None = int(sig_s)
        except ValueError:
            signal = None
        active = "*" in in_use
        if not ssid or ssid == "--":
            if active:
                # Connected to a hidden SSID — keep so `connected` stays truthful.
                rows.append({"in_use": True, "ssid": None, "signal": signal,
                             "security": security, "rate": rate})
            continue
        rows.append({"in_use": active, "ssid": ssid, "signal": signal,
                     "security": security, "rate": rate})
    if r.rc != 0 and not rows:
        warnings.append(f"nmcli wifi list failed: {r.err_short or ('rc=%d' % r.rc)}")
    return rows, warnings


def _dedupe_wifi(rows: list[dict]) -> list[dict]:
    """Dedupe by SSID keeping the strongest signal; preserve the in-use flag."""
    best: dict[Any, dict] = {}
    for row in rows:
        key = row.get("ssid")
        cur = best.get(key)
        if cur is None:
            best[key] = dict(row)
            continue
        if row.get("in_use"):
            cur["in_use"] = True
        if (row.get("signal") or 0) > (cur.get("signal") or 0):
            merged = dict(row)
            merged["in_use"] = bool(row.get("in_use") or cur.get("in_use"))
            best[key] = merged
    return list(best.values())


def _wifi_iface_from_nmcli() -> str | None:
    r = core.run(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"], timeout=3.0)
    if r.rc != 0:
        return None
    for ln in r.out.splitlines():
        fields = _split_terse(ln, 3)
        if len(fields) < 3:
            continue
        dev, typ, state = (x.strip() for x in fields[:3])
        if typ == "wifi" and state.startswith("connected"):
            return dev
    return None


def _first_wireless_iface(interfaces: list[dict] | None = None) -> str | None:
    for i in interfaces or []:
        if i.get("type") == "wireless" and i.get("name"):
            return str(i["name"])
    for name in _sysfs_names():
        if (os.path.exists(f"/sys/class/net/{name}/wireless")
                or os.path.exists(f"/sys/class/net/{name}/phy80211")):
            return name
    return None


def wifi_summary(interfaces: list[dict] | None = None) -> tuple[dict, list[str]]:
    """{connected, ssid, iface, signal} for the currently active Wi-Fi link."""
    warnings: list[str] = []
    base: dict[str, Any] = {"connected": False, "ssid": None, "iface": None, "signal": None}
    if core.which("nmcli") is None:
        warnings.append("nmcli not available (NetworkManager) — Wi-Fi status unavailable")
        base["iface"] = _first_wireless_iface(interfaces)
        return base, warnings
    rows, w = _nmcli_wifi_rows(scan=False)
    warnings += w
    rows = _dedupe_wifi(rows)
    active = next((r for r in rows if r.get("in_use")), None)
    if active:
        base["connected"] = True
        base["ssid"] = active.get("ssid")
        base["signal"] = active.get("signal")
    base["iface"] = _wifi_iface_from_nmcli() or _first_wireless_iface(interfaces)
    return base, warnings


# ---------------------------------------------------------------- Bluetooth (bluez)

_BT_DEV_RE = re.compile(r"^Device\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*(.*)$")


def _bt_parse_devices(out: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for ln in out.splitlines():
        m = _BT_DEV_RE.match(ln.strip())
        if not m:
            continue
        addr = m.group(1).upper()
        name = m.group(2).strip() or addr
        found[addr] = name
    return found


def _bt_parse_show(out: str) -> dict:
    """Parse `bluetoothctl show` into {powered, discoverable} (None when absent)."""
    info: dict = {"powered": None, "discoverable": None}
    for ln in out.splitlines():
        s = ln.strip()
        low = s.lower()
        if low.startswith("powered:"):
            info["powered"] = s.split(":", 1)[1].strip().lower() == "yes"
        elif low.startswith("discoverable:"):
            info["discoverable"] = s.split(":", 1)[1].strip().lower() == "yes"
    return info


_BT_INFO_BOOL_KEYS = {
    "paired", "bonded", "connected", "trusted",
    "bredr.paired", "bredr.bonded", "bredr.connected",
    "le.paired", "le.bonded", "le.connected",
}
_BT_AUDIO_UUIDS = {"0000110b", "0000110a", "00001108", "0000111e", "0000111f"}
_BT_ADDR_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$")


def _bt_parse_info(out: str) -> dict:
    """Parse `bluetoothctl info <addr>` into bond/bearer flags + audio hint."""
    info: dict = {k.replace(".", "_"): None for k in _BT_INFO_BOOL_KEYS}
    info.update({"class": None, "audio": False})
    uuids: set[str] = set()
    for ln in out.splitlines():
        s = ln.strip()
        key, sep, val = s.partition(":")
        if not sep:
            continue
        low = key.strip().lower()
        if low in _BT_INFO_BOOL_KEYS:
            info[low.replace(".", "_")] = val.strip().lower() == "yes"
        elif low == "class":
            m = re.search(r"0x([0-9a-fA-F]+)", s)
            if m:
                info["class"] = int(m.group(1), 16)
        elif low == "uuid":
            m = re.search(r"([0-9a-fA-F]{8})-[0-9a-fA-F]{4}-", s)
            if m:
                uuids.add(m.group(1).lower())
    major = ((info["class"] or 0) >> 8) & 0x1F
    info["audio"] = major == 0x04 or bool(uuids & _BT_AUDIO_UUIDS)
    return info


def _bt_info(addr: str) -> tuple[dict | None, list[str]]:
    r = core.run(["bluetoothctl", "info", addr], timeout=4.0)
    if r.rc != 0 or "Device " not in r.out:
        return None, [f"bluetoothctl info {addr} failed: {r.err_short or ('rc=%d' % r.rc)}"]
    return _bt_parse_info(r.out), []


def _bt_show() -> tuple[dict | None, list[str]]:
    """Return ({powered, discoverable}, warnings); None means bluetoothctl/controller unavailable."""
    warnings: list[str] = []
    if core.which("bluetoothctl") is None:
        warnings.append("bluetoothctl not available (bluez) — Bluetooth status unavailable")
        return None, warnings
    r = core.run(["bluetoothctl", "show"], timeout=4.0)
    if r.rc != 0 or "Powered:" not in r.out:
        warnings.append("Bluetooth service unavailable (bluetoothctl show failed)")
        return None, warnings
    info = _bt_parse_show(r.out)
    if info["powered"] is None:
        warnings.append("Bluetooth service unavailable (bluetoothctl show failed)")
        return None, warnings
    return info, warnings


def _bt_lists(powered: bool | None) -> tuple[dict[str, str], dict[str, str], list[str]]:
    warnings: list[str] = []
    connected: dict[str, str] = {}
    paired: dict[str, str] = {}

    r = core.run(["bluetoothctl", "devices", "Connected"], timeout=4.0)
    if r.rc == 0:
        connected = _bt_parse_devices(r.out)
    elif powered is not None:
        warnings.append(f"bluetoothctl devices Connected failed: {r.err_short or ('rc=%d' % r.rc)}")

    r2 = core.run(["bluetoothctl", "devices", "Paired"], timeout=4.0)
    if r2.rc == 0:
        paired = _bt_parse_devices(r2.out)
    elif powered is not None:
        warnings.append(f"bluetoothctl devices Paired failed: {r2.err_short or ('rc=%d' % r2.rc)}")
    return connected, paired, warnings


def bluetooth_info(details: bool = False) -> tuple[dict, list[str]]:
    """{powered, discoverable, devices:[{name,addr,connected,paired}], connected:[{name,addr}],
    connected_count, paired_count}. details=True adds classic/LE bond flags + audio flag."""
    warnings: list[str] = []
    show, w = _bt_show()
    warnings += w
    if show is None:
        return {"powered": False, "discoverable": None, "devices": [], "connected": [],
                "connected_count": 0, "paired_count": 0}, warnings

    powered = bool(show.get("powered"))
    connected, paired, w = _bt_lists(powered)
    warnings += w

    devices: dict[str, dict] = {}
    for addr, name in paired.items():
        devices[addr] = {"name": name, "addr": addr, "connected": addr in connected, "paired": True}
    for addr, name in connected.items():
        if addr in devices:
            devices[addr]["connected"] = True
            if devices[addr]["name"] == addr and name != addr:
                devices[addr]["name"] = name
        else:
            devices[addr] = {"name": name, "addr": addr, "connected": True, "paired": False}

    if details:
        for dev in devices.values():
            if not dev["paired"]:
                continue
            parsed, w = _bt_info(dev["addr"])
            warnings += w
            if parsed is None:
                continue
            dev["audio"] = parsed["audio"]
            for key in ("bredr_paired", "bredr_connected", "le_paired", "le_connected"):
                dev[key] = parsed[key]

    ordered = sorted(devices.values(),
                     key=lambda d: (not d["connected"], str(d["name"]).lower(), d["addr"]))
    return {
        "powered": powered,
        "discoverable": show.get("discoverable"),
        "devices": ordered,
        "connected": [{"name": d["name"], "addr": d["addr"]} for d in ordered if d["connected"]],
        "connected_count": sum(1 for d in ordered if d["connected"]),
        "paired_count": sum(1 for d in ordered if d["paired"]),
    }, warnings


# ---------------------------------------------------------------- speed test (Cloudflare)

SPEEDTEST_SERVER = "speed.cloudflare.com"
SPEEDTEST_DOWN_URL = "https://speed.cloudflare.com/__down?bytes=5000000"
SPEEDTEST_UP_URL = "https://speed.cloudflare.com/__up"
SPEEDTEST_LAT_URL = "https://speed.cloudflare.com/__down?bytes=0"
SPEEDTEST_DOWN_BYTES = 5_000_000
SPEEDTEST_UP_BYTES = 1_000_000
SPEEDTEST_TIMEOUT = 25.0
SPEEDTEST_LAT_TIMEOUT = 10.0


def _speedtest_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _speedtest_err(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, BaseException):
            return f"{type(reason).__name__}: {reason}"
        return str(reason)
    return f"{type(exc).__name__}: {exc}"


def _speedtest_fetch(opener: Any, url: str, *, data: bytes | None = None,
                     method: str = "GET", timeout: float = SPEEDTEST_TIMEOUT) -> bytes:
    """One HTTP round-trip against the speed endpoint; raises on DNS/HTTP/timeout errors."""
    headers = {"User-Agent": f"arch-c2/{core.VERSION} (archctl network speedtest)"}
    if data is not None:
        headers["Content-Type"] = "application/octet-stream"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with opener.open(req, timeout=timeout) as resp:
        chunks: list[bytes] = []
        while True:
            chunk = resp.read(64 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)


def speedtest(opener: Any = None) -> tuple[dict, list[str]]:
    """Measure download/upload throughput and latency against Cloudflare.

    Returns (data, warnings). Never raises on network failures: a failed probe
    leaves its metric null and appends a warning. `opener` is injectable for
    tests (defaults to urllib.request.build_opener()).
    """
    warnings: list[str] = []
    started = time.monotonic()
    op = opener if opener is not None else urllib.request.build_opener()
    download_mbps: float | None = None
    upload_mbps: float | None = None
    latency_ms: float | None = None
    download_bytes = 0
    upload_bytes = 0

    # Latency: median of 3 tiny GETs (bytes=0).
    samples: list[float] = []
    for _ in range(3):
        t0 = time.monotonic()
        try:
            _speedtest_fetch(op, SPEEDTEST_LAT_URL, timeout=SPEEDTEST_LAT_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 - probe must degrade to a warning
            warnings.append(f"latency probe failed: {_speedtest_err(exc)}")
            break
        samples.append((time.monotonic() - t0) * 1000.0)
    if samples:
        latency_ms = round(statistics.median(samples), 1)

    # Download: GET 5 MB, wall time of the whole body read.
    t0 = time.monotonic()
    try:
        body = _speedtest_fetch(op, SPEEDTEST_DOWN_URL, timeout=SPEEDTEST_TIMEOUT)
        elapsed = max(1e-6, time.monotonic() - t0)
        download_bytes = len(body)
        if download_bytes > 0:
            download_mbps = round(download_bytes * 8 / elapsed / 1e6, 1)
        else:
            warnings.append("download probe returned no bytes")
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"download probe failed: {_speedtest_err(exc)}")

    # Upload: POST 1 MB of zeros, wall time of the request.
    payload = b"\x00" * SPEEDTEST_UP_BYTES
    t0 = time.monotonic()
    try:
        _speedtest_fetch(op, SPEEDTEST_UP_URL, data=payload, method="POST",
                         timeout=SPEEDTEST_TIMEOUT)
        elapsed = max(1e-6, time.monotonic() - t0)
        upload_bytes = len(payload)
        upload_mbps = round(upload_bytes * 8 / elapsed / 1e6, 1)
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"upload probe failed: {_speedtest_err(exc)}")

    data = {
        "download_mbps": download_mbps,
        "upload_mbps": upload_mbps,
        "latency_ms": latency_ms,
        "server": SPEEDTEST_SERVER,
        "download_bytes": download_bytes,
        "upload_bytes": upload_bytes,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "checked_at": _speedtest_utc_now(),
    }
    return data, warnings


# ---------------------------------------------------------------- status assembly

def collect_status() -> tuple[dict, list[str]]:
    warnings: list[str] = []
    interfaces, w = collect_interfaces()
    warnings += w
    default_iface, w = get_default_iface()
    warnings += w
    dns, w = get_dns()
    warnings += w
    dns_posture, w = get_dns_posture(default_iface)
    warnings += [msg for msg in w if msg not in warnings]
    endpoint_ip = vpn_endpoint_ip()
    vpn = vpn_info(interfaces, default_iface, dns, endpoint_ip)
    for iface in interfaces:
        for key in ("mac_permanent", "mac_is_permanent", "nm_uuid", "mac_policy"):
            iface.setdefault(key, None)
    leak = collect_leak(interfaces, bool(vpn.get("active")))
    rows, w = ss_rows()
    warnings += w
    listening = sum(1 for r in rows if r.get("direction") == "listen")
    established = sum(1 for r in rows if r.get("state") == "ESTAB")
    wifi, w = wifi_summary(interfaces)
    warnings += w
    bt, w = bluetooth_info()
    warnings += w
    rx_bps, tx_bps = _net_rates(default_iface, 0.2)

    data = {
        "interfaces": interfaces,
        "default_iface": default_iface,
        "vpn": vpn,
        "dns": dns,
        "dns_posture": dns_posture,
        "leak": leak,
        "wifi": {k: wifi.get(k) for k in ("connected", "ssid", "iface", "signal")},
        "bluetooth": {"powered": bool(bt.get("powered")), "connected": bt.get("connected") or []},
        "counts": {"listening": listening, "established": established},
        "rx_bps": rx_bps,
        "tx_bps": tx_bps,
    }
    return data, warnings


# ---------------------------------------------------------------- text renderers

def _status_text(d: dict) -> str:
    lines = [f"Default route: {d.get('default_iface') or 'none'}   DNS: {', '.join(d.get('dns') or []) or 'n/a'}"]
    posture = d.get("dns_posture") or {}
    if posture.get("available"):
        lines.append(f"DNS posture: DoT {posture.get('dns_over_tls') or 'unknown'} · "
                     f"DNSSEC {posture.get('dnssec') or 'unknown'} · "
                     f"via {posture.get('link') or 'global'}")
    vpn = d.get("vpn") or {}
    if vpn.get("active"):
        lines.append(f"VPN: active via {vpn.get('iface') or '?'}")
    else:
        lines.append("VPN: inactive")
    leak = d.get("leak") or {}
    if leak:
        verdict = str(leak.get("verdict") or "unknown")
        verdict_labels = {"ok": "VPN OK", "leak": "LEAK", "blocked": "BLOCKED",
                          "vpn-off": "VPN OFF", "unknown": "LEAK ?"}
        egress = leak.get("egress") or {}
        eg_dev = egress.get("dev") or "?"
        eg_src = egress.get("src")
        egress_part = f"{eg_dev} {eg_src}" if eg_src else str(eg_dev)
        dns_kind = (leak.get("dns") or {}).get("kind") or "unknown"
        leak_line = (f"Leak check: {verdict_labels.get(verdict, verdict)} · "
                     f"egress {egress_part} · DNS {dns_kind}")
        if vpn.get("endpoint_ip"):
            leak_line += f" · endpoint {vpn.get('endpoint_ip')}"
        lines.append(leak_line)
    lines.append("Interfaces:")
    for i in d.get("interfaces") or []:
        addrs = ", ".join(i.get("addresses") or [])
        mac = i.get("mac")
        mac_part = ""
        if mac:
            mac_part = f"  {mac}" + (" RANDOM" if i.get("mac_randomized") else "")
            if i.get("type") == "wireless":
                policy = i.get("mac_policy") or "default"
                permanent = i.get("mac_permanent") or "unknown"
                mac_part += f" · policy {policy} · permanent {permanent}"
        lines.append(f"  {i.get('name'):<14} {i.get('type'):<8} {i.get('state'):<8} {addrs}{mac_part}")
    wifi = d.get("wifi") or {}
    if wifi.get("connected"):
        lines.append(f"Wi-Fi: {wifi.get('ssid')} ({wifi.get('iface')}) signal {wifi.get('signal')}")
    else:
        lines.append(f"Wi-Fi: not connected ({wifi.get('iface') or 'no iface'})")
    bt = d.get("bluetooth") or {}
    conn = ", ".join(str(c.get("name")) for c in (bt.get("connected") or []))
    lines.append(f"Bluetooth: {'on' if bt.get('powered') else 'off'}" + (f" · connected: {conn}" if conn else ""))
    c = d.get("counts") or {}
    lines.append(f"Listening: {c.get('listening', 0)} · established: {c.get('established', 0)} · "
                 f"rx {core.human_rate(d.get('rx_bps'))} · tx {core.human_rate(d.get('tx_bps'))}")
    return "\n".join(lines)


def _connections_text(conns: list[dict], counts: dict) -> str:
    lines = [f"{counts['total']} sockets — in {counts['in']} · out {counts['out']} · "
             f"listen {counts['listen']} · local {counts['local']}"]
    for c in conns[:40]:
        proc = f" {c['process']}[{c['pid']}]" if c.get("process") else ""
        rate = ""
        if c.get("rx_bps") is not None or c.get("tx_bps") is not None:
            rate = f"  ↓{core.human_rate(c.get('rx_bps'))} ↑{core.human_rate(c.get('tx_bps'))}"
        lines.append(f"  {c['proto']:<4} {c['state']:<9} {c['direction']:<6} "
                     f"{fmt_endpoint(c['local_addr'], c['local_port'])} -> "
                     f"{fmt_endpoint(c['remote_addr'], c['remote_port'])}{proc}{rate}")
    if len(conns) > 40:
        lines.append(f"  … {len(conns) - 40} more")
    return "\n".join(lines)


def _wifi_text(d: dict) -> str:
    lines = []
    if d.get("connected"):
        lines.append(f"Connected: {d.get('ssid')} ({d.get('iface')}) signal {d.get('signal')}")
    else:
        lines.append(f"Not connected ({d.get('iface') or 'no Wi-Fi interface'})")
    nets = d.get("networks") or []
    if nets:
        lines.append(f"{len(nets)} network(s):")
        for n in nets[:25]:
            lines.append(f"  {n.get('ssid'):<32} {str(n.get('signal')):>3}%  {n.get('security') or 'open':<12} {n.get('rate') or ''}".rstrip())
    return "\n".join(lines)


def _bluetooth_text(d: dict) -> str:
    lines = [f"Bluetooth powered: {'yes' if d.get('powered') else 'no'}"]
    devices = d.get("devices") or []
    if devices:
        lines.append(f"{len(devices)} device(s):")
        for dev in devices:
            flags = []
            if dev.get("connected"):
                flags.append("connected")
            if dev.get("paired"):
                flags.append("paired")
                if dev.get("audio") and dev.get("bredr_paired") is False:
                    flags.append("LE-only, no A2DP")
            lines.append(f"  {dev.get('name')} [{dev.get('addr')}] {', '.join(flags)}")
    return "\n".join(lines)


def _speedtest_text(d: dict) -> str:
    def fmt(value: Any, unit: str) -> str:
        return f"{value:.1f} {unit}" if isinstance(value, (int, float)) else "n/a"

    return (f"Speed test ({d.get('server')}) — "
            f"down {fmt(d.get('download_mbps'), 'Mbit/s')} · "
            f"up {fmt(d.get('upload_mbps'), 'Mbit/s')} · "
            f"latency {fmt(d.get('latency_ms'), 'ms')}")


# ---------------------------------------------------------------- handlers

@core.command("network status", help="Interfaces, default route, DNS, VPN, Wi-Fi, Bluetooth, socket counts and traffic rates.")
def cmd_status(argv: list[str], opts: dict) -> dict:
    p = core.parser("network status", "Show network interfaces, routes, DNS, VPN, Wi-Fi, Bluetooth and socket counts.")
    p.parse_args(argv)
    data, warnings = collect_status()
    return core.result(data, warnings=warnings, text=_status_text(data))


def _rate_key(conn: dict) -> str:
    pid = conn.get("pid")
    return (f"{conn.get('proto')}|{conn.get('local_addr')}:{conn.get('local_port')}|"
            f"{conn.get('remote_addr')}:{conn.get('remote_port')}|{pid if pid is not None else ''}")


@core.command("network connections", help="List TCP/UDP sockets from ss -H -tunapi (TCP byte counters + rate; no root).")
def cmd_connections(argv: list[str], opts: dict) -> dict:
    """List TCP/UDP sockets from ss -H -tunapi (TCP byte counters + rate; no root)."""
    p = core.parser("network connections", "List TCP/UDP sockets from `ss -H -tunapi` with direction, process and TCP byte counters/rates (no root).")
    p.parse_args(argv)
    rows, warnings = ss_rows()

    prev = core.cache_get(RATES_CACHE_KEY)
    prev_sockets = prev.get("sockets") if isinstance(prev, dict) and isinstance(prev.get("sockets"), dict) else {}
    elapsed = core.cache_age(RATES_CACHE_KEY)

    counts = {"total": 0, "in": 0, "out": 0, "listen": 0, "local": 0}
    conns: list[dict] = []
    for row in rows:
        direction = row.get("direction") if row.get("direction") in ("in", "out", "listen", "local") else "out"
        counts["total"] += 1
        counts[direction] += 1
        sent = row.get("bytes_sent")
        recv = row.get("bytes_received")
        conn = {
            "proto": row["proto"],
            "local_addr": row["local_addr"],
            "local_port": int(row.get("local_port") or 0),
            "remote_addr": row["remote_addr"],
            "remote_port": int(row.get("remote_port") or 0),
            "state": row["state"],
            "pid": row.get("pid"),
            "process": row.get("process"),
            "direction": direction,
            "bytes_sent": sent,
            "bytes_received": recv,
            "rx_bps": None,
            "tx_bps": None,
        }
        key = _rate_key(conn)
        if sent is not None and recv is not None and elapsed is not None and elapsed >= 1.0:
            prior = prev_sockets.get(key)
            if isinstance(prior, (list, tuple)) and len(prior) >= 2:
                try:
                    prev_sent, prev_recv = int(prior[0]), int(prior[1])
                except (TypeError, ValueError):
                    prev_sent = prev_recv = None
                if prev_sent is not None and prev_recv is not None:
                    d_sent = sent - prev_sent
                    d_recv = recv - prev_recv
                    if d_sent >= 0 and d_recv >= 0:
                        conn["tx_bps"] = round(d_sent / elapsed)
                        conn["rx_bps"] = round(d_recv / elapsed)
        conns.append(conn)

    snapshot = {
        _rate_key(c): [c["bytes_sent"], c["bytes_received"]]
        for c in conns
        if c["bytes_sent"] is not None and c["bytes_received"] is not None
    }
    if snapshot:
        core.cache_put(RATES_CACHE_KEY, {"sockets": snapshot})

    data = {"connections": conns, "counts": counts}
    return core.result(data, warnings=warnings, text=_connections_text(conns, counts))


@core.command("network wifi", help="Wi-Fi status and nearby networks (nmcli); --scan forces a rescan.")
def cmd_wifi(argv: list[str], opts: dict) -> dict:
    p = core.parser("network wifi", "List Wi-Fi networks from NetworkManager (nmcli).")
    p.add_argument("--scan", action="store_true", help="force a rescan (--rescan yes; may need polkit)")
    args = p.parse_args(argv)

    warnings: list[str] = []
    data: dict[str, Any] = {"connected": False, "ssid": None, "iface": None,
                            "signal": None, "networks": []}
    if core.which("nmcli") is None:
        warnings.append("nmcli not available (NetworkManager)")
        data["iface"] = _first_wireless_iface()
        return core.result(data, warnings=warnings, text=_wifi_text(data))

    rows, w = _nmcli_wifi_rows(scan=bool(args.scan))
    warnings += w
    rows = _dedupe_wifi(rows)
    active = next((r for r in rows if r.get("in_use")), None)
    if active:
        data["connected"] = True
        data["ssid"] = active.get("ssid")
        data["signal"] = active.get("signal")
    data["iface"] = _wifi_iface_from_nmcli() or _first_wireless_iface()

    networks = [
        {"ssid": r["ssid"], "signal": r.get("signal"), "security": r.get("security") or "",
         "rate": r.get("rate") or ""}
        for r in rows if r.get("ssid")
    ]
    networks.sort(key=lambda n: (-(n["signal"] if n["signal"] is not None else -1), str(n["ssid"]).lower()))
    data["networks"] = networks
    return core.result(data, warnings=warnings, text=_wifi_text(data))


@core.command("network bluetooth", help="Bluetooth adapter state and paired/connected devices (bluetoothctl); includes classic/LE bond flags.")
def cmd_bluetooth(argv: list[str], opts: dict) -> dict:
    p = core.parser("network bluetooth", "Show Bluetooth adapter power and paired/connected devices.")
    p.parse_args(argv)
    info, warnings = bluetooth_info(details=True)
    data = {"powered": bool(info.get("powered")), "devices": info.get("devices") or []}
    return core.result(data, warnings=warnings, text=_bluetooth_text(data))


def bluetooth_repair(addr_in: str) -> tuple[dict, list[str]]:
    """Re-bond a paired audio device over BR/EDR (guided: device must be in pairing mode).

    Refuses unless the device is paired audio with no classic bond. argv-only, no shell:
    disconnect -> remove -> scan bredr -> pair -> trust -> connect -> verify.
    """
    warnings: list[str] = []
    addr = addr_in.strip().upper()
    if not _BT_ADDR_RE.match(addr):
        return {"ok": False, "addr": addr_in, "error": "invalid Bluetooth address"}, warnings
    if core.which("bluetoothctl") is None:
        return {"ok": False, "addr": addr, "error": "bluetoothctl not available"}, warnings
    info, w = _bt_info(addr)
    warnings += w
    if info is None:
        return {"ok": False, "addr": addr, "error": "device not found"}, warnings
    if not info.get("paired") or not info.get("audio"):
        return {"ok": False, "addr": addr, "error": "not a paired audio device"}, warnings
    if info.get("bredr_paired"):
        return {"ok": False, "addr": addr, "error": "classic bond already present — nothing to repair"}, warnings

    steps: list[dict] = []

    def step(argv: list[str], timeout: float) -> core.CmdResult:
        r = core.run(argv, timeout=timeout)
        rec = {"argv": argv, "rc": r.rc}
        if r.rc != 0 and r.err_short:
            rec["error"] = r.err_short
        steps.append(rec)
        return r

    step(["bluetoothctl", "disconnect", addr], 6.0)
    r = step(["bluetoothctl", "remove", addr], 6.0)
    if r.rc != 0:
        return {"ok": False, "addr": addr, "error": "remove failed", "steps": steps}, warnings
    r = step(["bluetoothctl", "--timeout", "15", "scan", "bredr"], 22.0)
    if r.rc != 0:
        return {"ok": False, "addr": addr, "steps": steps,
                "error": "bredr scan failed — bond removed, re-pair from Bluetooth settings"}, warnings
    r = step(["bluetoothctl", "pair", addr], 20.0)
    if r.rc != 0:
        return {"ok": False, "addr": addr, "steps": steps,
                "error": "pair failed — put the device in pairing mode and retry"}, warnings
    step(["bluetoothctl", "trust", addr], 6.0)
    step(["bluetoothctl", "connect", addr], 15.0)

    after, w = _bt_info(addr)
    warnings += w
    ok = bool(after and after.get("bredr_paired") and after.get("connected"))
    data = {
        "ok": ok, "addr": addr, "steps": steps,
        "verified": {"bredr_paired": (after or {}).get("bredr_paired"),
                     "connected": (after or {}).get("connected")},
    }
    if not ok:
        data["error"] = "classic bond not verified after repair"
    return data, warnings


@core.command("network bluetooth repair", help="Re-bond a paired audio device over classic Bluetooth (put it in pairing mode first).")
def cmd_bluetooth_repair(argv: list[str], opts: dict) -> dict:
    p = core.parser("network bluetooth repair", "Re-bond a paired audio device over classic Bluetooth.")
    p.add_argument("--addr", required=True, help="Bluetooth address (AA:BB:CC:DD:EE:FF)")
    args = p.parse_args(argv)
    data, warnings = bluetooth_repair(args.addr)
    text = (f"repaired {data.get('addr')}: classic bond verified" if data.get("ok")
            else f"repair failed: {data.get('error', 'unknown')}")
    return core.result(data, warnings=warnings, text=text)


@core.command("network speedtest", help="Measure download/upload throughput and latency against Cloudflare (speed.cloudflare.com).")
def cmd_speedtest(argv: list[str], opts: dict) -> dict:
    p = core.parser("network speedtest", "Measure download/upload throughput and latency against Cloudflare.")
    p.parse_args(argv)
    data, warnings = speedtest()
    return core.result(data, warnings=warnings, text=_speedtest_text(data))
