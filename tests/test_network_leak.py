"""Tests for the `network status` egress/DNS leak check.

Run from repo root:  python3 -m unittest discover -s tests -p 'test_network_leak.py' -v
No host probes are executed: core.run is patched with an argv router.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

from archc2 import core  # noqa: E402
from archc2.commands import network  # noqa: E402


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


# Host ground truth for `ip -d -j link` info_kinds.
LINK_KINDS_JSON = json.dumps([
    {"ifname": "lo", "linkinfo": {"info_kind": ""}},
    {"ifname": "pvpnksintrf0", "linkinfo": {"info_kind": "dummy"}},
    {"ifname": "proton0", "linkinfo": {"info_kind": "wireguard"}},
    {"ifname": "docker0", "linkinfo": {"info_kind": "bridge"}},
    {"ifname": "wwan0", "linkinfo": {"info_kind": "wwan"}},
    {"ifname": "wlan0"},
    {"ifname": "enp0s31f6", "linkinfo": {"info_kind": ""}},
])

INTERFACES = [
    {"name": "wlan0", "type": "wireless"},
    {"name": "enp0s31f6", "type": "ethernet"},
    {"name": "proton0", "type": "tunnel"},
    {"name": "pvpnksintrf0", "type": "tunnel"},
    {"name": "docker0", "type": "docker"},
    {"name": "wwan0", "type": "other"},
    {"name": "lo", "type": "loopback"},
]

ROUTE_EGRESS = "1.1.1.1 dev proton0 table 245447468 src 10.2.0.2 uid 1000\n    cache\n"
ROUTE_DNS_VPN = "10.2.0.1 dev proton0 table 245447468 src 10.2.0.2 uid 1000\n    cache\n"
ROUTE_DNS_PHYSICAL = "9.9.9.9 dev wlan0 src 192.168.1.91 uid 1000\n    cache\n"

# Host-like resolvectl status; fallback servers must be ignored.
RESOLVECTL_FULL = """Global
           Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
    resolv.conf mode: foreign
  Current DNS Server: 10.2.0.1
         DNS Servers: 10.2.0.1
Fallback DNS Servers: 9.9.9.9#dns.quad9.net 2620:fe::9#dns.quad9.net

Link 5 (wlan0)
    Current Scopes: none
     Default Route: no

Link 8 (proton0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 10.2.0.1
       DNS Servers: 10.2.0.1
        DNS Domain: ~.
     Default Route: yes
"""


def router(overrides: dict | None = None):
    """Build an argv router for core.run; returns (fake_run, calls)."""
    routes: dict[tuple[str, ...], core.CmdResult | None] = {
        ("ip", "-d", "-j", "link"): R(0, LINK_KINDS_JSON),
        ("ip", "route", "get", "1.1.1.1"): R(0, ROUTE_EGRESS),
        ("ip", "route", "get", "10.2.0.1"): R(0, ROUTE_DNS_VPN),
        ("ip", "route", "get", "9.9.9.9"): R(0, ROUTE_DNS_PHYSICAL),
        ("resolvectl", "status"): R(0, RESOLVECTL_FULL),
    }
    routes.update(overrides or {})
    calls: list[tuple[str, ...]] = []

    def fake(argv, timeout=5.0, **kwargs):
        key = tuple(str(a) for a in argv)
        calls.append(key)
        entry = routes.get(key)
        if entry is None:
            return R(1, "", "unexpected command: " + " ".join(key))
        return entry() if callable(entry) else entry

    return fake, calls


def run_leak(interfaces=None, vpn_active=True, sections=None, overrides=None):
    fake, calls = router(overrides)
    with mock.patch.object(core, "run", side_effect=fake):
        result = network.collect_leak(
            INTERFACES if interfaces is None else interfaces,
            vpn_active, sections)
    return result, calls


class ClassifyTests(unittest.TestCase):
    KINDS = {
        "proton0": "wireguard", "tun0": "tun", "vti0": "vti",
        "ip6tnl0": "ip6tnl", "ppp0": "ppp", "pvpnksintrf0": "dummy",
        "docker0": "bridge", "wwan0": "wwan",
    }
    TYPES = {
        "wlan0": "wireless", "enp0s31f6": "ethernet", "proton0": "tunnel",
        "pvpnksintrf0": "tunnel", "docker0": "docker", "wwan0": "other",
        "lo": "loopback",
    }

    def test_vpn_link_kinds(self):
        for dev in ("proton0", "tun0", "vti0", "ip6tnl0", "ppp0"):
            self.assertEqual(network.classify(dev, self.KINDS, self.TYPES), "vpn", dev)

    def test_dummy_is_blocked(self):
        self.assertEqual(network.classify("pvpnksintrf0", self.KINDS, self.TYPES), "blocked")

    def test_physical_interface_types(self):
        self.assertEqual(network.classify("wlan0", self.KINDS, self.TYPES), "physical")
        self.assertEqual(network.classify("enp0s31f6", self.KINDS, self.TYPES), "physical")

    def test_bridge_and_other_are_unknown(self):
        self.assertEqual(network.classify("docker0", self.KINDS, self.TYPES), "unknown")
        self.assertEqual(network.classify("wwan0", self.KINDS, self.TYPES), "unknown")
        self.assertEqual(network.classify("lo", self.KINDS, self.TYPES), "unknown")

    def test_none_empty_unmapped_are_unknown(self):
        self.assertEqual(network.classify(None, self.KINDS, self.TYPES), "unknown")
        self.assertEqual(network.classify("", self.KINDS, self.TYPES), "unknown")
        self.assertEqual(network.classify("unknown0", self.KINDS, self.TYPES), "unknown")
        self.assertEqual(network.classify("proton0"), "unknown")
        self.assertEqual(network.classify("wlan0", {"wlan0": ""}, self.TYPES), "physical")
        self.assertEqual(network.classify("wlan0", {}, {"wlan0": "wireless"}), "physical")

    def test_kind_wins_over_interface_type(self):
        self.assertEqual(
            network.classify("pvpnksintrf0", self.KINDS, {"pvpnksintrf0": "wireless"}),
            "blocked")
        self.assertEqual(
            network.classify("proton0", self.KINDS, {"proton0": "ethernet"}), "vpn")


class LinkKindsParsingTests(unittest.TestCase):
    def test_parse_host_kinds(self):
        self.assertEqual(
            network._parse_link_kinds(LINK_KINDS_JSON),
            {"lo": "", "pvpnksintrf0": "dummy", "proton0": "wireguard",
             "docker0": "bridge", "wwan0": "wwan", "wlan0": "", "enp0s31f6": ""},
        )

    def test_slave_kind_fallback(self):
        text = json.dumps([{"ifname": "br0", "linkinfo": {"info_slave_kind": "bridge"}}])
        self.assertEqual(network._parse_link_kinds(text), {"br0": "bridge"})

    def test_invalid_json_is_empty(self):
        self.assertEqual(network._parse_link_kinds("not json"), {})
        self.assertEqual(network._parse_link_kinds(""), {})
        self.assertEqual(network._parse_link_kinds("{}"), {})


class EgressTests(unittest.TestCase):
    def test_parse_route_get_first_line_only(self):
        self.assertEqual(
            network._parse_route_get(ROUTE_EGRESS), ("proton0", "10.2.0.2"))
        text = "1.1.1.1 dev wlan0 src 192.168.1.91 uid 1000\n    cache dev proton0\n"
        self.assertEqual(network._parse_route_get(text), ("wlan0", "192.168.1.91"))
        self.assertEqual(network._parse_route_get("1.1.1.1 dev wlan0 uid 1000"),
                         ("wlan0", None))
        self.assertEqual(network._parse_route_get(""), (None, None))

    def test_egress_vpn(self):
        leak, calls = run_leak()
        self.assertEqual(leak["egress"], {
            "dev": "proton0", "src": "10.2.0.2", "kind": "vpn", "probe": "1.1.1.1"})
        self.assertIn(("ip", "route", "get", "1.1.1.1"), calls)

    def test_egress_physical_verdict_leak(self):
        leak, _ = run_leak(overrides={
            ("ip", "route", "get", "1.1.1.1"): R(
                0, "1.1.1.1 dev wlan0 src 192.168.1.91 uid 1000\n"),
        })
        self.assertEqual(leak["egress"]["dev"], "wlan0")
        self.assertEqual(leak["egress"]["src"], "192.168.1.91")
        self.assertEqual(leak["egress"]["kind"], "physical")
        self.assertEqual(leak["verdict"], "leak")

    def test_egress_blocked_verdict_blocked(self):
        leak, _ = run_leak(overrides={
            ("ip", "route", "get", "1.1.1.1"): R(
                0, "1.1.1.1 dev pvpnksintrf0 src 100.85.0.1 uid 1000\n"),
        })
        self.assertEqual(leak["egress"]["kind"], "blocked")
        self.assertEqual(leak["dns"]["kind"], "ok")
        self.assertEqual(leak["verdict"], "blocked")

    def test_egress_command_failure_is_unknown(self):
        leak, calls = run_leak(overrides={
            ("ip", "route", "get", "1.1.1.1"): R(2, "", "RTNETLINK answers: Network is unreachable"),
        })
        self.assertEqual(leak["egress"], {
            "dev": None, "src": None, "kind": "unknown", "probe": "1.1.1.1"})
        self.assertEqual(leak["dns"]["kind"], "ok")
        self.assertEqual(leak["verdict"], "unknown")
        self.assertIn(("ip", "route", "get", "1.1.1.1"), calls)

    def test_egress_empty_output_is_unknown(self):
        leak, _ = run_leak(overrides={("ip", "route", "get", "1.1.1.1"): R(0, "")})
        self.assertEqual(leak["egress"]["kind"], "unknown")
        self.assertEqual(leak["verdict"], "unknown")


class DnsCollectionTests(unittest.TestCase):
    DNS_TEXT = """Global
  Current DNS Server: 10.2.0.1
         DNS Servers: 10.2.0.1 9.9.9.9#dns.quad9.net
Fallback DNS Servers: 1.1.1.1#one.one.one.one

Link 2 (eth0)
       DNS Servers: 9.9.9.9 2620:fe::9#dns.quad9.net ::1
"""

    def test_suffix_ipv6_fallback_excluded_dedupe(self):
        sections = network._parse_resolvectl(self.DNS_TEXT)
        self.assertEqual(
            network._dns_servers_from_sections(sections),
            ["10.2.0.1", "9.9.9.9", "2620:fe::9", "::1"],
        )
        self.assertNotIn("1.1.1.1", network._dns_servers_from_sections(sections))

    def test_ipv6_loopback_is_stub_without_route_probe(self):
        text = """Global
         DNS Servers: ::1 10.2.0.1
"""
        sections = network._parse_resolvectl(text)
        leak, calls = run_leak(sections=sections)
        self.assertEqual(leak["dns"]["servers"], [
            {"server": "::1", "dev": None, "kind": "stub"},
            {"server": "10.2.0.1", "dev": "proton0", "kind": "vpn"},
        ])
        self.assertEqual(leak["dns"]["kind"], "ok")
        self.assertNotIn(("ip", "route", "get", "::1"), calls)

    def test_ipv4_loopback_is_stub(self):
        sections = network._parse_resolvectl("Global\n  Current DNS Server: 127.0.0.53\n")
        leak, calls = run_leak(sections=sections)
        self.assertEqual(leak["dns"]["servers"],
                         [{"server": "127.0.0.53", "dev": None, "kind": "stub"}])
        self.assertEqual(leak["dns"]["kind"], "stub")
        self.assertEqual(leak["verdict"], "ok")
        self.assertFalse(any(c == ("ip", "route", "get", "127.0.0.53") for c in calls))

    def test_all_sections_including_links_are_read(self):
        text = """Global
  Current DNS Server: 10.2.0.1

Link 3 (wlan0)
         DNS Servers: 9.9.9.9
"""
        sections = network._parse_resolvectl(text)
        self.assertEqual(network._dns_servers_from_sections(sections),
                         ["10.2.0.1", "9.9.9.9"])
        leak, _ = run_leak(sections=sections)
        self.assertEqual(leak["dns"]["servers"], [
            {"server": "10.2.0.1", "dev": "proton0", "kind": "vpn"},
            {"server": "9.9.9.9", "dev": "wlan0", "kind": "physical"},
        ])
        self.assertEqual(leak["dns"]["kind"], "leak")
        self.assertEqual(leak["verdict"], "leak")

    def test_dns_server_route_failure_is_unknown(self):
        sections = network._parse_resolvectl("Global\n         DNS Servers: 8.8.8.8\n")
        leak, _ = run_leak(sections=sections, overrides={
            ("ip", "route", "get", "8.8.8.8"): R(2, "", "unreachable"),
        })
        self.assertEqual(leak["dns"]["servers"],
                         [{"server": "8.8.8.8", "dev": None, "kind": "unknown"}])
        self.assertEqual(leak["dns"]["kind"], "unknown")
        self.assertEqual(leak["verdict"], "unknown")


class DnsKindTests(unittest.TestCase):
    def test_empty_is_unknown(self):
        self.assertEqual(network._dns_kind([]), "unknown")

    def test_only_stub_is_stub(self):
        self.assertEqual(
            network._dns_kind([{"kind": "stub"}, {"kind": "stub"}]), "stub")

    def test_vpn_only_is_ok(self):
        self.assertEqual(network._dns_kind([{"kind": "vpn"}]), "ok")
        self.assertEqual(
            network._dns_kind([{"kind": "stub"}, {"kind": "vpn"}]), "ok")

    def test_any_physical_is_leak(self):
        self.assertEqual(network._dns_kind([{"kind": "physical"}]), "leak")
        self.assertEqual(
            network._dns_kind([{"kind": "vpn"}, {"kind": "physical"}]), "leak")

    def test_mixed_non_stub_is_unknown(self):
        self.assertEqual(
            network._dns_kind([{"kind": "vpn"}, {"kind": "unknown"}]), "unknown")
        self.assertEqual(
            network._dns_kind([{"kind": "vpn"}, {"kind": "blocked"}]), "unknown")
        self.assertEqual(
            network._dns_kind([{"kind": "blocked"}]), "unknown")


class VerdictTests(unittest.TestCase):
    def test_verdict_matrix(self):
        expected = {
            ("vpn", "ok"): "ok",
            ("vpn", "stub"): "ok",
            ("vpn", "leak"): "leak",
            ("vpn", "unknown"): "unknown",
            ("physical", "ok"): "leak",
            ("physical", "stub"): "leak",
            ("physical", "leak"): "leak",
            ("physical", "unknown"): "leak",
            ("blocked", "ok"): "blocked",
            ("blocked", "stub"): "blocked",
            ("blocked", "leak"): "leak",
            ("blocked", "unknown"): "blocked",
            ("unknown", "ok"): "unknown",
            ("unknown", "stub"): "unknown",
            ("unknown", "leak"): "leak",
            ("unknown", "unknown"): "unknown",
        }
        for (egress, dns), want in expected.items():
            self.assertEqual(network._leak_verdict(True, egress, dns), want,
                             (egress, dns))

    def test_vpn_off_precedence(self):
        for egress in ("vpn", "physical", "blocked", "unknown"):
            for dns in ("ok", "leak", "stub", "unknown"):
                self.assertEqual(network._leak_verdict(False, egress, dns), "vpn-off",
                                 (egress, dns))

    def test_collect_leak_vpn_off_precedence(self):
        leak, _ = run_leak(vpn_active=False, overrides={
            ("ip", "route", "get", "1.1.1.1"): R(
                0, "1.1.1.1 dev wlan0 src 192.168.1.91 uid 1000\n"),
        })
        self.assertIs(leak["vpn_active"], False)
        self.assertEqual(leak["egress"]["kind"], "physical")
        self.assertEqual(leak["verdict"], "vpn-off")


class HostPayloadTests(unittest.TestCase):
    def test_host_ground_truth_payload(self):
        leak, _ = run_leak(sections=None)
        self.assertEqual(leak, {
            "vpn_active": True,
            "egress": {"dev": "proton0", "src": "10.2.0.2", "kind": "vpn",
                       "probe": "1.1.1.1"},
            "dns": {"kind": "ok", "servers": [
                {"server": "10.2.0.1", "dev": "proton0", "kind": "vpn"},
            ]},
            "verdict": "ok",
        })

    def test_resolvectl_probe_runs_when_sections_not_passed(self):
        leak, calls = run_leak(sections=None)
        self.assertIn(("resolvectl", "status"), calls)
        self.assertEqual(leak["dns"]["kind"], "ok")

    def test_resolvectl_failure_gives_empty_dns_unknown(self):
        leak, _ = run_leak(sections=None, overrides={
            ("resolvectl", "status"): R(127, "", "resolvectl: command not found"),
        })
        self.assertEqual(leak["dns"], {"kind": "unknown", "servers": []})
        self.assertEqual(leak["verdict"], "unknown")

    def test_link_kinds_failure_degrades_silently(self):
        leak, _ = run_leak(overrides={("ip", "-d", "-j", "link"): R(1, "", "boom")})
        # No kind map: proton0 falls back to its interface type ("tunnel") -> unknown.
        self.assertEqual(leak["egress"]["dev"], "proton0")
        self.assertEqual(leak["egress"]["kind"], "unknown")
        self.assertEqual(leak["verdict"], "unknown")


if __name__ == "__main__":
    unittest.main()
