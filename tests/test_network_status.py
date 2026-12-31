"""Tests for `archctl network status` extras: resolver posture + interface MACs.

Run from repo root:  python3 -m unittest discover -s tests -p 'test_network_status.py' -v
No host probes are executed: core.run and the probe helpers are mocked.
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


# Real host `resolvectl status` shape (systemd 258, truncated): `Current DNS Server:`
# and `Fallback DNS Servers:` start at column 0 because the output is 18-col aligned.
RESOLVECTL_MODERN = """Global
           Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
    resolv.conf mode: foreign
  Current DNS Server: 10.2.0.1
         DNS Servers: 10.2.0.1
Fallback DNS Servers: 9.9.9.9#dns.quad9.net 2620:fe::9#dns.quad9.net
                      1.1.1.1#one.one.one.one
                      2606:4700:4700::1111#one.one.one.one 8.8.8.8#dns.google

Link 5 (wlan0)
    Current Scopes: none
         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
     Default Route: no

Link 8 (proton0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 10.2.0.1
       DNS Servers: 10.2.0.1
        DNS Domain: ~.
     Default Route: yes
"""

IP_ADDR_JSON = json.dumps([
    {"ifname": "lo", "link_type": "loopback", "flags": ["LOOPBACK", "UP"],
     "operstate": "UNKNOWN", "address": "00:00:00:00:00:00", "addr_info": []},
    {"ifname": "wwan0", "link_type": "none", "flags": ["POINTOPOINT", "NOARP"],
     "operstate": "DOWN", "addr_info": []},
    {"ifname": "enp0s31f6", "link_type": "ether", "flags": ["BROADCAST", "UP"],
     "operstate": "DOWN", "address": "8c:16:45:a1:ac:3e", "addr_info": []},
    {"ifname": "wlan0", "link_type": "ether", "flags": ["BROADCAST", "UP", "LOWER_UP"],
     "operstate": "UP", "address": "14:4f:8a:6f:77:aa",
     "addr_info": [{"family": "inet", "local": "192.168.1.91", "prefixlen": 24}]},
    {"ifname": "docker0", "link_type": "ether", "flags": ["BROADCAST", "UP"],
     "operstate": "DOWN", "address": "b6:c8:88:1b:0b:3e",
     "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}]},
    {"ifname": "pvpnksintrf0", "link_type": "ether", "flags": ["BROADCAST", "NOARP", "UP"],
     "operstate": "UNKNOWN", "address": "7e:e4:bb:c9:50:1d", "addr_info": []},
    {"ifname": "proton0", "link_type": "none", "flags": ["POINTOPOINT", "NOARP", "UP"],
     "operstate": "UNKNOWN", "addr_info": []},
])


class ResolvectlParserTests(unittest.TestCase):
    def test_output_shape_unchanged(self):
        sections = network._parse_resolvectl(RESOLVECTL_MODERN)
        self.assertTrue(sections)
        for sec in sections:
            self.assertEqual(set(sec), {"title", "link", "kv"})
            self.assertIsInstance(sec["kv"], dict)
            for vals in sec["kv"].values():
                self.assertIsInstance(vals, list)
        self.assertEqual([s["title"] for s in sections],
                         ["Global", "Link 5 (wlan0)", "Link 8 (proton0)"])
        self.assertEqual([s["link"] for s in sections], [False, True, True])

    def test_column_zero_fields_stay_in_their_section(self):
        sections = network._parse_resolvectl(RESOLVECTL_MODERN)
        proton0 = sections[-1]
        self.assertEqual(proton0["title"], "Link 8 (proton0)")
        self.assertEqual(proton0["kv"].get("Default Route"), ["yes"])
        self.assertEqual(proton0["kv"].get("DNS Servers"), ["10.2.0.1"])
        self.assertIn("Protocols", proton0["kv"])
        self.assertEqual(sections[0]["kv"].get("Fallback DNS Servers") is not None, True)


class PostureParsingTests(unittest.TestCase):
    def test_modern_protocols_global_and_links(self):
        sections = network._parse_resolvectl(RESOLVECTL_MODERN)
        posture = network._dns_posture_from_sections(sections, "wlan0")
        self.assertEqual(posture, {
            "available": True,
            "link": "proton0",
            "dns_over_tls": "no",
            "dnssec": "no/unsupported",
            "links": [
                {"name": "proton0", "dns_over_tls": "no", "dnssec": "no/unsupported"},
                {"name": "wlan0", "dns_over_tls": "no", "dnssec": "no/unsupported"},
            ],
        })

    def test_modern_protocols_signs_and_explicit_values(self):
        text = """Global
           Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported

Link 2 (eth0)
         Protocols: -DefaultRoute +DNSOverTLS DNSSEC=yes
     Default Route: no

Link 3 (wg0)
         Protocols: DNSOverTLS=opportunistic DNSSEC=allow-downgrade
     Default Route: no
"""
        sections = network._parse_resolvectl(text)
        posture = network._dns_posture_from_sections(sections, None)
        self.assertEqual(posture["links"], [
            {"name": "eth0", "dns_over_tls": "yes", "dnssec": "yes"},
            {"name": "wg0", "dns_over_tls": "opportunistic", "dnssec": "allow-downgrade"},
        ])
        # Global effective fallback values (no default-route link).
        self.assertIsNone(posture["link"])
        self.assertEqual(posture["dns_over_tls"], "no")
        self.assertEqual(posture["dnssec"], "no/unsupported")

    def test_protocols_case_insensitive_and_unknown_dot_ignored(self):
        self.assertEqual(
            network._posture_from_kv({"Protocols": ["-dnsovertls dnssec=YES"]}),
            ("no", "yes"),
        )
        self.assertEqual(
            network._posture_from_kv({"Protocols": ["+dnsovertls DNSSEC=no/unsupported"]}),
            ("yes", "no/unsupported"),
        )
        self.assertEqual(
            network._posture_from_kv({"Protocols": ["DNSOverTLS=maybe"]}),
            (None, None),
        )

    def test_legacy_scalar_keys(self):
        text = """Global
    DNSOverTLS setting: opportunistic
    DNSSEC setting: allow-downgrade

Link 2 (eth0)
    DNSOverTLS setting: Yes trailing
    DNSSEC setting: NO
     Default Route: no
"""
        sections = network._parse_resolvectl(text)
        self.assertEqual(network._posture_from_kv(sections[0]["kv"]),
                         ("opportunistic", "allow-downgrade"))
        self.assertEqual(network._posture_from_kv(sections[1]["kv"]), ("yes", "no"))

    def test_mixed_shape_protocols_wins_and_legacy_fills_gaps(self):
        text = """Global
           Protocols: -DNSOverTLS DNSSEC=no/unsupported

Link 2 (eth0)
         Protocols: -DNSOverTLS DNSSEC=no/unsupported
   DNSOverTLS setting: yes
      DNSSEC setting: yes
     Default Route: yes

Link 3 (wg0)
         Protocols: -DNSOverTLS
      DNSSEC setting: YES
     Default Route: no
"""
        sections = network._parse_resolvectl(text)
        self.assertEqual(network._posture_from_kv(sections[1]["kv"]),
                         ("no", "no/unsupported"))
        self.assertEqual(network._posture_from_kv(sections[2]["kv"]), ("no", "yes"))


class PostureSelectionTests(unittest.TestCase):
    @staticmethod
    def _posture(text: str, default_iface: str | None = None) -> dict:
        return network._dns_posture_from_sections(network._parse_resolvectl(text), default_iface)

    def test_default_route_link_beats_default_iface(self):
        text = """Global
           Protocols: -DNSOverTLS DNSSEC=no/unsupported

Link 2 (eth0)
         Protocols: -DNSOverTLS DNSSEC=no/unsupported
     Default Route: no

Link 3 (proton0)
         Protocols: +DNSOverTLS DNSSEC=yes
     Default Route: YES
"""
        posture = self._posture(text, "eth0")
        self.assertEqual(posture["link"], "proton0")
        self.assertEqual(posture["dns_over_tls"], "yes")
        self.assertEqual(posture["dnssec"], "yes")

    def test_fallback_to_default_iface_link(self):
        text = """Global
           Protocols: -DNSOverTLS DNSSEC=no/unsupported

Link 2 (eth0)
         Protocols: DNSOverTLS=opportunistic DNSSEC=yes
     Default Route: no

Link 3 (wlan0)
         Protocols: -DNSOverTLS DNSSEC=no/unsupported
     Default Route: no
"""
        posture = self._posture(text, "eth0")
        self.assertEqual(posture["link"], "eth0")
        self.assertEqual(posture["dns_over_tls"], "opportunistic")
        self.assertEqual(posture["dnssec"], "yes")

    def test_default_iface_without_values_falls_back_to_global(self):
        text = """Global
           Protocols: -DNSOverTLS DNSSEC=no/unsupported

Link 2 (eth0)
    Current Scopes: none

Link 3 (wlan0)
         Protocols: +DNSOverTLS DNSSEC=yes
     Default Route: no
"""
        posture = self._posture(text, "eth0")
        self.assertIsNone(posture["link"])
        self.assertEqual(posture["dns_over_tls"], "no")
        self.assertEqual(posture["dnssec"], "no/unsupported")

    def test_chosen_link_without_values_falls_back_to_global(self):
        text = """Global
           Protocols: -DNSOverTLS DNSSEC=no/unsupported

Link 2 (eth0)
         Protocols: +DNSOverTLS DNSSEC=yes
     Default Route: no

Link 3 (tun0)
    Current Scopes: DNS
     Default Route: yes
"""
        posture = self._posture(text, "eth0")
        self.assertIsNone(posture["link"])
        self.assertEqual(posture["dns_over_tls"], "no")
        self.assertEqual(posture["dnssec"], "no/unsupported")

    def test_only_global_section(self):
        text = """Global
           Protocols: +DNSOverTLS DNSSEC=yes
"""
        posture = self._posture(text, "eth0")
        self.assertTrue(posture["available"])
        self.assertIsNone(posture["link"])
        self.assertEqual(posture["dns_over_tls"], "yes")
        self.assertEqual(posture["dnssec"], "yes")
        self.assertEqual(posture["links"], [])

    def test_no_sections_unavailable(self):
        self.assertEqual(network._dns_posture_from_sections([], "eth0"), {
            "available": False,
            "link": None,
            "dns_over_tls": None,
            "dnssec": None,
            "links": [],
        })

    def test_links_sorted_by_name_and_valueless_omitted(self):
        text = """Global
           Protocols: -DNSOverTLS DNSSEC=no/unsupported

Link 4 (zeta)
         Protocols: -DNSOverTLS DNSSEC=no
     Default Route: no

Link 5 (alpha)
         Protocols: +DNSOverTLS DNSSEC=yes
     Default Route: no

Link 6 (empty)
    Current Scopes: none
     Default Route: no

Link 7 (mid)
         Protocols: DNSOverTLS=opportunistic DNSSEC=no/unsupported
     Default Route: no
"""
        posture = self._posture(text, None)
        self.assertEqual([entry["name"] for entry in posture["links"]],
                         ["alpha", "mid", "zeta"])


class PostureProbeTests(unittest.TestCase):
    def test_get_dns_posture_from_mocked_resolvectl(self):
        with mock.patch.object(core, "run", return_value=R(0, RESOLVECTL_MODERN)) as run:
            posture, warnings = network.get_dns_posture("wlan0")
        self.assertEqual(warnings, [])
        self.assertEqual(posture["link"], "proton0")
        self.assertEqual(posture["dns_over_tls"], "no")
        self.assertEqual(posture["dnssec"], "no/unsupported")
        run.assert_called_once_with(["resolvectl", "status"], timeout=3.0)

    def test_get_dns_posture_missing_binary_unavailable_no_warning(self):
        with mock.patch.object(core, "run", return_value=R(127, "", "resolvectl: command not found")):
            posture, warnings = network.get_dns_posture("eth0")
        self.assertEqual(warnings, [])
        self.assertFalse(posture["available"])
        self.assertIsNone(posture["link"])
        self.assertEqual(posture["links"], [])

    def test_get_dns_posture_failure_warns(self):
        with mock.patch.object(core, "run", return_value=R(1, "", "dbus error")):
            posture, warnings = network.get_dns_posture("eth0")
        self.assertFalse(posture["available"])
        self.assertEqual(len(warnings), 1)
        self.assertIn("resolvectl status failed", warnings[0])


class MacTests(unittest.TestCase):
    def test_uppercase_and_laa_flag(self):
        self.assertEqual(
            network._mac_fields("8c:16:45:a1:ac:3e", loopback=False, link_type="ether"),
            ("8C:16:45:A1:AC:3E", False),
        )
        self.assertEqual(
            network._mac_fields("14:4F:8A:6F:77:AA", loopback=False, link_type="ether"),
            ("14:4F:8A:6F:77:AA", False),
        )
        self.assertEqual(
            network._mac_fields("b6:c8:88:1b:0b:3e", loopback=False, link_type="ether"),
            ("B6:C8:88:1B:0B:3E", True),
        )
        self.assertEqual(
            network._mac_fields("7e:e4:bb:c9:50:1d", loopback=False, link_type="ether"),
            ("7E:E4:BB:C9:50:1D", True),
        )

    def test_loopback_and_missing_address_are_null(self):
        self.assertEqual(
            network._mac_fields("00:00:00:00:00:00", loopback=True, link_type="loopback"),
            (None, None),
        )
        self.assertEqual(network._mac_fields(None, loopback=False, link_type="ether"), (None, None))
        self.assertEqual(network._mac_fields("", loopback=False, link_type="ether"), (None, None))
        self.assertEqual(
            network._mac_fields("aa:bb:cc:dd:ee:ff", loopback=False, link_type="none"),
            (None, None),
        )

    def test_invalid_address_is_null(self):
        self.assertEqual(network._mac_fields("not-a-mac", loopback=False, link_type="ether"),
                         (None, None))
        self.assertEqual(network._mac_fields("8c:16:45:a1:ac", loopback=False, link_type="ether"),
                         (None, None))

    def test_collect_interfaces_mac_inventory(self):
        with (
            mock.patch.object(core, "run", return_value=R(0, IP_ADDR_JSON)),
            mock.patch.object(network, "_sysfs_names", return_value=[]),
            mock.patch.object(network.os.path, "exists", return_value=False),
        ):
            interfaces, warnings = network.collect_interfaces()
        self.assertEqual(warnings, [])
        by_name = {i["name"]: i for i in interfaces}
        expected = {
            "lo": (None, None),
            "wwan0": (None, None),
            "enp0s31f6": ("8C:16:45:A1:AC:3E", False),
            "wlan0": ("14:4F:8A:6F:77:AA", False),
            "docker0": ("B6:C8:88:1B:0B:3E", True),
            "pvpnksintrf0": ("7E:E4:BB:C9:50:1D", True),
            "proton0": (None, None),
        }
        self.assertEqual(set(by_name), set(expected))
        for name, (mac, randomized) in expected.items():
            iface = by_name[name]
            self.assertIn("mac", iface)
            self.assertIn("mac_randomized", iface)
            self.assertEqual(iface["mac"], mac, name)
            self.assertIs(iface["mac_randomized"], randomized, name)


class CollectInterfacesRouterMixin:
    @staticmethod
    def _router(overrides=None):
        routes = {("ip", "-j", "addr"): R(0, IP_ADDR_JSON)}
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


NM_ACTIVE = """704a874e-0c90-416d-8ae3-53882fe46495:wlan0:802-11-wireless
11111111-2222-3333-4444-555555555555:enp0s31f6:802-3-ethernet
aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:docker0:bridge
"""

IP_ADDR_TWO_WIFI = json.dumps([
    {"ifname": "wlan0", "link_type": "ether", "flags": ["BROADCAST", "UP"],
     "operstate": "UP", "address": "14:4f:8a:6f:77:aa", "addr_info": []},
    {"ifname": "wlan1", "link_type": "ether", "flags": ["BROADCAST", "UP"],
     "operstate": "UP", "address": "14:4f:8a:6f:77:bb", "addr_info": []},
])


class PermanentMacTests(CollectInterfacesRouterMixin, unittest.TestCase):
    def test_parse_ethtool_permanent(self):
        self.assertEqual(
            network._parse_ethtool_permanent("Permanent address: 14:4f:8a:6f:77:aa\n"),
            "14:4F:8A:6F:77:AA")
        self.assertEqual(
            network._parse_ethtool_permanent("Permanent address: 8C:16:45:A1:AC:3E"),
            "8C:16:45:A1:AC:3E")
        self.assertEqual(
            network._parse_ethtool_permanent(
                "Some header\nPermanent address: 00:11:22:33:44:55\n"),
            "00:11:22:33:44:55")
        self.assertIsNone(network._parse_ethtool_permanent(""))
        self.assertIsNone(network._parse_ethtool_permanent("Cannot get permanent address"))
        self.assertIsNone(
            network._parse_ethtool_permanent("Permanent address: 14:4f:8a:6f:77"))

    def test_collect_interfaces_permanent_and_wireless_scoping(self):
        router, calls = self._router({
            ("ethtool", "-P", "wlan0"): R(0, "Permanent address: 14:4f:8a:6f:77:aa\n"),
            ("ethtool", "-P", "enp0s31f6"): R(0, "Permanent address: 8c:16:45:a1:ac:3e\n"),
            ("ethtool", "-P", "docker0"): R(80, "", "Cannot get permanent address"),
            ("ethtool", "-P", "pvpnksintrf0"): R(0, "Permanent address: not-a-mac\n"),
            ("nmcli", "-t", "-f", "UUID,DEVICE,TYPE", "connection", "show", "--active"):
                R(0, NM_ACTIVE),
            ("nmcli", "-g", "802-11-wireless.cloned-mac-address", "connection",
             "show", "uuid", "704a874e-0c90-416d-8ae3-53882fe46495"): R(0, "\n"),
        })
        with (
            mock.patch.object(core, "run", side_effect=router),
            mock.patch.object(network, "_sysfs_names", return_value=[]),
            mock.patch.object(network.os.path, "exists", return_value=False),
        ):
            interfaces, warnings = network.collect_interfaces()
        self.assertEqual(warnings, [])
        by_name = {i["name"]: i for i in interfaces}

        self.assertEqual(by_name["wlan0"]["mac_permanent"], "14:4F:8A:6F:77:AA")
        self.assertIs(by_name["wlan0"]["mac_is_permanent"], True)
        self.assertEqual(by_name["wlan0"]["nm_uuid"], "704a874e-0c90-416d-8ae3-53882fe46495")
        self.assertIsNone(by_name["wlan0"]["mac_policy"])

        self.assertEqual(by_name["enp0s31f6"]["mac_permanent"], "8C:16:45:A1:AC:3E")
        self.assertIs(by_name["enp0s31f6"]["mac_is_permanent"], True)
        # Active ethernet connection exists, but NM fields are wireless-only.
        self.assertIsNone(by_name["enp0s31f6"]["nm_uuid"])
        self.assertIsNone(by_name["enp0s31f6"]["mac_policy"])

        self.assertIsNone(by_name["docker0"]["mac_permanent"])
        self.assertIsNone(by_name["docker0"]["mac_is_permanent"])
        self.assertIsNone(by_name["pvpnksintrf0"]["mac_permanent"])
        self.assertIsNone(by_name["pvpnksintrf0"]["mac_is_permanent"])
        for name in ("lo", "wwan0", "proton0"):
            self.assertIsNone(by_name[name]["mac_permanent"])
            self.assertIsNone(by_name[name]["mac_is_permanent"])
            self.assertIsNone(by_name[name]["nm_uuid"])
            self.assertIsNone(by_name[name]["mac_policy"])

        # No ethtool probe for interfaces whose `mac` is null.
        for name in ("lo", "wwan0", "proton0"):
            self.assertNotIn(("ethtool", "-P", name), calls)
        # No cloned-mac-address query for non-wireless connections.
        self.assertFalse(any(
            c[0] == "nmcli" and len(c) > 6 and c[6] == "11111111-2222-3333-4444-555555555555"
            for c in calls))
        self.assertEqual(
            sum(1 for c in calls if c[:4] == ("nmcli", "-t", "-f", "UUID,DEVICE,TYPE")), 1)

    def test_mac_is_permanent_false_when_cloned(self):
        router, _ = self._router({
            ("ethtool", "-P", "wlan0"): R(0, "Permanent address: 14:4f:8a:6f:77:ab\n"),
        })
        with (
            mock.patch.object(core, "run", side_effect=router),
            mock.patch.object(network, "_sysfs_names", return_value=[]),
            mock.patch.object(network.os.path, "exists", return_value=False),
        ):
            interfaces, warnings = network.collect_interfaces()
        self.assertEqual(warnings, [])
        wlan = next(i for i in interfaces if i["name"] == "wlan0")
        self.assertEqual(wlan["mac"], "14:4F:8A:6F:77:AA")
        self.assertEqual(wlan["mac_permanent"], "14:4F:8A:6F:77:AB")
        self.assertIs(wlan["mac_is_permanent"], False)

    def test_ethtool_and_nmcli_failures_are_silent_nulls(self):
        router, calls = self._router({
            ("ethtool", "-P", "wlan0"): R(127, "", "ethtool: command not found"),
            ("ethtool", "-P", "enp0s31f6"): R(1, "", "no permanent address"),
            ("nmcli", "-t", "-f", "UUID,DEVICE,TYPE", "connection", "show", "--active"):
                R(127, "", "nmcli: command not found"),
        })
        with (
            mock.patch.object(core, "run", side_effect=router),
            mock.patch.object(network, "_sysfs_names", return_value=[]),
            mock.patch.object(network.os.path, "exists", return_value=False),
        ):
            interfaces, warnings = network.collect_interfaces()
        self.assertEqual(warnings, [])
        for iface in interfaces:
            self.assertIn("mac_permanent", iface)
            self.assertIn("mac_is_permanent", iface)
            self.assertIn("nm_uuid", iface)
            self.assertIn("mac_policy", iface)
            if iface["name"] in ("wlan0", "enp0s31f6", "docker0", "pvpnksintrf0"):
                self.assertIsNone(iface["mac_permanent"], iface["name"])
                self.assertIsNone(iface["mac_is_permanent"], iface["name"])
            self.assertIsNone(iface["nm_uuid"], iface["name"])
            self.assertIsNone(iface["mac_policy"], iface["name"])
        self.assertFalse(any(
            c[:3] == ("nmcli", "-g", "802-11-wireless.cloned-mac-address") for c in calls))


class NmcliFieldsTests(CollectInterfacesRouterMixin, unittest.TestCase):
    def test_parse_nm_active(self):
        out = NM_ACTIVE + "22222222-3333-4444-5555-666666666666:pvpnksintrf0:dummy\n" \
                           "33333333-4444-5555-6666-777777777777::loopback\n"
        self.assertEqual(network._parse_nm_active(out), {
            "wlan0": ("704a874e-0c90-416d-8ae3-53882fe46495", "802-11-wireless"),
            "enp0s31f6": ("11111111-2222-3333-4444-555555555555", "802-3-ethernet"),
            "docker0": ("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "bridge"),
            "pvpnksintrf0": ("22222222-3333-4444-5555-666666666666", "dummy"),
        })
        self.assertEqual(network._parse_nm_active(""), {})

    def _collect_with_policy(self, policy_result: core.CmdResult):
        router, calls = self._router({
            ("ethtool", "-P", "wlan0"): R(0, "Permanent address: 14:4f:8a:6f:77:aa\n"),
            ("ethtool", "-P", "enp0s31f6"): R(0, "Permanent address: 8c:16:45:a1:ac:3e\n"),
            ("ethtool", "-P", "docker0"): R(1, "", "no"),
            ("ethtool", "-P", "pvpnksintrf0"): R(1, "", "no"),
            ("nmcli", "-t", "-f", "UUID,DEVICE,TYPE", "connection", "show", "--active"):
                R(0, NM_ACTIVE),
            ("nmcli", "-g", "802-11-wireless.cloned-mac-address", "connection",
             "show", "uuid", "704a874e-0c90-416d-8ae3-53882fe46495"): policy_result,
        })
        with (
            mock.patch.object(core, "run", side_effect=router),
            mock.patch.object(network, "_sysfs_names", return_value=[]),
            mock.patch.object(network.os.path, "exists", return_value=False),
        ):
            interfaces, warnings = network.collect_interfaces()
        return {i["name"]: i for i in interfaces}, warnings, calls

    def test_cloned_mac_value_is_lowercased(self):
        by_name, warnings, _ = self._collect_with_policy(R(0, "Random\n"))
        self.assertEqual(warnings, [])
        self.assertEqual(by_name["wlan0"]["mac_policy"], "random")
        self.assertIsNone(by_name["enp0s31f6"]["mac_policy"])

    def test_cloned_mac_empty_is_null(self):
        by_name, warnings, _ = self._collect_with_policy(R(0, "\n"))
        self.assertEqual(warnings, [])
        self.assertEqual(by_name["wlan0"]["nm_uuid"],
                         "704a874e-0c90-416d-8ae3-53882fe46495")
        self.assertIsNone(by_name["wlan0"]["mac_policy"])

    def test_cloned_mac_double_dash_is_null(self):
        by_name, warnings, _ = self._collect_with_policy(R(0, "--\n"))
        self.assertEqual(warnings, [])
        self.assertIsNone(by_name["wlan0"]["mac_policy"])

    def test_cloned_mac_failure_is_null_no_warning(self):
        by_name, warnings, _ = self._collect_with_policy(R(1, "", "dbus error"))
        self.assertEqual(warnings, [])
        self.assertEqual(by_name["wlan0"]["nm_uuid"],
                         "704a874e-0c90-416d-8ae3-53882fe46495")
        self.assertIsNone(by_name["wlan0"]["mac_policy"])

    def test_active_connections_probed_once_for_multiple_wireless(self):
        router, calls = self._router({
            ("ip", "-j", "addr"): R(0, IP_ADDR_TWO_WIFI),
            ("ethtool", "-P", "wlan0"): R(1, "", "no"),
            ("ethtool", "-P", "wlan1"): R(1, "", "no"),
            ("nmcli", "-t", "-f", "UUID,DEVICE,TYPE", "connection", "show", "--active"):
                R(0, "704a874e-0c90-416d-8ae3-53882fe46495:wlan0:802-11-wireless\n"
                     "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:wlan1:802-11-wireless\n"),
            ("nmcli", "-g", "802-11-wireless.cloned-mac-address", "connection",
             "show", "uuid", "704a874e-0c90-416d-8ae3-53882fe46495"): R(0, ""),
            ("nmcli", "-g", "802-11-wireless.cloned-mac-address", "connection",
             "show", "uuid", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"): R(0, "permanent"),
        })
        with (
            mock.patch.object(core, "run", side_effect=router),
            mock.patch.object(network, "_sysfs_names", return_value=[]),
            mock.patch.object(network.os.path, "exists", return_value=False),
        ):
            interfaces, warnings = network.collect_interfaces()
        self.assertEqual(warnings, [])
        by_name = {i["name"]: i for i in interfaces}
        self.assertEqual(by_name["wlan0"]["nm_uuid"],
                         "704a874e-0c90-416d-8ae3-53882fe46495")
        self.assertEqual(by_name["wlan1"]["nm_uuid"],
                         "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        self.assertEqual(by_name["wlan1"]["mac_policy"], "permanent")
        active_calls = [c for c in calls if c[:4] == ("nmcli", "-t", "-f", "UUID,DEVICE,TYPE")]
        self.assertEqual(len(active_calls), 1)


LEAK_OK = {
    "vpn_active": True,
    "egress": {"dev": "proton0", "src": "10.2.0.2", "kind": "vpn", "probe": "1.1.1.1"},
    "dns": {"kind": "ok", "servers": [
        {"server": "10.2.0.1", "dev": "proton0", "kind": "vpn"}]},
    "verdict": "ok",
}


class StatusPayloadTests(unittest.TestCase):
    def test_collect_status_always_includes_new_keys(self):
        ifaces = [{
            "name": "eth0", "state": "up", "type": "ethernet",
            "addresses": ["10.0.0.2/24"],
            "mac": "8C:16:45:A1:AC:3E", "mac_randomized": False,
        }]
        posture = {
            "available": True,
            "link": "proton0",
            "dns_over_tls": "no",
            "dnssec": "no/unsupported",
            "links": [{"name": "proton0", "dns_over_tls": "no", "dnssec": "no/unsupported"}],
        }
        with (
            mock.patch.object(network, "collect_interfaces", return_value=(ifaces, [])),
            mock.patch.object(network, "get_default_iface", return_value=("eth0", [])),
            mock.patch.object(network, "get_dns", return_value=(["10.2.0.1"], [])),
            mock.patch.object(network, "get_dns_posture", return_value=(posture, [])),
            mock.patch.object(network, "collect_leak", return_value=LEAK_OK),
            mock.patch.object(network, "ss_rows", return_value=([], [])),
            mock.patch.object(network, "wifi_summary", return_value=(
                {"connected": False, "ssid": None, "iface": "wlan0", "signal": None}, [])),
            mock.patch.object(network, "bluetooth_info", return_value=(
                {"powered": False, "connected": []}, [])),
            mock.patch.object(network, "_net_rates", return_value=(0, 0)),
        ):
            data, warnings = network.collect_status()
        self.assertEqual(warnings, [])
        self.assertIn("dns_posture", data)
        self.assertEqual(data["dns_posture"], posture)
        self.assertIn("leak", data)
        self.assertEqual(data["leak"], LEAK_OK)
        self.assertEqual(data["interfaces"][0]["mac"], "8C:16:45:A1:AC:3E")
        self.assertIs(data["interfaces"][0]["mac_randomized"], False)
        for key in ("mac_permanent", "mac_is_permanent", "nm_uuid", "mac_policy"):
            self.assertIn(key, data["interfaces"][0])
            self.assertIsNone(data["interfaces"][0][key])
        for key in ("interfaces", "default_iface", "vpn", "dns", "dns_posture", "leak",
                    "wifi", "bluetooth", "counts", "rx_bps", "tx_bps"):
            self.assertIn(key, data)

    def test_collect_status_unavailable_posture_still_present(self):
        unavailable = {"available": False, "link": None, "dns_over_tls": None,
                       "dnssec": None, "links": []}
        with (
            mock.patch.object(network, "collect_interfaces", return_value=([], [])),
            mock.patch.object(network, "get_default_iface", return_value=(None, [])),
            mock.patch.object(network, "get_dns", return_value=([], [])),
            mock.patch.object(network, "get_dns_posture", return_value=(unavailable, [])),
            mock.patch.object(network, "collect_leak", return_value=LEAK_OK),
            mock.patch.object(network, "ss_rows", return_value=([], [])),
            mock.patch.object(network, "wifi_summary", return_value=(
                {"connected": False, "ssid": None, "iface": None, "signal": None}, [])),
            mock.patch.object(network, "bluetooth_info", return_value=(
                {"powered": False, "connected": []}, [])),
            mock.patch.object(network, "_net_rates", return_value=(0, 0)),
        ):
            data, _ = network.collect_status()
        self.assertEqual(data["dns_posture"], unavailable)
        self.assertEqual(data["leak"], LEAK_OK)

    def test_status_text_includes_posture_and_mac(self):
        data = {
            "default_iface": "wlan0",
            "dns": ["10.2.0.1"],
            "dns_posture": {
                "available": True, "link": "proton0", "dns_over_tls": "no",
                "dnssec": "no/unsupported", "links": [],
            },
            "vpn": {"active": True, "iface": "proton0"},
            "interfaces": [
                {"name": "enp0s31f6", "type": "ethernet", "state": "down",
                 "addresses": [], "mac": "8C:16:45:A1:AC:3E", "mac_randomized": False},
                {"name": "docker0", "type": "docker", "state": "down",
                 "addresses": ["172.17.0.1/16"], "mac": "B6:C8:88:1B:0B:3E",
                 "mac_randomized": True},
                {"name": "lo", "type": "loopback", "state": "up",
                 "addresses": ["127.0.0.1/8"], "mac": None, "mac_randomized": None},
            ],
            "wifi": {"connected": True, "ssid": "net", "iface": "wlan0", "signal": 80},
            "bluetooth": {"powered": False, "connected": []},
            "counts": {"listening": 1, "established": 0},
            "rx_bps": None,
            "tx_bps": None,
        }
        text = network._status_text(data)
        self.assertIn("DoT no · DNSSEC no/unsupported · via proton0", text)
        self.assertIn("8C:16:45:A1:AC:3E", text)
        self.assertIn("B6:C8:88:1B:0B:3E RANDOM", text)
        self.assertNotIn("00:00:00:00:00:00", text)

    def test_status_text_omits_posture_when_unavailable(self):
        data = {
            "default_iface": None, "dns": [],
            "dns_posture": {"available": False, "link": None, "dns_over_tls": None,
                            "dnssec": None, "links": []},
            "vpn": {}, "interfaces": [], "wifi": {}, "bluetooth": {},
            "counts": {}, "rx_bps": None, "tx_bps": None,
        }
        text = network._status_text(data)
        self.assertNotIn("DoT", text)
        self.assertNotIn("DNS posture", text)

    def test_status_text_includes_leak_and_wireless_policy(self):
        data = {
            "default_iface": "proton0", "dns": ["10.2.0.1"],
            "dns_posture": {"available": False, "link": None, "dns_over_tls": None,
                            "dnssec": None, "links": []},
            "vpn": {"active": True, "iface": "proton0"},
            "leak": LEAK_OK,
            "interfaces": [
                {"name": "wlan0", "type": "wireless", "state": "up",
                 "addresses": ["192.168.1.42/24"], "mac": "14:4F:8A:6F:77:AA",
                 "mac_randomized": False, "mac_permanent": "14:4F:8A:6F:77:AA",
                 "mac_is_permanent": True, "nm_uuid": "704a874e-0c90-416d-8ae3-53882fe46495",
                 "mac_policy": None},
            ],
            "wifi": {}, "bluetooth": {}, "counts": {}, "rx_bps": None, "tx_bps": None,
        }
        text = network._status_text(data)
        self.assertIn("Leak check: VPN OK · egress proton0 10.2.0.2 · DNS ok", text)
        self.assertIn("14:4F:8A:6F:77:AA · policy default · permanent 14:4F:8A:6F:77:AA", text)

        vpn_off = dict(data, leak={
            "vpn_active": False,
            "egress": {"dev": None, "src": None, "kind": "unknown", "probe": "1.1.1.1"},
            "dns": {"kind": "unknown", "servers": []},
            "verdict": "vpn-off",
        })
        self.assertIn("Leak check: VPN OFF · egress ? · DNS unknown",
                      network._status_text(vpn_off))


if __name__ == "__main__":
    unittest.main()
