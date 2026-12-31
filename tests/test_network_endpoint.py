"""Tests for `network status` VPN endpoint IP: nmcli wireguard peers parsing.

Run from repo root:  python3 -m unittest discover -s tests -p 'test_network_endpoint.py' -v
No host probes are executed: core.run is patched with an argv router.
"""

from __future__ import annotations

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


WG_UUID = "aa3ebc4a-a3cf-4d5d-8451-ced4e0ac7ad9"
ACTIVE_CMD = ("nmcli", "-t", "-f", "UUID,DEVICE,TYPE", "connection", "show", "--active")
PEERS_CMD = ("nmcli", "-g", "wireguard.peers", "connection", "show", "uuid", WG_UUID)
ACTIVE_WG = f"{WG_UUID}:proton0:wireguard\n"
PEERS_HOST = (
    "358uOGHHss6pUT5v2enBtybHCun3iyH/l7g1t9BVfgo= allowed-ips=0.0.0.0/0 "
    "endpoint=195.242.214.162:443"
)


def run_endpoint(active: str = ACTIVE_WG, peers: str = PEERS_HOST,
                 active_rc: int = 0, peers_rc: int = 0,
                 overrides: dict | None = None):
    """Run vpn_endpoint_ip() against an argv router; returns (result, calls)."""
    routes = {
        ACTIVE_CMD: R(active_rc, active),
        PEERS_CMD: R(peers_rc, peers),
    }
    routes.update(overrides or {})
    calls: list[tuple[str, ...]] = []

    def fake(argv, timeout=5.0, **kwargs):
        key = tuple(str(a) for a in argv)
        calls.append(key)
        entry = routes.get(key)
        if entry is None:
            return R(1, "", "unexpected command: " + " ".join(key))
        return entry

    with mock.patch.object(core, "run", side_effect=fake):
        result = network.vpn_endpoint_ip()
    return result, calls


class EndpointParsingTests(unittest.TestCase):
    def test_ipv4_port_host_stripped(self):
        ip, calls = run_endpoint()
        self.assertEqual(ip, "195.242.214.162")
        self.assertEqual(calls, [ACTIVE_CMD, PEERS_CMD])

    def test_ipv6_bracket_port(self):
        ip, _ = run_endpoint(
            peers="key allowed-ips=0.0.0.0/0 endpoint=[2001:db8::1]:51820")
        self.assertEqual(ip, "2001:db8::1")

    def test_nmcli_escaped_colons(self):
        # Real `nmcli -g wireguard.peers` output escapes ':' as '\:'.
        ip, _ = run_endpoint(
            peers="key allowed-ips=0.0.0.0/0 endpoint=195.242.214.162\\:443")
        self.assertEqual(ip, "195.242.214.162")
        ip6, _ = run_endpoint(
            peers="key allowed-ips=0.0.0.0/0 endpoint=[2001\\:db8\\:\\:1]\\:51820")
        self.assertEqual(ip6, "2001:db8::1")

    def test_bare_ipv4(self):
        ip, _ = run_endpoint(peers="key allowed-ips=0.0.0.0/0 endpoint=203.0.113.7")
        self.assertEqual(ip, "203.0.113.7")

    def test_bare_ipv6(self):
        ip, _ = run_endpoint(peers="key allowed-ips=0.0.0.0/0 endpoint=2001:db8::2")
        self.assertEqual(ip, "2001:db8::2")

    def test_multiple_peers_first_valid(self):
        peers = (
            "k1 allowed-ips=0.0.0.0/0 endpoint=not-an-ip:443, "
            "k2 allowed-ips=0.0.0.0/0 endpoint=198.51.100.9:51820, "
            "k3 allowed-ips=0.0.0.0/0 endpoint=198.51.100.10:51820"
        )
        ip, _ = run_endpoint(peers=peers)
        self.assertEqual(ip, "198.51.100.9")

    def test_multiple_peers_first_valid_with_trailing_comma(self):
        peers = (
            "k1 allowed-ips=0.0.0.0/0 endpoint=198.51.100.9:51820,"
            "k2 allowed-ips=0.0.0.0/0 endpoint=198.51.100.10:51820"
        )
        ip, _ = run_endpoint(peers=peers)
        self.assertEqual(ip, "198.51.100.9")

    def test_garbage_and_empty_output_none(self):
        for peers in ("", "   \n", "garbage", "allowed-ips=0.0.0.0/0",
                      "endpoint=:443", "endpoint=999.999.999.999:443",
                      "endpoint=host.example:443", "endpoint=[bad::v6]:443"):
            with self.subTest(peers=peers):
                ip, _ = run_endpoint(peers=peers)
                self.assertIsNone(ip)

    def test_peers_rc_nonzero_none(self):
        ip, calls = run_endpoint(peers_rc=1)
        self.assertIsNone(ip)
        self.assertEqual(calls, [ACTIVE_CMD, PEERS_CMD])

    def test_active_nmcli_rc_nonzero_none_no_second_call(self):
        ip, calls = run_endpoint(active_rc=1)
        self.assertIsNone(ip)
        self.assertEqual(calls, [ACTIVE_CMD])

    def test_no_wireguard_connection_none_and_no_peers_call(self):
        active = (
            "704a874e-0c90-416d-8ae3-53882fe46495:wlan0:802-11-wireless\n"
            "11111111-2222-3333-4444-555555555555:enp0s31f6:802-3-ethernet\n"
        )
        ip, calls = run_endpoint(active=active)
        self.assertIsNone(ip)
        self.assertEqual(calls, [ACTIVE_CMD])

    def test_empty_active_output_none_and_no_peers_call(self):
        ip, calls = run_endpoint(active="")
        self.assertIsNone(ip)
        self.assertEqual(calls, [ACTIVE_CMD])

    def test_first_wireguard_connection_is_used(self):
        other_uuid = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
        active = (
            f"704a874e-0c90-416d-8ae3-53882fe46495:wlan0:802-11-wireless\n"
            f"{WG_UUID}:proton0:wireguard\n"
            f"{other_uuid}:wg1:wireguard\n"
        )
        other_cmd = ("nmcli", "-g", "wireguard.peers", "connection", "show", "uuid", other_uuid)
        ip, calls = run_endpoint(active=active, overrides={
            other_cmd: R(0, "key endpoint=198.51.100.10:51820"),
        })
        self.assertEqual(ip, "195.242.214.162")
        self.assertEqual(calls, [ACTIVE_CMD, PEERS_CMD])


class VpnInfoTests(unittest.TestCase):
    INTERFACES = [{"name": "proton0", "type": "tunnel"},
                  {"name": "wlan0", "type": "wireless"}]

    def test_vpn_info_includes_endpoint_ip(self):
        info = network.vpn_info(self.INTERFACES, "proton0", ["10.2.0.1"],
                                "195.242.214.162")
        self.assertEqual(info["endpoint_ip"], "195.242.214.162")
        self.assertIs(info["active"], True)
        self.assertEqual(info["iface"], "proton0")

    def test_vpn_info_endpoint_ip_defaults_to_none(self):
        info = network.vpn_info(self.INTERFACES, "proton0", ["10.2.0.1"])
        self.assertIsNone(info["endpoint_ip"])
        info2 = network.vpn_info(self.INTERFACES, "proton0", ["10.2.0.1"], "")
        self.assertIsNone(info2["endpoint_ip"])


class CollectStatusPayloadTests(unittest.TestCase):
    def _collect(self, routes: dict):
        ifaces = [{"name": "proton0", "state": "up", "type": "tunnel",
                   "addresses": ["10.2.0.2/32"], "mac": None, "mac_randomized": None}]
        calls: list[tuple[str, ...]] = []

        def fake(argv, timeout=5.0, **kwargs):
            key = tuple(str(a) for a in argv)
            calls.append(key)
            entry = routes.get(key)
            if entry is None:
                return R(1, "", "unexpected command: " + " ".join(key))
            return entry

        with (
            mock.patch.object(network, "collect_interfaces", return_value=(ifaces, [])),
            mock.patch.object(network, "get_default_iface", return_value=("proton0", [])),
            mock.patch.object(network, "get_dns", return_value=(["10.2.0.1"], [])),
            mock.patch.object(network, "get_dns_posture", return_value=(
                {"available": False, "link": None, "dns_over_tls": None,
                 "dnssec": None, "links": []}, [])),
            mock.patch.object(network, "collect_leak", return_value={
                "vpn_active": True, "egress": {"dev": "proton0", "src": "10.2.0.2",
                                               "kind": "vpn", "probe": "1.1.1.1"},
                "dns": {"kind": "ok", "servers": []}, "verdict": "ok"}),
            mock.patch.object(network, "ss_rows", return_value=([], [])),
            mock.patch.object(network, "wifi_summary", return_value=(
                {"connected": False, "ssid": None, "iface": "wlan0", "signal": None}, [])),
            mock.patch.object(network, "bluetooth_info", return_value=(
                {"powered": False, "connected": []}, [])),
            mock.patch.object(network, "_net_rates", return_value=(0, 0)),
            mock.patch.object(core, "run", side_effect=fake),
        ):
            data, warnings = network.collect_status()
        return data, warnings, calls

    def test_payload_carries_endpoint_ip(self):
        data, warnings, calls = self._collect({
            ACTIVE_CMD: R(0, ACTIVE_WG),
            PEERS_CMD: R(0, PEERS_HOST),
        })
        self.assertEqual(warnings, [])
        self.assertEqual(data["vpn"]["endpoint_ip"], "195.242.214.162")
        self.assertEqual(data["vpn"]["active"], True)
        self.assertEqual(data["vpn"]["iface"], "proton0")
        self.assertEqual(calls, [ACTIVE_CMD, PEERS_CMD])

    def test_payload_endpoint_ip_none_when_nmcli_fails(self):
        data, warnings, calls = self._collect({ACTIVE_CMD: R(1, "", "no nm")})
        self.assertEqual(warnings, [])
        self.assertIsNone(data["vpn"]["endpoint_ip"])
        self.assertEqual(calls, [ACTIVE_CMD])


class StatusTextTests(unittest.TestCase):
    def _data(self, endpoint_ip):
        return {
            "default_iface": "proton0", "dns": ["10.2.0.1"],
            "dns_posture": {"available": False, "link": None, "dns_over_tls": None,
                            "dnssec": None, "links": []},
            "vpn": {"active": True, "iface": "proton0", "endpoint_ip": endpoint_ip},
            "leak": {"vpn_active": True,
                     "egress": {"dev": "proton0", "src": "10.2.0.2",
                                "kind": "vpn", "probe": "1.1.1.1"},
                     "dns": {"kind": "ok", "servers": []}, "verdict": "ok"},
            "interfaces": [], "wifi": {}, "bluetooth": {}, "counts": {},
            "rx_bps": None, "tx_bps": None,
        }

    def test_leak_line_appends_endpoint(self):
        text = network._status_text(self._data("195.242.214.162"))
        self.assertIn(
            "Leak check: VPN OK · egress proton0 10.2.0.2 · DNS ok · endpoint 195.242.214.162",
            text)

    def test_leak_line_omits_endpoint_when_none(self):
        text = network._status_text(self._data(None))
        self.assertIn("Leak check: VPN OK · egress proton0 10.2.0.2 · DNS ok", text)
        self.assertNotIn("endpoint", text)


if __name__ == "__main__":
    unittest.main()
