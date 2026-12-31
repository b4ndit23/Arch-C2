"""Tests for lib/archc2/commands/overview.py failed-unit details in `status`.

Run from repo root:  python3 -m unittest tests.test_overview -v
No real systemctl is executed: core.run and collect_* helpers are mocked.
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
from archc2.commands import overview  # noqa: E402
from archc2.commands import system as system_cmd  # noqa: E402


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


SYSTEM_FAILED = (
    "postgresql.service              loaded failed failed PostgreSQL database server\n"
    "● systemd-cryptsetup@home-swap.service loaded failed failed "
    "Cryptography Setup for home-swap with a very long description that --full keeps intact\n"
)
USER_FAILED = (
    "blueman-applet.service          loaded failed failed Bluetooth management applet\n"
)


class FailedScanTests(unittest.TestCase):
    def test_failed_scan_returns_details_with_full_descriptions(self):
        calls: list[list[str]] = []

        def fake(argv, timeout=5.0, **kwargs):
            calls.append(list(argv))
            if argv[:2] == ["systemctl", "--user"]:
                return R(0, USER_FAILED)
            return R(0, SYSTEM_FAILED)

        with mock.patch.object(core, "run", side_effect=fake):
            n_sys, n_user, units, warnings = overview._failed_scan()

        self.assertEqual((n_sys, n_user), (2, 1))
        self.assertEqual(warnings, [])
        self.assertEqual(
            units,
            [
                {
                    "unit": "postgresql.service",
                    "scope": "system",
                    "description": "PostgreSQL database server",
                    "sub": "failed",
                },
                {
                    "unit": "systemd-cryptsetup@home-swap.service",
                    "scope": "system",
                    "description": (
                        "Cryptography Setup for home-swap with a very long description "
                        "that --full keeps intact"
                    ),
                    "sub": "failed",
                },
                {
                    "unit": "blueman-applet.service",
                    "scope": "user",
                    "description": "Bluetooth management applet",
                    "sub": "failed",
                },
            ],
        )
        self.assertEqual(len(calls), 2)
        for argv in calls:
            self.assertIn("--full", argv)
            self.assertIn("--failed", argv)

    def test_failed_scan_unavailable_warns_and_returns_empty(self):
        with mock.patch.object(core, "run", return_value=R(1, "", "systemctl: command not found")):
            n_sys, n_user, units, warnings = overview._failed_scan()
        self.assertEqual((n_sys, n_user), (0, 0))
        self.assertEqual(units, [])
        self.assertEqual(warnings, ["systemctl --failed unavailable"])

    def test_failed_counts_backwards_compatible(self):
        def fake(argv, timeout=5.0, **kwargs):
            if argv[:2] == ["systemctl", "--user"]:
                return R(0, USER_FAILED)
            return R(0, SYSTEM_FAILED)

        with mock.patch.object(core, "run", side_effect=fake):
            n_sys, n_user, warnings = overview._failed_counts()
        self.assertEqual((n_sys, n_user), (2, 1))
        self.assertEqual(warnings, [])


class StatusServicesTests(unittest.TestCase):
    def _metrics(self) -> dict:
        return {
            "cpu": {"percent": 1.0, "per_core": [1.0]},
            "memory": {"total": 1000, "used": 100, "available": 900, "percent": 10.0},
            "swap": {"total": 0, "used": 0, "percent": 0.0},
            "load": {"one": 0.1, "five": 0.1, "fifteen": 0.1},
            "net": {"rx_bps": 0, "tx_bps": 0, "iface": "eth0"},
            "temp_c": None,
            "disks": [],
        }

    def test_status_services_includes_failed_units(self):
        failed_units = [
            {
                "unit": "postgresql.service",
                "scope": "system",
                "description": "PostgreSQL database server",
                "sub": "failed",
            },
            {
                "unit": "blueman-applet.service",
                "scope": "user",
                "description": "Bluetooth management applet",
                "sub": "failed",
            },
        ]
        hypr = {
            "running": False,
            "monitors": 0,
            "workspaces": 0,
            "active_window": None,
            "config_errors": 0,
        }
        with (
            mock.patch.object(overview, "_metrics", return_value=self._metrics()),
            mock.patch.object(overview, "_df_disks", return_value=[]),
            mock.patch.object(overview, "_default_iface", return_value="eth0"),
            mock.patch.object(overview, "_is_vpn_iface", return_value=False),
            mock.patch.object(
                overview,
                "_failed_scan",
                return_value=(1, 1, failed_units, ["systemctl --failed warning"]),
            ),
            mock.patch.object(
                overview,
                "_pkg_counts",
                return_value=({"installed": 0, "orphans": 0, "foreign": 0}, []),
            ),
            mock.patch.object(overview, "_updates_cache", return_value=None),
            mock.patch.object(overview, "_hypr_summary", return_value=(hypr, [])),
            mock.patch.object(overview, "_containers_summary", return_value=None),
            mock.patch.object(overview, "_uptime_s", return_value=1.0),
            mock.patch.object(system_cmd, "collect_specs", return_value=None),
            mock.patch.object(system_cmd, "collect_users", return_value=None),
            mock.patch.object(system_cmd, "collect_audio", return_value=None),
            mock.patch.object(system_cmd, "collect_bluetooth", return_value=None),
        ):
            res = overview.cmd_status([], {})

        self.assertEqual(
            res["data"]["services"],
            {
                "failed_system": 1,
                "failed_user": 1,
                "failed_units": failed_units,
            },
        )
        self.assertIn("systemctl --failed warning", res["warnings"])
        self.assertIn("SVC failed 1 system / 1 user", res.get("text", ""))


class HealthScopeTests(unittest.TestCase):
    def test_health_excludes_security_findings(self):
        calls: list[str] = []

        def fake_call(name, argv, timeout=5.0):
            calls.append(name)
            if name == "security":
                return {
                    "score": 0,
                    "counts": {"crit": 1, "warn": 0, "info": 0, "ok": 0},
                    "findings": [{"id": "net.exposed_port", "severity": "crit",
                                  "title": "Critical port 3306/tcp listening on 0.0.0.0"}],
                }
            return None

        hypr = {"running": False, "config_errors": 0}
        with (
            mock.patch.object(overview, "_call", side_effect=fake_call),
            mock.patch.object(overview, "_metrics", return_value={}),
            mock.patch.object(overview, "_metrics_findings", return_value=[]),
            mock.patch.object(overview, "_failed_counts", return_value=(0, 0, [])),
            mock.patch.object(
                overview, "_pkg_counts",
                return_value=({"installed": 0, "orphans": 0, "foreign": 0}, []),
            ),
            mock.patch.object(overview, "_updates_cache", return_value=None),
            mock.patch.object(overview, "_hypr_summary", return_value=(hypr, [])),
            mock.patch.object(overview, "_df_disks", return_value=[]),
        ):
            res = overview.cmd_health([], {})

        self.assertNotIn("security", calls)
        ids = {f.get("id") for f in res["data"]["findings"]}
        self.assertNotIn("net.exposed_port", ids)
        self.assertEqual(res["data"]["counts"]["crit"], 0)
        self.assertEqual(res["data"]["score"], 100)


class BluetoothFindingsTests(unittest.TestCase):
    def test_le_only_audio_device_flags(self):
        bt = {"devices": [
            {"name": "Vieta Pro Bone 2", "addr": "DF:EF:23:E9:B8:4B", "connected": True,
             "paired": True, "audio": True, "bredr_paired": False, "le_paired": True},
            {"name": "JVC", "addr": "B0:18:6F:0E:56:E6", "connected": False,
             "paired": True, "audio": True, "bredr_paired": True, "le_paired": None},
            {"name": "Keyboard", "addr": "0F:0B:A6:9A:A0:8C", "connected": False,
             "paired": True, "audio": False, "bredr_paired": False},
        ]}
        out = overview._bluetooth_findings(bt)
        self.assertEqual(len(out), 1)
        f = out[0]
        self.assertEqual(f["id"], "bluetooth.audio_bearer")
        self.assertEqual(f["severity"], "warn")
        self.assertEqual(f["evidence"]["addr"], "DF:EF:23:E9:B8:4B")
        self.assertIn("network bluetooth repair --addr DF:EF:23:E9:B8:4B", f["fix"])

    def test_classic_bond_clears_finding(self):
        bt = {"devices": [{"name": "X", "addr": "DF:EF:23:E9:B8:4B", "paired": True,
                           "audio": True, "bredr_paired": True}]}
        self.assertEqual(overview._bluetooth_findings(bt), [])

    def test_no_bluetooth_data(self):
        self.assertEqual(overview._bluetooth_findings(None), [])


if __name__ == "__main__":
    unittest.main()
