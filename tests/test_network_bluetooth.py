"""Tests for Bluetooth bond parsing + guided classic (BR/EDR) repair.

Run from repo root:  python3 -m unittest tests.test_network_bluetooth -v
No bluetoothctl is executed: core.run and core.which are mocked.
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

ADDR = "DF:EF:23:E9:B8:4B"

LE_ONLY_INFO = f"""Device {ADDR} (public)
\tName: Vieta Pro Bone 2
\tClass: 0x00240404 (2360324)
\tPaired: yes
\tBonded: yes
\tTrusted: yes
\tConnected: yes
\tBREDR.Paired: no
\tBREDR.Bonded: no
\tBREDR.Connected: no
\tLE.Paired: yes
\tLE.Bonded: yes
\tLE.Connected: yes
"""

CLASSIC_INFO = f"""Device {ADDR} (public)
\tName: Vieta Pro Bone 2
\tClass: 0x00240404 (2360324)
\tPaired: yes
\tBonded: yes
\tTrusted: yes
\tConnected: yes
\tBREDR.Paired: yes
\tBREDR.Bonded: yes
\tBREDR.Connected: yes
"""

KEYBOARD_INFO = """Device 6F:0B:A6:9A:A0:8C (public)
\tName: Keyboard
\tClass: 0x00000540 (1344)
\tPaired: yes
\tConnected: no
"""


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


class ParseInfoTests(unittest.TestCase):
    def test_parse_le_only_audio_device(self):
        info = network._bt_parse_info(LE_ONLY_INFO)
        self.assertTrue(info["paired"])
        self.assertTrue(info["audio"])
        self.assertIs(info["bredr_paired"], False)
        self.assertIs(info["le_paired"], True)
        self.assertEqual(info["class"], 0x00240404)

    def test_parse_classic_device(self):
        info = network._bt_parse_info(CLASSIC_INFO)
        self.assertTrue(info["bredr_paired"])
        self.assertIs(info["le_paired"], None)

    def test_parse_non_audio_device(self):
        info = network._bt_parse_info(KEYBOARD_INFO)
        self.assertFalse(info["audio"])

    def test_audio_uuid_counts(self):
        out = "Device 00:11:22:33:44:55 (public)\n\tUUID: Audio Sink    (0000110b-0000-1000-8000-00805f9b34fb)\n"
        self.assertTrue(network._bt_parse_info(out)["audio"])


class RepairTests(unittest.TestCase):
    def test_invalid_address_refused(self):
        with mock.patch.object(core, "which", return_value="/usr/bin/bluetoothctl"):
            data, _ = network.bluetooth_repair("not-a-mac")
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "invalid Bluetooth address")

    def test_refuses_when_classic_bond_present(self):
        with (
            mock.patch.object(core, "which", return_value="/usr/bin/bluetoothctl"),
            mock.patch.object(core, "run", return_value=R(0, CLASSIC_INFO)) as run,
        ):
            data, _ = network.bluetooth_repair(ADDR)
        self.assertFalse(data["ok"])
        self.assertIn("classic bond already present", data["error"])
        self.assertEqual(run.call_count, 1)

    def test_refuses_non_audio_device(self):
        with (
            mock.patch.object(core, "which", return_value="/usr/bin/bluetoothctl"),
            mock.patch.object(core, "run", return_value=R(0, KEYBOARD_INFO)),
        ):
            data, _ = network.bluetooth_repair(ADDR)
        self.assertEqual(data["error"], "not a paired audio device")

    def test_repair_runs_classic_sequence_and_verifies(self):
        calls: list[list[str]] = []

        def fake(argv, timeout=5.0, **kwargs):
            calls.append(list(argv))
            if argv[1] == "info":
                out = LE_ONLY_INFO if calls.count(["bluetoothctl", "info", ADDR]) == 1 else CLASSIC_INFO
                return R(0, out)
            if argv[1:3] == ["--timeout", "15"]:
                return R(0, "[bluetooth]# Discovery started")
            return R(0, f"ok: {argv[1]}")

        with (
            mock.patch.object(core, "which", return_value="/usr/bin/bluetoothctl"),
            mock.patch.object(core, "run", side_effect=fake),
        ):
            data, _ = network.bluetooth_repair(ADDR.lower())

        self.assertTrue(data["ok"])
        self.assertTrue(data["verified"]["bredr_paired"])
        self.assertEqual(data["addr"], ADDR)
        self.assertEqual(
            [c[1] for c in calls],
            ["info", "disconnect", "remove", "--timeout", "pair", "trust", "connect", "info"],
        )
        self.assertEqual(calls[3], ["bluetoothctl", "--timeout", "15", "scan", "bredr"])
        self.assertEqual(calls[4], ["bluetoothctl", "pair", ADDR])


if __name__ == "__main__":
    unittest.main()
