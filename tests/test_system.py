"""Tests for lib/archc2/commands/system.py (stdlib unittest; also runs under pytest).

Run from repo root:  python3 -m unittest tests.test_system -v
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

from archc2 import core  # noqa: E402
from archc2.commands import hyprland, network, system  # noqa: E402


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


class RegistrationTests(unittest.TestCase):
    def test_commands_registered(self):
        for name in ("metrics", "watch", "updates", "processes", "services", "logs"):
            self.assertIn(name, core.COMMANDS)
            self.assertTrue(callable(core.COMMANDS[name]["fn"]))


class MetricsTests(unittest.TestCase):
    def test_metrics_live_host_shape(self):
        res = system.cmd_metrics([], {})
        data = res["data"]
        for key in ("ts", "cpu", "memory", "swap", "load", "net", "disks", "temp_c"):
            self.assertIn(key, data)
        self.assertTrue(0.0 <= data["cpu"]["percent"] <= 100.0)
        self.assertIsInstance(data["cpu"]["per_core"], list)
        self.assertGreater(len(data["cpu"]["per_core"]), 0)
        for c in data["cpu"]["per_core"]:
            self.assertTrue(0.0 <= c <= 100.0, c)
        self.assertGreater(data["memory"]["total"], 0)
        self.assertEqual(
            data["memory"]["total"] - data["memory"]["available"], data["memory"]["used"]
        )
        for key in ("total", "used", "percent"):
            self.assertIn(key, data["swap"])
        for key in ("one", "five", "fifteen"):
            self.assertIsInstance(data["load"][key], float)
        for key in ("rx_bps", "tx_bps", "iface"):
            self.assertIn(key, data["net"])
        self.assertGreaterEqual(data["net"]["rx_bps"], 0)
        self.assertGreaterEqual(data["net"]["tx_bps"], 0)
        mounts = [d["mount"] for d in data["disks"]]
        self.assertIn("/", mounts)
        for d in data["disks"]:
            self.assertEqual(set(d), {"mount", "total", "used", "percent"})
        self.assertTrue(data["temp_c"] is None or isinstance(data["temp_c"], (int, float)))


class WatchTests(unittest.TestCase):
    def test_watch_emits_ndjson_samples(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = system.cmd_watch(["--interval", "0.01", "--count", "2"], {})
        self.assertEqual(res, {"_stream": True})
        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        for ln in lines:
            sample = json.loads(ln)
            for key in ("ts", "cpu", "memory", "swap", "load", "net", "disks", "temp_c"):
                self.assertIn(key, sample)
            self.assertIn("percent", sample["cpu"])
            self.assertIn("per_core", sample["cpu"])

    def test_watch_bad_interval_is_usage_error(self):
        with self.assertRaises(SystemExit):
            system.cmd_watch(["--interval", "0", "--count", "1"], {})


class UpdatesTests(unittest.TestCase):
    CACHED = {
        "official": {"count": 1, "packages": [{"name": "a", "current": "1", "new": "2"}]},
        "aur": {"count": 0, "packages": []},
        "last_sync": "2026-01-01T00:00:00+01:00",
        "last_upgrade": None,
        "reboot_required": False,
        "pacnew": [],
        "checked_at": "2026-01-01T00:00:00+01:00",
    }

    def test_checkupdates_timeout_allows_slow_mirrors(self):
        with mock.patch.object(core, "which", return_value="/usr/bin/checkupdates"), mock.patch.object(
            core, "run", return_value=R(0, "alpha 1.0-1 -> 1.0-2\n")
        ) as run:
            warnings: list[str] = []
            system._official_updates(warnings)
        self.assertEqual(run.call_args.kwargs.get("timeout"), 45)

    def test_parse_update_lines(self):
        out = (
            "alpha 1.0-1 -> 1.0-2\n"
            "beta 2:3.0-1 -> 2:3.1-1\n"
            "aurpkg 0.9-1 -> 1.0-1 [2d11h]\n"
            "garbage line\n"
        )
        pkgs = system._parse_update_lines(out)
        self.assertEqual(len(pkgs), 3)
        self.assertEqual(pkgs[0], {"name": "alpha", "current": "1.0-1", "new": "1.0-2"})
        self.assertEqual(pkgs[2]["new"], "1.0-1")

    def test_checkupdates_rc2_no_updates_is_zero(self):
        with mock.patch.object(core, "which", return_value="/usr/bin/checkupdates"), \
                mock.patch.object(core, "run", return_value=R(2, "", "")):
            warnings: list[str] = []
            self.assertEqual(system._official_updates(warnings), {"count": 0, "packages": []})
            self.assertEqual(warnings, [])

    def test_checkupdates_missing_is_warning_and_null_count(self):
        with mock.patch.object(core, "which", return_value=None):
            warnings: list[str] = []
            out = system._official_updates(warnings)
        self.assertEqual(out, {"count": None, "packages": []})
        self.assertTrue(warnings and "checkupdates" in warnings[0])

    def test_checkupdates_failure_is_warning_and_null_count(self):
        with mock.patch.object(core, "which", return_value="/usr/bin/checkupdates"), \
                mock.patch.object(core, "run", return_value=R(1, "", "Cannot fetch updates")):
            warnings: list[str] = []
            out = system._official_updates(warnings)
        self.assertEqual(out["count"], None)
        self.assertEqual(out["packages"], [])
        self.assertTrue(warnings and "failed" in warnings[0])

    def test_yay_missing_and_timeout(self):
        with mock.patch.object(core, "which", return_value=None):
            warnings: list[str] = []
            out = system._aur_updates(warnings)
        self.assertEqual(out, {"count": None, "packages": []})
        self.assertTrue(warnings and "yay" in warnings[0])
        with mock.patch.object(core, "which", return_value="/usr/bin/yay"), \
                mock.patch.object(core, "run", return_value=R(124, "", "timeout after 20s")):
            warnings = []
            out = system._aur_updates(warnings)
        self.assertEqual(out["count"], None)
        self.assertTrue(warnings and "timed out" in warnings[0])

    def test_yay_rc1_empty_is_zero_updates(self):
        with mock.patch.object(core, "which", return_value="/usr/bin/yay"), \
                mock.patch.object(core, "run", return_value=R(1, "", "")):
            warnings: list[str] = []
            out = system._aur_updates(warnings)
        self.assertEqual(out, {"count": 0, "packages": []})
        self.assertEqual(warnings, [])

    def test_yay_failure_with_stderr_is_warning(self):
        with mock.patch.object(core, "which", return_value="/usr/bin/yay"), \
                mock.patch.object(core, "run", return_value=R(1, "", "error: network unreachable")):
            warnings: list[str] = []
            out = system._aur_updates(warnings)
        self.assertEqual(out, {"count": None, "packages": []})
        self.assertTrue(warnings and "yay -Qua failed" in warnings[0])

    def test_updates_refresh_computes_and_caches(self):
        def fake_run(argv, timeout=5.0, **kwargs):
            if argv and argv[0] == "checkupdates":
                return R(0, "alpha 1.0-1 -> 1.0-2\nbeta 2.0-1 -> 2.0-2\n")
            if argv[:2] == ["yay", "-Qua"]:
                return R(0, "yaypkg 0.9-1 -> 1.0-1 [2d]\n")
            raise AssertionError(f"unexpected run {argv!r}")

        with mock.patch.object(core, "which", return_value="/usr/bin/x"), \
                mock.patch.object(core, "run", side_effect=fake_run), \
                mock.patch.object(core, "cache_get") as cache_get, \
                mock.patch.object(core, "cache_put") as cache_put, \
                mock.patch.object(system, "_pacnew_scan", return_value=["/etc/x.pacnew"]), \
                mock.patch.object(system, "_last_sync", return_value="2026-12-19T21:20:30+01:00"), \
                mock.patch.object(system, "_last_upgrade", return_value=("2026-11-29T03:54:26+01:00", None)), \
                mock.patch.object(system, "_reboot_required", return_value=False):
            res = system.cmd_updates(["--refresh"], {})

        cache_get.assert_not_called()
        data = res["data"]
        self.assertEqual(data["official"]["count"], 2)
        self.assertEqual(data["aur"]["count"], 1)
        self.assertEqual(data["aur"]["packages"][0],
                         {"name": "yaypkg", "current": "0.9-1", "new": "1.0-1"})
        self.assertEqual(data["pacnew"], ["/etc/x.pacnew"])
        self.assertEqual(data["last_sync"], "2026-12-19T21:20:30+01:00")
        self.assertEqual(data["last_upgrade"], "2026-11-29T03:54:26+01:00")
        self.assertFalse(data["reboot_required"])
        self.assertNotIn("warnings", res)
        keys = [c.args[0] for c in cache_put.call_args_list]
        self.assertEqual(keys, ["updates", "updates_warnings"])

    def test_updates_uses_cache_without_running_tools(self):
        def cache_get(name, ttl_s=None):
            if name == "updates":
                return self.CACHED
            if name == "updates_warnings":
                return ["cached warning"]
            return None

        with mock.patch.object(core, "cache_get", side_effect=cache_get), \
                mock.patch.object(core, "run", side_effect=AssertionError("should not run")), \
                mock.patch.object(core, "cache_put") as cache_put:
            res = system.cmd_updates([], {})
        self.assertEqual(res["data"], self.CACHED)
        self.assertEqual(res["warnings"], ["cached warning"])
        cache_put.assert_not_called()

    def test_last_upgrade_parsing(self):
        iso = system._iso_from_pacman("2026-11-29T03:54:26+0100")
        self.assertIsNotNone(iso)
        self.assertIn("T", iso)
        self.assertIsNotNone(system._reboot_required(iso))


class ProcessesTests(unittest.TestCase):
    PS_OUT = (
        "  101 alice   50.0  1.5  12345 python3        python3 foo.py --bar\n"
        "  102 bob     40.0  2.0   6789 Isolated Web Co /home/u/zen/zen -contentproc --flag\n"
        "  103 root     3.0  0.1   1000 kworker/u32:10- [kworker/u32:10-kcryptd-253:0-1]\n"
    )

    def test_processes_parsing_and_truncation(self):
        with mock.patch.object(core, "run", return_value=R(0, self.PS_OUT)):
            res = system.cmd_processes([], {})
        data = res["data"]
        self.assertEqual(data["total"], 3)
        self.assertEqual(len(data["top"]), 3)
        self.assertEqual(data["top"][0]["pid"], 101)
        self.assertEqual(data["top"][0]["command"], "python3 foo.py --bar")
        self.assertEqual(data["top"][0]["rss_kb"], 12345)
        self.assertEqual(data["top"][1]["command"], "/home/u/zen/zen -contentproc --flag")
        self.assertEqual(data["top"][2]["command"], "[kworker/u32:10-kcryptd-253:0-1]")

    def test_processes_top_caps_rows(self):
        with mock.patch.object(core, "run", return_value=R(0, self.PS_OUT)):
            res = system.cmd_processes(["--top", "1"], {})
        self.assertEqual(res["data"]["total"], 3)
        self.assertEqual(len(res["data"]["top"]), 1)

    def test_processes_command_truncated_120(self):
        long_args = "x" * 300
        out = f"  200 u 1.0 0.1 10 bash           bash {long_args}\n"
        with mock.patch.object(core, "run", return_value=R(0, out)):
            res = system.cmd_processes([], {})
        self.assertEqual(len(res["data"]["top"][0]["command"]), 120)

    def test_processes_missing_ps_is_warning(self):
        with mock.patch.object(core, "run", return_value=R(127, "", "ps: command not found")):
            res = system.cmd_processes([], {})
        self.assertEqual(res["data"], {"total": 0, "top": []})
        self.assertTrue(res["warnings"])


class ServicesTests(unittest.TestCase):
    FAILED_SYSTEM = (
        "  UNIT                            LOAD   ACTIVE SUB    DESCRIPTION\n"
        "● postgresql.service              loaded failed failed PostgreSQL database server\n"
        "\n"
        "Legend: LOAD   → Reflects whether the unit definition was properly loaded.\n"
        "        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.\n"
        "\n"
        "1 loaded units listed.\n"
    )
    TIMERS = (
        "NEXT                          LEFT LAST                              PASSED UNIT                             ACTIVATES\n"
        "Wed 2026-12-23 00:00:00 CET     7h Tue 2026-12-22 00:00:02 CET            - shadow.timer                     shadow.service\n"
        "n/a                          n/a - Mon 2026-12-01 00:00:00 CET  5h 2min ago old.timer                        old.service\n"
        "\n"
        "2 timers listed.\n"
    )
    UNITS = (
        "UNIT                             LOAD   ACTIVE SUB     DESCRIPTION\n"
        "shadow.timer                     loaded active waiting Daily check\n"
        "old.timer                        loaded inactive dead    Old timer\n"
        "\n"
        "2 loaded units listed.\n"
    )
    ENABLED_SYSTEM = (
        "apparmor.service enabled disabled\n"
        "bluetooth.service enabled disabled\n"
        "docker.service enabled disabled\n"
    )
    ENABLED_USER = (
        "arch-c2.service enabled enabled\n"
        "pipewire.service enabled enabled\n"
    )
    SHOW_SYSTEM = (
        "Id=apparmor.service\nDescription=Load AppArmor profiles\nActiveState=active\nMemoryCurrent=[not set]\n"
        "\n"
        "Id=bluetooth.service\nDescription=Bluetooth service\nActiveState=active\nMemoryCurrent=4382720\n"
        "\n"
        "Id=docker.service\nDescription=Docker Application Container Engine\nActiveState=inactive\nMemoryCurrent=18446744073709551615\n"
    )
    SHOW_USER = (
        "Id=arch-c2.service\nDescription=ARCH-C2 API server\nActiveState=active\nMemoryCurrent=1048576\n"
        "\n"
        "Id=pipewire.service\nDescription=PipeWire Multimedia Service\nActiveState=inactive\nMemoryCurrent=[not set]\n"
    )

    def _fake_run(self, argv, timeout=5.0, **kwargs):
        if argv[:2] == ["systemctl", "--user"]:
            if "--failed" in argv:
                return R(1, "", "Failed to connect to bus: No medium found")
            return R(1, "", "Failed to connect to bus: No medium found")
        if argv[:2] == ["systemctl", "--failed"]:
            return R(0, self.FAILED_SYSTEM)
        if argv[:2] == ["systemctl", "list-unit-files"]:
            return R(0, self.ENABLED_SYSTEM)
        if argv[:2] == ["systemctl", "show"]:
            return R(0, self.SHOW_SYSTEM)
        if argv[:3] == ["systemctl", "list-timers", "--all"]:
            return R(0, self.TIMERS)
        if argv[:3] == ["systemctl", "list-units", "--all"]:
            return R(0, self.UNITS)
        raise AssertionError(f"unexpected run {argv!r}")

    def test_services_parses_failed_and_timers(self):
        with mock.patch.object(core, "run", side_effect=self._fake_run):
            res = system.cmd_services([], {})
        data = res["data"]
        self.assertEqual(len(data["failed"]), 1)
        row = data["failed"][0]
        self.assertEqual(row, {
            "unit": "postgresql.service", "scope": "system", "active": "failed",
            "sub": "failed", "description": "PostgreSQL database server",
        })
        self.assertTrue(any("user systemd manager unavailable" in w for w in res["warnings"]))
        self.assertEqual(len(data["timers"]), 2)
        shadow, old = data["timers"]
        self.assertEqual(shadow["unit"], "shadow.timer")
        self.assertEqual(shadow["scope"], "system")
        self.assertEqual(shadow["active"], "active")
        self.assertEqual(shadow["activates"], "shadow.service")
        self.assertTrue(shadow["next"].startswith("2026-12-23T00:00:00"))
        self.assertEqual(old["active"], "inactive")
        self.assertIsNone(old["next"])
        boot = data["boot"]
        self.assertEqual(boot["count"], 3)
        self.assertEqual(boot["total_memory_bytes"], 4382720)
        self.assertEqual(
            [u["unit"] for u in boot["units"]],
            ["bluetooth.service", "apparmor.service", "docker.service"],
        )
        bluetooth, apparmor, docker = boot["units"]
        self.assertEqual(bluetooth, {
            "unit": "bluetooth.service", "scope": "system", "state": "active",
            "description": "Bluetooth service", "memory_bytes": 4382720,
        })
        self.assertEqual(apparmor["state"], "active")
        self.assertIsNone(apparmor["memory_bytes"])
        self.assertEqual(docker["state"], "inactive")
        self.assertIsNone(docker["memory_bytes"])

    def test_services_boot_includes_user_units_and_sorts(self):
        def fake(argv, timeout=5.0, **kwargs):
            if argv[:2] == ["systemctl", "--user"]:
                if "--failed" in argv:
                    return R(0, "")
                if argv[2:3] == ["list-unit-files"]:
                    return R(0, self.ENABLED_USER)
                if argv[2:3] == ["show"]:
                    self.assertIn("arch-c2.service", argv)
                    self.assertIn("pipewire.service", argv)
                    return R(0, self.SHOW_USER)
            if argv[:2] == ["systemctl", "--failed"]:
                return R(0, self.FAILED_SYSTEM)
            if argv[:2] == ["systemctl", "list-unit-files"]:
                return R(0, self.ENABLED_SYSTEM)
            if argv[:2] == ["systemctl", "show"]:
                return R(0, self.SHOW_SYSTEM)
            if argv[:3] == ["systemctl", "list-units", "--all"]:
                return R(0, self.UNITS)
            if argv[:3] == ["systemctl", "list-timers", "--all"]:
                return R(0, self.TIMERS)
            raise AssertionError(f"unexpected run {argv!r}")

        with mock.patch.object(core, "run", side_effect=fake):
            res = system.cmd_services([], {})
        boot = res["data"]["boot"]
        self.assertEqual(boot["count"], 5)
        self.assertEqual(boot["total_memory_bytes"], 4382720 + 1048576)
        self.assertEqual(
            [(u["scope"], u["unit"]) for u in boot["units"]],
            [
                ("system", "bluetooth.service"),
                ("user", "arch-c2.service"),
                ("system", "apparmor.service"),
                ("system", "docker.service"),
                ("user", "pipewire.service"),
            ],
        )
        self.assertEqual(boot["units"][1]["state"], "active")
        self.assertEqual(boot["units"][1]["memory_bytes"], 1048576)
        self.assertEqual(boot["units"][4]["state"], "inactive")
        self.assertIsNone(boot["units"][4]["memory_bytes"])
        self.assertEqual(res.get("warnings", []), [])

    def test_services_boot_show_failure_keeps_enabled_units(self):
        def fake(argv, timeout=5.0, **kwargs):
            if argv[:2] == ["systemctl", "--user"]:
                return R(1, "", "Failed to connect to bus: No medium found")
            if argv[:2] == ["systemctl", "--failed"]:
                return R(0, "")
            if argv[:2] == ["systemctl", "list-unit-files"]:
                return R(0, self.ENABLED_SYSTEM)
            if argv[:2] == ["systemctl", "show"]:
                return R(1, "", "Failed to connect to bus: No medium found")
            if argv[:3] == ["systemctl", "list-timers", "--all"]:
                return R(0, "")
            raise AssertionError(f"unexpected run {argv!r}")

        with mock.patch.object(core, "run", side_effect=fake):
            res = system.cmd_services([], {})
        boot = res["data"]["boot"]
        self.assertEqual(boot["count"], 3)
        self.assertEqual(boot["total_memory_bytes"], 0)
        self.assertTrue(all(u["state"] == "unknown" for u in boot["units"]))
        self.assertTrue(all(u["memory_bytes"] is None for u in boot["units"]))
        self.assertTrue(any("systemctl show failed" in w for w in res["warnings"]))

    def test_services_boot_template_unit_skipped_from_show(self):
        seen_show: list[list[str]] = []

        def fake(argv, timeout=5.0, **kwargs):
            if argv[:2] == ["systemctl", "--user"]:
                return R(1, "", "Failed to connect to bus: No medium found")
            if argv[:2] == ["systemctl", "--failed"]:
                return R(0, "")
            if argv[:2] == ["systemctl", "list-unit-files"]:
                return R(0, "getty@.service enabled enabled\naliases.service enabled enabled\n")
            if argv[:2] == ["systemctl", "show"]:
                seen_show.append(list(argv))
                return R(0, "Id=aliases.service\nDescription=Alias test\nActiveState=active\nMemoryCurrent=2048\n")
            if argv[:3] == ["systemctl", "list-timers", "--all"]:
                return R(0, "")
            raise AssertionError(f"unexpected run {argv!r}")

        with mock.patch.object(core, "run", side_effect=fake):
            res = system.cmd_services([], {})
        self.assertEqual(len(seen_show), 1)
        self.assertNotIn("getty@.service", seen_show[0])
        self.assertIn("aliases.service", seen_show[0])
        boot = res["data"]["boot"]
        self.assertEqual(boot["count"], 2)
        self.assertEqual(boot["total_memory_bytes"], 2048)
        template = [u for u in boot["units"] if u["unit"] == "getty@.service"][0]
        self.assertEqual(template["state"], "template")
        self.assertIsNone(template["memory_bytes"])
        self.assertFalse(any("systemctl show failed" in w for w in res.get("warnings", [])))

    def test_parse_enabled_units_and_memory(self):
        parsed = system._parse_enabled_units(
            "UNIT FILE STATE PRESET\n"
            "aliases.service enabled enabled\n"
            "masked.service masked enabled\n"
            "foo.timer enabled enabled\n"
        )
        self.assertEqual(parsed, ["aliases.service", "foo.timer"])
        self.assertEqual(system._parse_memory_bytes("0"), 0)
        self.assertEqual(system._parse_memory_bytes("4096"), 4096)
        self.assertIsNone(system._parse_memory_bytes("[not set]"))
        self.assertIsNone(system._parse_memory_bytes("18446744073709551615"))
        self.assertIsNone(system._parse_memory_bytes("abc"))
        self.assertIsNone(system._parse_memory_bytes(None))

    def test_services_systemctl_missing(self):
        with mock.patch.object(core, "run", return_value=R(127, "", "systemctl: command not found")):
            res = system.cmd_services([], {})
        self.assertEqual(res["data"], {
            "failed": [],
            "timers": [],
            "boot": {"units": [], "count": 0, "total_memory_bytes": 0},
        })
        self.assertTrue(res["warnings"])


class LogsTests(unittest.TestCase):
    SAMPLE = (
        "2026-12-22T13:29:30+01:00 workstation kernel: first error password=hunter2\n"
        "2026-12-22T13:29:31+01:00 workstation systemd[1]: second " + "x" * 250 + "\n"
        "2026-12-22T13:29:32+01:00 workstation sshd[1234]: third token=abcdef123456\n"
    )

    def test_logs_newest_first_redacted_truncated(self):
        with mock.patch.object(core, "run", return_value=R(0, self.SAMPLE)):
            res = system.cmd_logs(["--limit", "2"], {})
        data = res["data"]
        self.assertEqual(data["boot_errors"], 3)
        self.assertEqual(len(data["recent"]), 2)
        newest, second = data["recent"]
        self.assertEqual(newest["ts"], "2026-12-22T13:29:32+01:00")
        self.assertEqual(newest["unit"], "sshd")
        self.assertEqual(newest["priority"], "err")
        self.assertIn("[REDACTED]", newest["message"])
        self.assertNotIn("abcdef123456", newest["message"])
        self.assertEqual(second["unit"], "systemd")
        self.assertEqual(len(second["message"]), 200)
        self.assertTrue(res.get("warnings", []) == [])

    def test_logs_limit_zero(self):
        with mock.patch.object(core, "run", return_value=R(0, self.SAMPLE)):
            res = system.cmd_logs(["--limit", "0"], {})
        self.assertEqual(res["data"]["boot_errors"], 3)
        self.assertEqual(res["data"]["recent"], [])

    def test_logs_falls_back_to_user_journal(self):
        def fake_run(argv, timeout=5.0, **kwargs):
            if "--user" in argv:
                return R(0, self.SAMPLE.splitlines(True)[0])
            return R(1, "", "No journal files were opened due to insufficient permissions.")

        with mock.patch.object(core, "run", side_effect=fake_run):
            res = system.cmd_logs([], {})
        self.assertEqual(res["data"]["boot_errors"], 1)
        self.assertEqual(len(res["data"]["recent"]), 1)
        self.assertTrue(any("system journal unreadable" in w for w in res["warnings"]))

    def test_logs_both_unreadable_is_warning_and_empty(self):
        with mock.patch.object(core, "run", return_value=R(1, "", "No journal files were found.")):
            res = system.cmd_logs([], {})
        self.assertEqual(res["data"], {"boot_errors": 0, "recent": []})
        self.assertTrue(res["warnings"] and "journalctl failed" in res["warnings"][0])

    def test_logs_empty_output_is_clean(self):
        with mock.patch.object(core, "run", return_value=R(0, "", "")):
            res = system.cmd_logs([], {})
        self.assertEqual(res["data"], {"boot_errors": 0, "recent": []})
        self.assertNotIn("warnings", res)


class SpecsParsingTests(unittest.TestCase):
    LSCPU = (
        "Architecture:                            x86_64\n"
        "Vendor ID:                               GenuineIntel\n"
        "Model name:                              Intel(R) Core(TM) i7-8650U CPU @ 1.90GHz\n"
        "Thread(s) per core:                      2\n"
        "Core(s) per socket:                      4\n"
        "Socket(s):                               1\n"
        "CPU(s):                                  8\n"
    )
    LSPCI = (
        '00:02.0 "VGA compatible controller" "Intel Corporation" "Kaby Lake-R GT2 [UHD Graphics 620]" -r07 -p00 "Lenovo" "Device 2258"\n'
        '00:1f.3 "Audio device" "Intel Corporation" "Sunrise Point-LP HD Audio" -r21 -p00 "Lenovo" "Device 2258"\n'
        '01:00.0 "3D controller" "NVIDIA Corporation" "GP108M [GeForce MX150]" -ra1 -p00 "Lenovo" "Device 2258"\n'
        '03:00.0 "Ethernet controller" "Intel Corporation" "Ethernet Connection I219-V" -r21\n'
    )

    def test_parse_lscpu(self):
        topo = system._parse_lscpu(self.LSCPU)
        self.assertEqual(topo["model"], "Intel(R) Core(TM) i7-8650U CPU @ 1.90GHz")
        self.assertEqual(topo["vendor"], "GenuineIntel")
        self.assertEqual(topo["physical_cores"], 4)
        self.assertEqual(topo["logical_threads"], 8)

    def test_parse_lscpu_derives_physical_without_sockets(self):
        text = "Model name: Test CPU\nCPU(s): 8\nThread(s) per core: 2\n"
        topo = system._parse_lscpu(text)
        self.assertEqual(topo["physical_cores"], 4)
        self.assertEqual(topo["logical_threads"], 8)

    def test_parse_lscpu_garbage_is_none(self):
        topo = system._parse_lscpu("nonsense\nCPU(s): n/a\n")
        self.assertIsNone(topo["physical_cores"])
        self.assertIsNone(topo["logical_threads"])

    def test_parse_cpuinfo_fallback(self):
        text = (
            "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Test CPU\n"
            "physical id\t: 0\ncore id\t\t: 0\ncpu cores\t: 2\n\n"
            "processor\t: 1\nvendor_id\t: GenuineIntel\nmodel name\t: Test CPU\n"
            "physical id\t: 0\ncore id\t\t: 1\ncpu cores\t: 2\n\n"
            "processor\t: 2\nvendor_id\t: GenuineIntel\nmodel name\t: Test CPU\n"
            "physical id\t: 0\ncore id\t\t: 0\ncpu cores\t: 2\n\n"
            "processor\t: 3\nvendor_id\t: GenuineIntel\nmodel name\t: Test CPU\n"
            "physical id\t: 0\ncore id\t\t: 1\ncpu cores\t: 2\n\n"
        )
        topo = system._parse_cpuinfo(text)
        self.assertEqual(topo["model"], "Test CPU")
        self.assertEqual(topo["vendor"], "GenuineIntel")
        self.assertEqual(topo["physical_cores"], 2)
        self.assertEqual(topo["logical_threads"], 4)

    def test_parse_lspci_gpus(self):
        self.assertEqual(system._parse_lspci_gpus(self.LSPCI), [
            "Intel Corporation Kaby Lake-R GT2 [UHD Graphics 620]",
            "NVIDIA Corporation GP108M [GeForce MX150]",
        ])
        self.assertEqual(system._parse_lspci_gpus(""), [])

    def test_collect_specs_falls_back_without_lscpu(self):
        def fake_read(path):
            if path == "/proc/cpuinfo":
                return "processor\t: 0\nmodel name\t: Test CPU\n\nprocessor\t: 1\nmodel name\t: Test CPU\n"
            if path.startswith("/sys/class/dmi/id/"):
                return {"sys_vendor": "LENOVO", "product_name": "20L7", "board_name": "20L7",
                        "bios_version": "N22ET79W", "bios_date": "10/30/2023"}.get(
                            path.rsplit("/", 1)[-1])
            return None

        def fake_which(name):
            return None if name == "lscpu" else "/usr/bin/lspci"

        with mock.patch.object(system, "_read_text", side_effect=fake_read), \
                mock.patch.object(core, "which", side_effect=fake_which), \
                mock.patch.object(core, "run", return_value=R(0, self.LSPCI)), \
                mock.patch.object(system, "_block_devices", return_value=(1, 512)), \
                mock.patch.object(system, "_parse_cpuinfo", return_value={
                    "model": "Test CPU", "vendor": None, "physical_cores": 1, "logical_threads": 2}):
            warnings: list[str] = []
            specs = system.collect_specs(warnings)
        self.assertEqual(specs["cpu_model"], "Test CPU")
        self.assertEqual(specs["gpus"][0], "Intel Corporation Kaby Lake-R GT2 [UHD Graphics 620]")
        self.assertEqual(specs["board"]["vendor"], "LENOVO")
        self.assertEqual(specs["board"]["board"], "20L7")
        self.assertEqual(specs["disk_count"], 1)
        self.assertEqual(specs["disk_total"], 512)
        self.assertTrue(any("lscpu not available" in w for w in warnings))


class UsersParsingTests(unittest.TestCase):
    PASSWD = (
        "root:x:0:0:root:/root:/usr/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/bin:/usr/bin/nologin\n"
        "alice:$6$salt$hash:1000:1000:Alice:/home/alice:/usr/bin/zsh\n"
        "bob:x:1001:1001:Bob:/home/bob:/bin/false\n"
        "git:x:970:970:git daemon user:/:/usr/bin/git-shell\n"
        "carol:x:1002:998:Carol:/home/carol:/usr/bin/fish\n"
        "empty:x:1003:1003:Empty:/home/empty:\n"
    )
    GROUP = "wheel:x:998:alice\naudio:x:999:alice\n"

    def test_login_shell_filter(self):
        for shell in ("/usr/bin/zsh", "/bin/bash", "/usr/bin/fish"):
            self.assertTrue(system._is_login_shell(shell), shell)
        for shell in ("/usr/bin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false",
                      "/usr/bin/git-shell", "/sbin/shutdown", ""):
            self.assertFalse(system._is_login_shell(shell), shell)

    def test_parse_passwd_accounts_and_wheel_flag(self):
        out = system._parse_passwd_accounts(self.PASSWD, self.GROUP)
        self.assertEqual([a["name"] for a in out["accounts"]], ["root", "alice", "carol"])
        self.assertEqual(out["account_count"], 3)
        self.assertFalse(out["accounts_truncated"])
        by_name = {a["name"]: a for a in out["accounts"]}
        self.assertFalse(by_name["root"]["admin"])
        self.assertTrue(by_name["alice"]["admin"])
        self.assertTrue(by_name["carol"]["admin"])  # primary gid == wheel gid
        self.assertEqual(by_name["alice"]["shell"], "/usr/bin/zsh")
        self.assertEqual(set(by_name["root"]), {"name", "home", "shell", "admin"})
        self.assertNotIn("$6$", json.dumps(out))
        self.assertNotIn("password", json.dumps(out).lower())

    def test_parse_passwd_cap_reports_total(self):
        out = system._parse_passwd_accounts(self.PASSWD, self.GROUP, limit=2)
        self.assertEqual(len(out["accounts"]), 2)
        self.assertEqual(out["account_count"], 3)
        self.assertTrue(out["accounts_truncated"])

    def test_parse_wheel_missing(self):
        self.assertEqual(system._parse_wheel("audio:x:999:alice\n"), (None, set()))

    def test_parse_who_iso(self):
        text = (
            "carol    tty1         2026-12-22 18:44\n"
            "alice    pts/0          2026-12-22 19:02 (192.168.1.50)\n"
            "garbage\n"
        )
        sessions = system._parse_who(text)
        self.assertEqual(len(sessions), 2)
        self.assertEqual(sessions[0], {"user": "carol", "tty": "tty1",
                                       "login_at": "2026-12-22T18:44:00", "remote": None})
        self.assertEqual(sessions[1]["remote"], "192.168.1.50")
        self.assertEqual(sessions[1]["login_at"], "2026-12-22T19:02:00")

    def test_parse_who_ctime_infers_year(self):
        now = dt.datetime(2026, 12, 22, 20, 0)
        text = (
            "carol    tty1         Dec 22 18:44\n"
            "alice    pts/0         Dec 31 23:10 (10.0.0.9)\n"
        )
        sessions = system._parse_who(text, now=now)
        self.assertEqual(sessions[0]["login_at"], "2026-12-22T18:44:00")
        self.assertIsNone(sessions[0]["remote"])
        self.assertEqual(sessions[1]["login_at"], "2025-12-31T23:10:00")
        self.assertEqual(sessions[1]["remote"], "10.0.0.9")

    def test_collect_users_no_live_host(self):
        def fake_read(path):
            if path == "/etc/passwd":
                return self.PASSWD
            if path == "/etc/group":
                return self.GROUP
            return None

        with mock.patch.object(core, "which", return_value=None), \
                mock.patch.object(system, "_read_text", side_effect=fake_read), \
                mock.patch.object(system, "_current_user", return_value="alice"):
            warnings: list[str] = []
            out = system.collect_users(warnings)
        self.assertEqual(out["current"], "alice")
        self.assertTrue(out["is_admin"])
        self.assertEqual(out["admin_group"], "wheel")
        self.assertEqual(out["sessions"], [])
        self.assertEqual(out["account_count"], 3)
        self.assertTrue(any("who not available" in w for w in warnings))
        self.assertNotIn("$6$", json.dumps(out))


class AudioParsingTests(unittest.TestCase):
    PACTL_INFO = json.dumps({
        "server_string": "/run/user/1000/pulse/native",
        "server_name": "PulseAudio (on PipeWire 1.6.12)",
        "server_version": "15.0.0",
        "default_sink_name": "sink.one",
        "default_source_name": "source.mic",
    })
    SINKS = json.dumps([
        {"name": "sink.one", "description": "Built-in Audio HDMI",
         "mute": False, "volume": {"front-left": {"value_percent": "20%"},
                                   "front-right": {"value_percent": "40%"}}},
        {"name": "sink.two", "mute": True, "properties": {"device.description": "USB DAC"},
         "volume": {"mono": {"value_percent": "100%"}}},
    ])
    SOURCES = json.dumps([
        {"name": "source.mic", "description": "Built-in Audio Analog Stereo",
         "mute": False, "volume": {"front-left": {"value_percent": "59%"}}},
        {"name": "source.monitor", "description": "Monitor of sink.one",
         "mute": False, "volume": {"front-left": {"value_percent": "100%"}}},
    ])

    def test_volume_percent_average_and_clamp(self):
        self.assertEqual(system._pactl_volume_percent(
            {"fl": {"value_percent": "20%"}, "fr": {"value_percent": "40%"}}), 30)
        self.assertEqual(system._pactl_volume_percent({"fl": {"value_percent": "150%"}}), 100)
        self.assertIsNone(system._pactl_volume_percent({"fl": {"value_percent": "n/a"}}))
        self.assertIsNone(system._pactl_volume_percent({}))
        self.assertIsNone(system._pactl_volume_percent(None))

    def test_parse_pactl_info(self):
        info = system._parse_pactl_info(self.PACTL_INFO)
        self.assertEqual(info["server_name"], "PulseAudio (on PipeWire 1.6.12)")
        self.assertEqual(info["server_version"], "15.0.0")
        self.assertEqual(info["default_sink_name"], "sink.one")
        self.assertEqual(system._parse_pactl_info("not json"), {})

    def test_parse_pactl_devices(self):
        sinks = system._parse_pactl_devices(self.SINKS)
        self.assertIsNotNone(sinks)
        assert sinks is not None
        self.assertEqual(len(sinks), 2)
        self.assertEqual(sinks[0], {"name": "sink.one", "description": "Built-in Audio HDMI",
                                    "volume_percent": 30, "mute": False})
        self.assertEqual(sinks[1]["description"], "USB DAC")
        self.assertTrue(sinks[1]["mute"])
        self.assertEqual(system._parse_pactl_devices("[]"), [])
        self.assertIsNone(system._parse_pactl_devices("not json"))
        self.assertIsNone(system._parse_pactl_devices("{}"))

    def test_pick_default_device(self):
        sinks = system._parse_pactl_devices(self.SINKS) or []
        self.assertEqual(system._pick_default_device(sinks, "sink.two")["name"], "sink.two")
        self.assertIsNone(system._pick_default_device(sinks, "missing"))
        self.assertIsNone(system._pick_default_device(sinks, None))

    def test_collect_audio_success(self):
        def fake_run(argv, timeout=3):
            return {
                ("pactl", "--format", "json", "info"): R(0, self.PACTL_INFO),
                ("pactl", "--format", "json", "list", "sinks"): R(0, self.SINKS),
                ("pactl", "--format", "json", "list", "sources"): R(0, self.SOURCES),
            }[tuple(argv)]

        with mock.patch.object(core, "which", return_value="/usr/bin/pactl"), \
                mock.patch.object(core, "run", side_effect=fake_run), \
                mock.patch.object(system, "_proc_names", return_value={"pipewire", "wireplumber"}):
            warnings: list[str] = []
            out = system.collect_audio(warnings)
        self.assertTrue(out["available"])
        self.assertEqual(warnings, [])
        self.assertEqual(out["server_name"], "PulseAudio (on PipeWire 1.6.12)")
        self.assertEqual(out["default_sink"]["name"], "sink.one")
        self.assertEqual(out["default_sink"]["volume_percent"], 30)
        self.assertEqual(out["default_source"]["name"], "source.mic")
        self.assertEqual(out["default_source"]["volume_percent"], 59)
        self.assertEqual(out["sink_count"], 2)
        self.assertEqual(out["source_count"], 2)
        self.assertTrue(out["pipewire"])
        self.assertTrue(out["wireplumber"])

    def test_collect_audio_missing_pactl(self):
        with mock.patch.object(core, "which", return_value=None), \
                mock.patch.object(system, "_proc_names", return_value={"pipewire"}):
            warnings: list[str] = []
            out = system.collect_audio(warnings)
        self.assertFalse(out["available"])
        self.assertIsNone(out["default_sink"])
        self.assertEqual(out["sink_count"], 0)
        self.assertTrue(out["pipewire"])
        self.assertFalse(out["wireplumber"])
        self.assertTrue(warnings and "pactl not available" in warnings[0])


class BluetoothParsingTests(unittest.TestCase):
    SHOW = (
        "Controller 00:1A:7D:DA:71:13 workstation\n"
        "\tPowered: yes\n"
        "\tDiscoverable: no\n"
        "\tPairable: yes\n"
    )

    def test_bt_parse_show(self):
        info = network._bt_parse_show(self.SHOW)
        self.assertEqual(info, {"powered": True, "discoverable": False})
        self.assertEqual(network._bt_parse_show(""), {"powered": None, "discoverable": None})

    def test_collect_bluetooth_summarizes(self):
        fake = {
            "powered": True, "discoverable": False,
            "devices": [{"name": "WH-1000XM4", "addr": "AA:BB:CC:DD:EE:FF",
                         "connected": True, "paired": True}],
            "connected": [{"name": "WH-1000XM4", "addr": "AA:BB:CC:DD:EE:FF"}],
            "connected_count": 1, "paired_count": 4,
        }
        with mock.patch.object(network, "bluetooth_info", return_value=(fake, ["bt warn"])):
            warnings: list[str] = []
            out = system.collect_bluetooth(warnings)
        self.assertEqual(out, {
            "powered": True, "discoverable": False, "connected": ["WH-1000XM4"],
            "connected_count": 1, "paired_count": 4,
        })
        self.assertEqual(warnings, ["bt warn"])

    def test_collect_bluetooth_unavailable(self):
        fake = {"powered": False, "discoverable": None, "devices": [], "connected": [],
                "connected_count": 0, "paired_count": 0}
        with mock.patch.object(network, "bluetooth_info",
                               return_value=(fake, ["bluetoothctl not available"])):
            warnings: list[str] = []
            out = system.collect_bluetooth(warnings)
        self.assertFalse(out["powered"])
        self.assertIsNone(out["discoverable"])
        self.assertEqual(out["connected"], [])
        self.assertEqual(out["paired_count"], 0)
        self.assertTrue(warnings)


HYPR_FIXTURE = '''-- hyprland.lua test fixture (temp copy only; never the real config)
local mainMod = "SUPER"

---------------------
---- BINDS ----
---------------------
hl.bind(mainMod .. " + K", hl.dsp.window.kill())
hl.bind("SUPER + mouse:272", hl.dsp.window.drag(), { mouse = true })
hl.bind("SUPER + mouse:273", hl.dsp.window.resize(), { mouse = true })
hl.bind("SUPER + V", hl.dsp.exec_cmd("cliphist list | wofi --dmenu"))
hl.bind("XF86AudioMute", hl.dsp.exec_cmd("pamixer -t"), { locked = true })
hl.bind("SUPER + P", hl.dsp.window.float({ action = "toggle" }))
hl.bind("SUPER + O", hl.dsp.workspace.toggle_special("widget"))
hl.bind("SUPER + left", hl.dsp.focus({ direction = "left" }))
for i = 1, 3 do
  hl.bind("SUPER + " .. tostring(i), hl.dsp.focus({ workspace = i }))
end

---------------------
---- WINDOW RULES ----
---------------------
-- Alacritty
hl.window_rule({
    name    = "alacritty",
    match   = { class = "^(Alacritty)$" },
    float   = true,
    size    = { 950, 700 },
    opacity = "0.9 0.4",
})

-- Picture-in-Picture
hl.window_rule({
    name    = "pip",
    match   = { title = "^(Picture-in-Picture)$" },
    float   = true,
})

-- Old pin rules (kept commented):
-- hl.window_rule({ name = "old-pin", match = { class = "^(xpad)$" }, pin = true })

---------------------
---- MOUSE BINDS ----
---------------------
'''


def _bind_by_key(parsed: dict, key: str, mods: str | None = None) -> dict:
    for b in parsed["binds"]:
        if b["keys"] == key and (mods is None or b["mods"] == mods):
            return b
    raise AssertionError(f"bind {mods}+{key} not found in {parsed['binds']}")


class HyprlandParseTests(unittest.TestCase):
    def test_window_rule_fields_parsed(self):
        parsed = hyprland._parse_lua_config(HYPR_FIXTURE)
        rules = parsed["windowrules"]
        self.assertEqual(len(rules), 2)
        first, second = rules
        self.assertEqual(first["name"], "alacritty")
        self.assertEqual(first["match"], {"class": "^(Alacritty)$"})
        self.assertEqual(first["props"], {"float": True, "size": [950, 700], "opacity": "0.9 0.4"})
        self.assertIn("name", first["raw"])
        self.assertIsInstance(first["line"], int)
        self.assertEqual(second["name"], "pip")
        self.assertEqual(second["match"], {"title": "^(Picture-in-Picture)$"})
        self.assertEqual(second["props"], {"float": True})
        # commented rules are not parsed
        self.assertNotIn("old-pin", [r["name"] for r in rules])

    def test_has_rule_matches_and_unknowns(self):
        rules = [
            {"match": {"class": "^(Alacritty)$"}},
            {"match": {"title": "^(Picture-in-Picture)$"}},
        ]
        matchers = hyprland._compile_rule_matchers(rules)
        self.assertTrue(hyprland._client_has_rule({"class": "Alacritty", "title": "x"}, matchers))
        self.assertTrue(hyprland._client_has_rule({"class": "Other", "title": "Picture-in-Picture"}, matchers))
        self.assertFalse(hyprland._client_has_rule({"class": "Other", "title": "x"}, matchers))
        self.assertFalse(hyprland._client_has_rule({"class": "Other"}, []))

        # bad regex → unknown, never an exception or a false positive
        bad = hyprland._compile_rule_matchers([{"match": {"class": "(["}}])
        self.assertIsNone(hyprland._client_has_rule({"class": "Alacritty"}, bad))

        # unsupported match field: matched class + extra field can only be unknown
        extra = hyprland._compile_rule_matchers([
            {"match": {"class": "^(Alacritty)$", "workspace": "1"}},
        ])
        self.assertIsNone(hyprland._client_has_rule({"class": "Alacritty"}, extra))
        self.assertFalse(hyprland._client_has_rule({"class": "Other"}, extra))

        # a definite match on one rule wins over an unknown rule
        mixed = hyprland._compile_rule_matchers([
            {"match": {"class": "(["}},
            {"match": {"class": "^(Alacritty)$"}},
        ])
        self.assertTrue(hyprland._client_has_rule({"class": "Alacritty"}, mixed))

    def test_bind_parse_flags_and_raw(self):
        parsed = hyprland._parse_lua_config(HYPR_FIXTURE)
        binds = parsed["binds"]
        kill = _bind_by_key(parsed, "K", "SUPER")
        self.assertEqual(kill["dispatcher"], "window.kill")
        self.assertEqual(kill["arg"], "")
        self.assertTrue(kill["editable"])
        self.assertEqual(kill["raw"], 'hl.bind(mainMod .. " + K", hl.dsp.window.kill())')
        self.assertEqual(kill["line"], HYPR_FIXTURE.splitlines().index(kill["raw"]) + 1)

        drag = _bind_by_key(parsed, "mouse:272", "SUPER")
        self.assertEqual(drag["opts"], "{ mouse = true }")
        self.assertTrue(drag["editable"])

        mute = _bind_by_key(parsed, "XF86AudioMute", "")
        self.assertEqual(mute["dispatcher"], "exec_cmd")
        self.assertEqual(mute["arg"], "pamixer -t")
        self.assertEqual(mute["opts"], "{ locked = true }")
        self.assertTrue(mute["editable"])

        special = _bind_by_key(parsed, "O", "SUPER")
        self.assertEqual(special["dispatcher"], "workspace.toggle_special")
        self.assertEqual(special["arg"], "widget")

        loop_binds = [b for b in binds if not b["editable"] and "loop" in (b["editable_reason"] or "")]
        self.assertEqual(len(loop_binds), 3)
        stripped_fixture = [ln.strip() for ln in HYPR_FIXTURE.splitlines()]
        for b in loop_binds:
            self.assertEqual(b["line"], stripped_fixture.index(b["raw"]) + 1)

    def test_rule_insert_index(self):
        lines = HYPR_FIXTURE.splitlines(keepends=True)
        idx = hyprland._find_rule_insert_index(lines)
        prefix = "".join(lines[:idx])
        suffix = "".join(lines[idx:])
        self.assertIn('name    = "pip"', prefix)
        self.assertTrue(prefix.endswith("})\n"))
        self.assertIn("-- Old pin rules", suffix)
        self.assertNotIn('name    = "pip"', suffix)

        # fallback: empty rules section → right after the section header underline
        only_header = ["-- x\n", "---- WINDOW RULES ----\n", "---------------------\n", "hl.bind('X')\n"]
        idx2 = hyprland._find_rule_insert_index(only_header)
        self.assertEqual(idx2, 3)


class HyprlandLuaGenTests(unittest.TestCase):
    def test_render_bind_line_shapes_and_refusals(self):
        self.assertEqual(
            hyprland._render_bind_line("SUPER", "K", "window.kill", ""),
            'hl.bind("SUPER + K", hl.dsp.window.kill())',
        )
        self.assertEqual(
            hyprland._render_bind_line("SUPER SHIFT", "P", "window.fullscreen", ""),
            'hl.bind("SUPER SHIFT + P", hl.dsp.window.fullscreen())',
        )
        self.assertEqual(
            hyprland._render_bind_line("SUPER", "P", "window.float", "action=toggle"),
            'hl.bind("SUPER + P", hl.dsp.window.float({ action = "toggle" }))',
        )
        self.assertEqual(
            hyprland._render_bind_line("SUPER SHIFT", "right", "window.resize",
                                       "x=100, y=0, relative=true"),
            'hl.bind("SUPER SHIFT + right", hl.dsp.window.resize({ x = 100, y = 0, relative = true }))',
        )
        self.assertEqual(
            hyprland._render_bind_line("", "1", "focus", "workspace=1"),
            'hl.bind("1", hl.dsp.focus({ workspace = 1 }))',
        )
        self.assertEqual(
            hyprland._render_bind_line("SUPER", "O", "workspace.toggle_special", "widget"),
            'hl.bind("SUPER + O", hl.dsp.workspace.toggle_special("widget"))',
        )
        self.assertEqual(
            hyprland._render_bind_line("SUPER", "V", "exec_cmd", 'notify-send "hi" \\ ok'),
            'hl.bind("SUPER + V", hl.dsp.exec_cmd("notify-send \\"hi\\" \\\\ ok"))',
        )
        self.assertEqual(
            hyprland._render_bind_line("SUPER", "N", "window.set_prop", "prop=opacity, value=0.9"),
            'hl.bind("SUPER + N", hl.dsp.window.set_prop({ prop = "opacity", value = "0.9" }))',
        )

        with self.assertRaises(ValueError):
            hyprland._render_bind_line("SUPER", "K", "not.a.dispatcher", "")
        with self.assertRaises(ValueError):
            hyprland._render_bind_line("SUPER", "K", "window.kill", "bareword")
        with self.assertRaises(ValueError):
            hyprland._render_bind_line("SUPER", "K", "exec_cmd", "")
        with self.assertRaises(ValueError):
            hyprland._render_bind_line("SUPER", "K\nhl.bind", "window.kill", "")
        with self.assertRaises(ValueError):
            hyprland._render_bind_line("SUPER", "K", "exec_cmd", "a\nb")
        with self.assertRaises(ValueError):
            hyprland._render_bind_line("SUPER; os", "K", "window.kill", "")
        with self.assertRaises(ValueError):
            hyprland._render_bind_line("SUPER", "K", "window.kill", "x=1, bad key=2")

    def test_window_rule_block(self):
        block = hyprland._render_window_rule_block(
            "slack-float", "Slack",
            {"float": True, "pin": True, "center": True, "size": (800, 600), "opacity": (0.9, 0.5)},
        )
        text = "\n".join(block)
        self.assertIn('name = "slack-float"', text)
        self.assertIn('match = { class = "^(Slack)$" }', text)
        self.assertIn("float = true", text)
        self.assertIn("pin = true", text)
        self.assertIn("center = true", text)
        self.assertIn("size = { 800, 600 }", text)
        self.assertIn('opacity = "0.9 0.5"', text)
        parsed = hyprland._parse_lua_config(text + "\n")
        rule = parsed["windowrules"][0]
        self.assertEqual(rule["name"], "slack-float")
        self.assertEqual(rule["match"], {"class": "^(Slack)$"})
        self.assertEqual(rule["props"], {
            "float": True, "pin": True, "center": True,
            "size": [800, 600], "opacity": "0.9 0.5",
        })

        escaped = hyprland._render_window_rule_block("dot", "foo.bar", {"float": True})
        parsed2 = hyprland._parse_lua_config("\n".join(escaped) + "\n")
        rule2 = parsed2["windowrules"][0]
        self.assertEqual(rule2["match"], {"class": "^(foo\\.bar)$"})
        self.assertTrue(hyprland._client_has_rule(
            {"class": "foo.bar"}, hyprland._compile_rule_matchers([rule2])
        ))
        self.assertFalse(hyprland._client_has_rule(
            {"class": "fooXbar"}, hyprland._compile_rule_matchers([rule2])
        ))


class HyprlandGuardTests(unittest.TestCase):
    def _tmp(self, text: str = HYPR_FIXTURE):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        base = Path(td.name)
        cfg = base / "hyprland.lua"
        cfg.write_text(text, encoding="utf-8")
        state = base / "state"
        return base, cfg, state

    @staticmethod
    def _fake_verify(calls: list, rc: int = 0, out: str = "config ok", err: str = ""):
        def fake_run(argv, timeout=None, input=None, env=None, cwd=None):
            calls.append(list(argv))
            if len(argv) >= 2 and argv[1] == "--verify-config":
                return R(rc, out, err)
            return R(1, "", "unexpected command: " + " ".join(argv))
        return fake_run

    def test_windowrule_add_roundtrip_and_live_apply(self):
        _base, cfg, state = self._tmp()
        original_bytes = cfg.read_bytes()
        verify_calls: list = []
        dispatch_calls: list = []
        live_state = {
            "address": "0xabc123", "class": "Alacritty", "title": "term",
            "workspace": {"id": 1, "name": "1"}, "monitor": 0, "pid": 42,
            "floating": False, "pinned": False, "fullscreen": 0,
            "at": [10, 10], "size": [600, 400], "mapped": True,
        }

        def fake_hyprctl(sig, *args, timeout=None):
            if args == ("-j", "clients"):
                return [dict(live_state)], R()
            if args == ("-j", "monitors"):
                return ([{"id": 0, "name": "eDP-1", "x": 0, "y": 0,
                          "width": 1920, "height": 1080, "scale": 1.0, "transform": 0}], R())
            return None, R(1, "", f"unexpected hyprctl args {args}")

        def fake_dispatch(sig, address, call):
            dispatch_calls.append(call)
            self.assertEqual(address, "0xabc123")
            if "window.float" in call:
                live_state["floating"] = True
            elif "window.pin" in call:
                live_state["pinned"] = True
            elif "window.center" in call:
                live_state["at"] = [(1920 - 600) // 2, (1080 - 400) // 2]
            elif "window.resize" in call:
                m = re.search(r"x = (\d+), y = (\d+)", call)
                live_state["size"] = [int(m.group(1)), int(m.group(2))]
            return True, ""

        def fake_getprop(sig, address, prop):
            return {"opacity": 0.9, "opacity_inactive": 0.5}.get(prop)

        with mock.patch.object(hyprland, "_config_path", return_value=cfg), \
                mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(hyprland, "_discover_instance",
                                  return_value=("sig", Path("/run/user/1000/hypr/sig"))), \
                mock.patch.object(hyprland, "_hyprctl", side_effect=fake_hyprctl), \
                mock.patch.object(hyprland, "_dispatch_window", side_effect=fake_dispatch), \
                mock.patch.object(hyprland, "_getprop_float", side_effect=fake_getprop), \
                mock.patch.object(core, "which", return_value="/usr/bin/Hyprland-fake"), \
                mock.patch.object(core, "run", side_effect=self._fake_verify(verify_calls)):
            res = hyprland.cmd_windowrule_add(
                ["--address", "0xabc123", "--float", "--pin", "--center",
                 "--size", "800x600", "--opacity", "0.9", "0.5"], {},
            )

        data = res["data"]
        self.assertTrue(data["ok"], data)
        self.assertTrue(data["verified"])
        self.assertTrue(data["changed"])
        self.assertEqual(data["verify_errors"], [])
        self.assertEqual(data["rule"]["name"], "alacritty-2")
        self.assertEqual(data["rule"]["props"], {
            "float": True, "pin": True, "center": True,
            "size": [800, 600], "opacity": "0.9 0.5",
        })
        self.assertEqual(data["rule"]["match"], {"class": "^(Alacritty)$"})
        self.assertEqual(data["client"]["address"], "0xabc123")
        self.assertTrue(data["client"]["has_rule"])
        # backup is the exact original; real file is the verified candidate
        backup = Path(data["backup"])
        self.assertTrue(backup.exists())
        self.assertEqual(backup.read_bytes(), original_bytes)
        new_text = cfg.read_text(encoding="utf-8")
        self.assertEqual(len(verify_calls), 1)
        self.assertTrue(verify_calls[0][1] == "--verify-config")
        # only the verify call went through core.run — no hyprctl reload
        self.assertEqual(len(verify_calls), 1)
        # rule inserted after the last active rule, before the commented block
        parsed_new = hyprland._parse_lua_config(new_text)
        names = [r["name"] for r in parsed_new["windowrules"]]
        self.assertEqual(names, ["alacritty", "pip", "alacritty-2"])
        pos_new = new_text.index('name = "alacritty-2"')
        self.assertGreater(pos_new, new_text.index('name    = "pip"'))
        self.assertLess(pos_new, new_text.index("-- Old pin rules"))
        self.assertIn('match = { class = "^(Alacritty)$" }', new_text)
        # live apply happened via address-scoped dispatchers, no reload
        self.assertTrue(data["applied"]["live"], data["applied"])
        for key in ("float", "pin", "center", "size", "opacity"):
            self.assertTrue(data["applied"][key]["live"], (key, data["applied"]))
        self.assertTrue(data["applied"]["reload_required"])
        self.assertFalse(data["applied"]["reloaded"])
        self.assertTrue(live_state["floating"])
        self.assertTrue(live_state["pinned"])
        self.assertEqual(live_state["size"], [800, 600])
        self.assertEqual(live_state["at"], [660, 340])
        self.assertEqual(len(dispatch_calls), 6)  # float, pin, center, resize, 2x set_prop
        self.assertTrue(any("window.float" in c for c in dispatch_calls))
        self.assertTrue(any("window.set_prop" in c and "opacity" in c for c in dispatch_calls))

    def test_windowrule_add_verify_failure_leaves_original(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        verify_calls: list = []
        live_state = {"address": "0xabc123", "class": "Alacritty", "title": "t",
                      "workspace": {"id": 1, "name": "1"}, "monitor": 0, "pid": 1,
                      "floating": False, "pinned": False, "fullscreen": 0,
                      "at": [0, 0], "size": [600, 400], "mapped": True}

        def fake_hyprctl(sig, *args, timeout=None):
            if args == ("-j", "clients"):
                return [dict(live_state)], R()
            return None, R(1, "", "unexpected")

        verify_calls_holder: list = []
        fake_run = self._fake_verify(verify_calls_holder, rc=1, out="", err="boom: bad lua")
        with mock.patch.object(hyprland, "_config_path", return_value=cfg), \
                mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(hyprland, "_discover_instance",
                                  return_value=("sig", Path("/run/x"))), \
                mock.patch.object(hyprland, "_hyprctl", side_effect=fake_hyprctl), \
                mock.patch.object(hyprland, "_dispatch_window") as dispatch_mock, \
                mock.patch.object(core, "which", return_value="/usr/bin/Hyprland-fake"), \
                mock.patch.object(core, "run", side_effect=fake_run):
            res = hyprland.cmd_windowrule_add(["--address", "0xabc123", "--float"], {})

        data = res["data"]
        self.assertFalse(data["ok"])
        self.assertFalse(data["verified"])
        self.assertFalse(data["changed"])
        self.assertTrue(data["backup"])
        self.assertTrue(Path(data["backup"]).exists())
        self.assertTrue(data["verify_errors"])
        self.assertIn("boom", " ".join(data["verify_errors"]))
        self.assertEqual(cfg.read_text(encoding="utf-8"), original)
        dispatch_mock.assert_not_called()
        self.assertEqual(len(verify_calls_holder), 1)

    def test_guard_refuses_symlink_and_missing_binary(self):
        base, cfg, state = self._tmp()
        link = base / "link.lua"
        link.symlink_to(cfg)
        with mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(core, "which", return_value="/usr/bin/Hyprland-fake"), \
                mock.patch.object(core, "run", side_effect=AssertionError("must not run")):
            out = hyprland._guard_write(link, HYPR_FIXTURE + "\n-- changed\n")
        self.assertFalse(out["ok"])
        self.assertIn("symlink", out["error"])
        self.assertEqual(cfg.read_text(encoding="utf-8"), HYPR_FIXTURE)

        with mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(core, "which", return_value=None), \
                mock.patch.object(core, "run", side_effect=AssertionError("must not run")):
            out2 = hyprland._guard_write(cfg, HYPR_FIXTURE + "\n-- changed\n")
        self.assertFalse(out2["ok"])
        self.assertIn("Hyprland binary not found", out2["error"])
        self.assertEqual(cfg.read_text(encoding="utf-8"), HYPR_FIXTURE)

    def test_bind_set_roundtrip(self):
        _base, cfg, state = self._tmp()
        parsed = hyprland._parse_lua_config(HYPR_FIXTURE)
        mute = _bind_by_key(parsed, "XF86AudioMute", "")
        before_lines = HYPR_FIXTURE.splitlines()
        verify_calls: list = []
        with mock.patch.object(hyprland, "_config_path", return_value=cfg), \
                mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(core, "which", return_value="/usr/bin/Hyprland-fake"), \
                mock.patch.object(core, "run", side_effect=self._fake_verify(verify_calls)):
            res = hyprland.cmd_bind_set([
                "--line", str(mute["line"]), "--expect-raw", mute["raw"],
                "--mods", "SUPER SHIFT", "--key", "M",
                "--dispatcher", "exec_cmd",
                "--arg", "pactl set-sink-mute @DEFAULT_SINK@ toggle",
            ], {})

        data = res["data"]
        self.assertTrue(data["ok"], data)
        self.assertTrue(data["verified"])
        self.assertTrue(data["changed"])
        self.assertFalse(data["applied"]["reloaded"])
        self.assertTrue(data["applied"]["reload_required"])
        new_lines = cfg.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(new_lines), len(before_lines))
        target = mute["line"] - 1
        for i, (old, new) in enumerate(zip(before_lines, new_lines)):
            if i == target:
                self.assertEqual(
                    new,
                    'hl.bind("SUPER SHIFT + M", hl.dsp.exec_cmd("pactl set-sink-mute @DEFAULT_SINK@ toggle"), { locked = true })',
                )
            else:
                self.assertEqual(new, old)
        self.assertEqual(data["before"]["raw"], mute["raw"])
        self.assertEqual(data["after"]["keys"], "M")
        self.assertEqual(data["after"]["mods"], "SUPER SHIFT")
        self.assertEqual(data["after"]["dispatcher"], "exec_cmd")
        self.assertEqual(data["after"]["opts"], "{ locked = true }")
        self.assertTrue(Path(data["backup"]).exists())
        self.assertEqual(Path(data["backup"]).read_text(encoding="utf-8"), HYPR_FIXTURE)
        self.assertEqual(len(verify_calls), 1)
        reparsed = hyprland._parse_lua_config(cfg.read_text(encoding="utf-8"))
        new_mute = _bind_by_key(reparsed, "M", "SUPER SHIFT")
        self.assertEqual(new_mute["arg"], "pactl set-sink-mute @DEFAULT_SINK@ toggle")
        self.assertEqual(new_mute["opts"], "{ locked = true }")

    def test_bind_set_stale_and_noneditable_refused(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        parsed = hyprland._parse_lua_config(HYPR_FIXTURE)
        kill = _bind_by_key(parsed, "K", "SUPER")
        loop_bind = next(b for b in parsed["binds"] if not b["editable"] and "loop" in b["editable_reason"])
        with mock.patch.object(hyprland, "_config_path", return_value=cfg), \
                mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(core, "which", return_value="/usr/bin/Hyprland-fake"), \
                mock.patch.object(core, "run", side_effect=AssertionError("must not run")):
            stale = hyprland.cmd_bind_set([
                "--line", str(kill["line"]), "--expect-raw", "hl.bind('WRONG', hl.dsp.window.kill())",
                "--mods", "SUPER", "--key", "X", "--dispatcher", "window.kill", "--arg", "",
            ], {})
            nonedit = hyprland.cmd_bind_set([
                "--line", str(loop_bind["line"]), "--expect-raw", loop_bind["raw"],
                "--mods", "SUPER", "--key", "X", "--dispatcher", "window.kill", "--arg", "",
            ], {})
            bad_dsp = hyprland.cmd_bind_set([
                "--line", str(kill["line"]), "--expect-raw", kill["raw"],
                "--mods", "SUPER", "--key", "X", "--dispatcher", "not.a.dispatcher", "--arg", "",
            ], {})
            bad_arg = hyprland.cmd_bind_set([
                "--line", str(kill["line"]), "--expect-raw", kill["raw"],
                "--mods", "SUPER", "--key", "X", "--dispatcher", "window.kill", "--arg", "bareword",
            ], {})
            newline = hyprland.cmd_bind_set([
                "--line", str(kill["line"]), "--expect-raw", kill["raw"],
                "--mods", "SUPER", "--key", "X", "--dispatcher", "exec_cmd", "--arg", "a\nb",
            ], {})
        self.assertFalse(stale["data"]["ok"])
        self.assertIn("stale", stale["data"]["error"])
        self.assertTrue(stale["data"].get("stale"))
        self.assertFalse(nonedit["data"]["ok"])
        self.assertIn("not editable", nonedit["data"]["error"])
        self.assertFalse(bad_dsp["data"]["ok"])
        self.assertFalse(bad_arg["data"]["ok"])
        self.assertFalse(newline["data"]["ok"])
        self.assertEqual(cfg.read_text(encoding="utf-8"), original)

    def test_bind_set_sha256_expect_and_verify_failure(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        parsed = hyprland._parse_lua_config(HYPR_FIXTURE)
        kill = _bind_by_key(parsed, "K", "SUPER")
        digest = hashlib.sha256(kill["raw"].encode("utf-8")).hexdigest()
        verify_calls: list = []
        with mock.patch.object(hyprland, "_config_path", return_value=cfg), \
                mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(core, "which", return_value="/usr/bin/Hyprland-fake"), \
                mock.patch.object(core, "run", side_effect=self._fake_verify(
                    verify_calls, rc=1, out="", err="parse error: bad bind")):
            res = hyprland.cmd_bind_set([
                "--line", str(kill["line"]), "--expect-raw", "sha256:" + digest,
                "--mods", "SUPER", "--key", "Q", "--dispatcher", "window.kill", "--arg", "",
            ], {})
        data = res["data"]
        self.assertFalse(data["ok"])
        self.assertFalse(data["verified"])
        self.assertFalse(data["changed"])
        self.assertTrue(data["backup"])
        self.assertTrue(Path(data["backup"]).exists())
        self.assertTrue(data["verify_errors"])
        self.assertEqual(cfg.read_text(encoding="utf-8"), original)
        self.assertEqual(len(verify_calls), 1)


if __name__ == "__main__":
    unittest.main()
