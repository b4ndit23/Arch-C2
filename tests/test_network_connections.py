"""Tests for `archctl network connections` byte counters + per-socket rates.

Run from repo root:  python3 -m unittest tests.test_network_connections -v
No ss is executed: core.run is mocked; the rate cache is pointed at a temp dir.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

from archc2 import core  # noqa: E402
from archc2.commands import network  # noqa: E402

SS_TCP_WITH_INFO = (
    'tcp ESTAB     0      0      10.0.0.5:44444       93.184.216.34:443     users:(("curl",pid=1234,fd=3))\n'
    '\t cubic cwnd:10 bytes_sent:125773 bytes_acked:125774 bytes_received:72804\n'
)

SS_UDP_ROW = (
    'udp UNCONN    0      0      0.0.0.0:68          0.0.0.0:*\n'
)

SS_MIXED = (
    'udp UNCONN    0      0      0.0.0.0:68          0.0.0.0:*\n'
    'tcp ESTAB     0      0      10.0.0.5:44444     93.184.216.34:443     users:(("curl",pid=1234,fd=3))\n'
    '\t cubic cwnd:10 bytes_sent:125773 bytes_acked:125774 bytes_received:72804\n'
)


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


def tcp_ss(sent: int, recv: int, lport: int = 44444, rport: int = 443,
           pid: int = 1234) -> str:
    return (
        f'tcp ESTAB     0      0      10.0.0.5:{lport}     93.184.216.34:{rport}     '
        f'users:(("curl",pid={pid},fd=3))\n'
        f'\t cubic cwnd:10 bytes_sent:{sent} bytes_acked:{sent} bytes_received:{recv}\n'
    )


class SsParsingTests(unittest.TestCase):
    def test_info_line_merges_byte_counters(self):
        with mock.patch.object(core, "run", return_value=R(0, SS_TCP_WITH_INFO)) as run:
            rows, warnings = network.ss_rows()
        self.assertEqual(warnings, [])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["bytes_sent"], 125773)
        self.assertEqual(row["bytes_received"], 72804)
        self.assertEqual(row["pid"], 1234)
        self.assertEqual(row["process"], "curl")
        # Must invoke ss with -i for TCP byte counters.
        self.assertEqual(run.call_args.args[0], ["ss", "-H", "-tunapi"])

    def test_udp_row_has_null_counters(self):
        with mock.patch.object(core, "run", return_value=R(0, SS_UDP_ROW)):
            rows, warnings = network.ss_rows()
        self.assertEqual(warnings, [])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["proto"], "udp")
        self.assertIsNone(rows[0]["bytes_sent"])
        self.assertIsNone(rows[0]["bytes_received"])

    def test_mixed_output_keeps_udp_nulls_and_tcp_counters(self):
        with mock.patch.object(core, "run", return_value=R(0, SS_MIXED)):
            rows, _ = network.ss_rows()
        self.assertEqual(len(rows), 2)
        self.assertIsNone(rows[0]["bytes_sent"])
        self.assertIsNone(rows[0]["bytes_received"])
        self.assertEqual(rows[1]["bytes_sent"], 125773)
        self.assertEqual(rows[1]["bytes_received"], 72804)

    def test_ss_failure_warns_with_new_flag(self):
        with mock.patch.object(core, "run", return_value=R(127, "", "ss: command not found")):
            rows, warnings = network.ss_rows()
        self.assertEqual(rows, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("ss -H -tunapi failed", warnings[0])


class ConnectionsRateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.cache_dir = Path(self._tmp.name)
        self._patch = mock.patch.object(core, "CACHE_DIR", self.cache_dir)
        self._patch.start()
        self.fn = core.COMMANDS["network connections"]["fn"]

    def tearDown(self):
        self._patch.stop()
        self._tmp.cleanup()

    def _run(self, ss_out: str, age: float | None = None) -> dict:
        with (
            mock.patch.object(core, "run", return_value=R(0, ss_out)),
            mock.patch.object(core, "cache_age", return_value=age),
        ):
            return self.fn([], {})

    def test_first_call_null_rates_and_has_four_keys(self):
        res = self._run(tcp_ss(1000, 2000))
        conn = res["data"]["connections"][0]
        for k in ("bytes_sent", "bytes_received", "rx_bps", "tx_bps"):
            self.assertIn(k, conn)
        self.assertEqual(conn["bytes_sent"], 1000)
        self.assertEqual(conn["bytes_received"], 2000)
        self.assertIsNone(conn["rx_bps"])
        self.assertIsNone(conn["tx_bps"])
        cached = core.cache_get("connections_rates")
        self.assertIsInstance(cached, dict)
        self.assertEqual(len(cached["sockets"]), 1)
        # Counts shape/direction logic unchanged.
        self.assertEqual(res["data"]["counts"],
                         {"total": 1, "in": 0, "out": 1, "listen": 0, "local": 0})

    def test_second_call_computes_rates_after_elapsed(self):
        self._run(tcp_ss(1000, 2000))
        res = self._run(tcp_ss(1000 + 500, 2000 + 300), age=2.0)
        conn = res["data"]["connections"][0]
        self.assertEqual(conn["tx_bps"], 250)  # 500 / 2.0
        self.assertEqual(conn["rx_bps"], 150)  # 300 / 2.0

    def test_rates_null_when_elapsed_too_short(self):
        self._run(tcp_ss(1000, 2000))
        res = self._run(tcp_ss(2000, 4000), age=0.5)
        conn = res["data"]["connections"][0]
        self.assertIsNone(conn["rx_bps"])
        self.assertIsNone(conn["tx_bps"])

    def test_counter_reset_gives_null_rates(self):
        self._run(tcp_ss(5000, 9000))
        res = self._run(tcp_ss(100, 200), age=2.0)
        conn = res["data"]["connections"][0]
        self.assertIsNone(conn["rx_bps"])
        self.assertIsNone(conn["tx_bps"])

    def test_snapshot_pruned_to_live_sockets(self):
        two = tcp_ss(1000, 2000, lport=44444) + tcp_ss(50, 60, lport=44445, pid=2222)
        self._run(two)
        cached = core.cache_get("connections_rates")
        self.assertEqual(len(cached["sockets"]), 2)

        # Socket 44445 closes; only 44444 remains live.
        self._run(tcp_ss(1200, 2300, lport=44444), age=2.0)
        cached = core.cache_get("connections_rates")
        self.assertEqual(len(cached["sockets"]), 1)
        key = next(iter(cached["sockets"]))
        self.assertIn("10.0.0.5:44444", key)
        self.assertEqual(cached["sockets"][key], [1200, 2300])

    def test_udp_only_run_does_not_overwrite_snapshot(self):
        self._run(tcp_ss(1000, 2000))
        res = self._run(SS_UDP_ROW, age=2.0)
        conn = res["data"]["connections"][0]
        self.assertEqual(conn["proto"], "udp")
        self.assertIsNone(conn["bytes_sent"])
        self.assertIsNone(conn["bytes_received"])
        self.assertIsNone(conn["rx_bps"])
        self.assertIsNone(conn["tx_bps"])
        # No row carried counters → previous snapshot left untouched.
        cached = core.cache_get("connections_rates")
        self.assertEqual(len(cached["sockets"]), 1)

    def test_text_appends_rate_suffix_only_when_rates_present(self):
        self._run(tcp_ss(1000, 2000), age=2.0)
        res = self._run(tcp_ss(1000 + 4096, 2000 + 2048), age=2.0)
        text = res["text"]
        self.assertIn("↓1.0 KiB/s", text)
        self.assertIn("↑2.0 KiB/s", text)

        first = self._run(tcp_ss(1000, 2000), age=None)
        self.assertNotIn("↓", first["text"])
        self.assertNotIn("↑", first["text"])

    def test_cache_file_shape(self):
        self._run(tcp_ss(1000, 2000))
        raw = json.loads((self.cache_dir / "connections_rates.json").read_text())
        self.assertIn("saved_at", raw)
        self.assertIsInstance(raw["data"]["sockets"], dict)
        self.assertLess(abs(time.time() - raw["saved_at"]), 60)


if __name__ == "__main__":
    unittest.main()
