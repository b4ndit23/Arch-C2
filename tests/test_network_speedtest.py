"""Tests for `archctl network speedtest` (Cloudflare download/upload/latency probe).

Run from repo root:  python3 -m unittest tests.test_network_speedtest -v
No network is touched: speedtest() takes an injected opener and a fake clock.
"""

from __future__ import annotations

import io
import re
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

from archc2 import core  # noqa: E402
from archc2.commands import network  # noqa: E402

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class FakeResponse:
    def __init__(self, body: bytes = b"") -> None:
        self._body = body
        self._pos = 0

    def read(self, amt: int = -1) -> bytes:
        if amt is None or amt < 0:
            chunk = self._body[self._pos:]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos:self._pos + amt]
        self._pos += len(chunk)
        return chunk

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


class FakeClock:
    """Stands in for network.time; the opener advances it to simulate transfer time."""

    def __init__(self) -> None:
        self.t = 1000.0

    def monotonic(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class FakeOpener:
    def __init__(self, respond) -> None:
        self.respond = respond
        self.calls: list[tuple[object, float | None]] = []

    def open(self, req, timeout=None):
        self.calls.append((req, timeout))
        return self.respond(req, timeout)


def happy_opener(clock: FakeClock, latency_steps: list[float] | None = None) -> FakeOpener:
    """Latency GETs advance by latency_steps (default 0.125 s), down 0.5 s, up 0.25 s."""
    steps = list(latency_steps or [0.125, 0.125, 0.125])
    lat_index = {"i": 0}

    def respond(req, timeout):
        url = req.full_url
        if url == network.SPEEDTEST_LAT_URL:
            step = steps[min(lat_index["i"], len(steps) - 1)]
            lat_index["i"] += 1
            clock.advance(step)
            return FakeResponse(b"")
        if url == network.SPEEDTEST_DOWN_URL:
            clock.advance(0.5)
            return FakeResponse(b"x" * network.SPEEDTEST_DOWN_BYTES)
        if url == network.SPEEDTEST_UP_URL:
            clock.advance(0.25)
            return FakeResponse(b"")
        raise AssertionError(f"unexpected URL {url}")

    return FakeOpener(respond)


class SpeedtestSuccessTests(unittest.TestCase):
    def test_success_math_and_request_shape(self):
        clock = FakeClock()
        opener = happy_opener(clock)
        with mock.patch.object(network, "time", clock):
            data, warnings = network.speedtest(opener=opener)

        self.assertEqual(warnings, [])
        self.assertEqual(data["download_mbps"], 80.0)   # 5_000_000 B * 8 / 0.5 s / 1e6
        self.assertEqual(data["upload_mbps"], 32.0)     # 1_000_000 B * 8 / 0.25 s / 1e6
        self.assertEqual(data["latency_ms"], 125.0)     # 0.125 s
        self.assertEqual(data["server"], "speed.cloudflare.com")
        self.assertEqual(data["download_bytes"], 5_000_000)
        self.assertEqual(data["upload_bytes"], 1_000_000)
        self.assertEqual(data["duration_ms"], 1125)     # 3*125 + 500 + 250 ms
        self.assertRegex(data["checked_at"], ISO_UTC_RE)

        # 3 latency GETs + 1 download GET + 1 upload POST.
        self.assertEqual(len(opener.calls), 5)
        urls = [req.full_url for req, _ in opener.calls]
        self.assertEqual(urls[:3], [network.SPEEDTEST_LAT_URL] * 3)
        self.assertEqual(urls[3], network.SPEEDTEST_DOWN_URL)
        self.assertEqual(urls[4], network.SPEEDTEST_UP_URL)

        for req, timeout in opener.calls:
            self.assertIsNotNone(timeout)
            self.assertLessEqual(timeout, 25.0)
            self.assertTrue((req.get_header("User-agent") or "").startswith(f"arch-c2/{core.VERSION}"))

        down_req = opener.calls[3][0]
        self.assertEqual(down_req.get_method(), "GET")
        up_req = opener.calls[4][0]
        self.assertEqual(up_req.get_method(), "POST")
        self.assertEqual(len(up_req.data or b""), 1_000_000)

    def test_latency_is_median_of_three(self):
        clock = FakeClock()
        # 125 ms, 62.5 ms, 250 ms -> median 125.0 (mean would be 145.8).
        opener = happy_opener(clock, latency_steps=[0.125, 0.0625, 0.25])
        with mock.patch.object(network, "time", clock):
            data, warnings = network.speedtest(opener=opener)
        self.assertEqual(warnings, [])
        self.assertEqual(data["latency_ms"], 125.0)


class SpeedtestFailureTests(unittest.TestCase):
    def test_all_probes_fail_returns_nulls_with_warnings(self):
        clock = FakeClock()

        def respond(req, timeout):
            raise urllib.error.URLError(OSError("Name or service not known"))

        opener = FakeOpener(respond)
        with mock.patch.object(network, "time", clock):
            data, warnings = network.speedtest(opener=opener)

        self.assertIsNone(data["download_mbps"])
        self.assertIsNone(data["upload_mbps"])
        self.assertIsNone(data["latency_ms"])
        self.assertEqual(data["download_bytes"], 0)
        self.assertEqual(data["upload_bytes"], 0)
        self.assertEqual(data["server"], "speed.cloudflare.com")
        self.assertRegex(data["checked_at"], ISO_UTC_RE)
        self.assertEqual(len(warnings), 3)
        self.assertTrue(any("latency probe failed" in w for w in warnings))
        self.assertTrue(any("download probe failed" in w for w in warnings))
        self.assertTrue(any("upload probe failed" in w for w in warnings))
        # Latency loop stops after the first failure: 1 latency + down + up.
        self.assertEqual(len(opener.calls), 3)

    def test_partial_failure_keeps_other_metrics(self):
        clock = FakeClock()
        base = happy_opener(clock)
        http_err = urllib.error.HTTPError(
            network.SPEEDTEST_DOWN_URL, 503, "Service Unavailable", {}, io.BytesIO(b"")
        )

        def respond(req, timeout):
            if req.full_url == network.SPEEDTEST_DOWN_URL:
                raise http_err
            return base.respond(req, timeout)

        opener = FakeOpener(respond)
        try:
            with mock.patch.object(network, "time", clock):
                data, warnings = network.speedtest(opener=opener)
        finally:
            http_err.close()

        self.assertIsNone(data["download_mbps"])
        self.assertEqual(data["download_bytes"], 0)
        self.assertEqual(data["upload_mbps"], 32.0)
        self.assertEqual(data["latency_ms"], 125.0)
        self.assertEqual(len(warnings), 1)
        self.assertIn("download probe failed: HTTP 503", warnings[0])

    def test_timeout_is_reported_without_raising(self):
        clock = FakeClock()
        base = happy_opener(clock)

        def respond(req, timeout):
            if req.full_url == network.SPEEDTEST_UP_URL:
                raise TimeoutError("timed out")
            return base.respond(req, timeout)

        opener = FakeOpener(respond)
        with mock.patch.object(network, "time", clock):
            data, warnings = network.speedtest(opener=opener)

        self.assertEqual(data["download_mbps"], 80.0)
        self.assertIsNone(data["upload_mbps"])
        self.assertEqual(data["upload_bytes"], 0)
        self.assertEqual(len(warnings), 1)
        self.assertIn("upload probe failed", warnings[0])
        self.assertIn("timed out", warnings[0])


class RegistrationTests(unittest.TestCase):
    def test_command_registered(self):
        self.assertIn("network speedtest", core.COMMANDS)
        spec = core.COMMANDS["network speedtest"]
        self.assertTrue(callable(spec["fn"]))
        self.assertTrue(spec["help"])

    def test_handler_returns_envelope_with_text(self):
        data = {
            "download_mbps": 80.0,
            "upload_mbps": 32.0,
            "latency_ms": 125.0,
            "server": "speed.cloudflare.com",
            "download_bytes": 5_000_000,
            "upload_bytes": 1_000_000,
            "duration_ms": 1125,
            "checked_at": "2026-12-25T00:00:00Z",
        }
        fn = core.COMMANDS["network speedtest"]["fn"]
        with mock.patch.object(network, "speedtest", return_value=(data, ["latency probe failed: timed out"])):
            result = fn([], {})

        self.assertEqual(result["data"], data)
        self.assertEqual(result["warnings"], ["latency probe failed: timed out"])
        self.assertIn("down 80.0 Mbit/s", result["text"])
        self.assertIn("up 32.0 Mbit/s", result["text"])
        self.assertIn("latency 125.0 ms", result["text"])

    def test_text_with_null_metrics(self):
        text = network._speedtest_text({
            "download_mbps": None, "upload_mbps": None, "latency_ms": None,
            "server": "speed.cloudflare.com",
        })
        self.assertIn("down n/a", text)
        self.assertIn("up n/a", text)
        self.assertIn("latency n/a", text)


if __name__ == "__main__":
    unittest.main()
