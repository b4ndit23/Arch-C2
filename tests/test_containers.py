"""Tests for lib/archc2/commands/containers.py (`containers`, `containers control`).

Run from repo root:  python3 -m unittest tests.test_containers -v
No real docker/podman is ever executed: core.which / core.run are mocked.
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
from archc2.commands import containers  # noqa: E402

CID = "a" * 64
CID2 = "b" * 64


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


def ps_line(
    cid: str = CID,
    name: str = "searxng",
    state: str = "running",
    image: str = "searxng/searxng",
) -> str:
    return json.dumps(
        {
            "ID": cid,
            "Names": name,
            "Image": image,
            "State": state,
            "Status": "Up 2 hours" if state == "running" else state.title(),
            "Ports": "",
            "CreatedAt": "2026-12-22 10:00:00 +0100 CET",
        }
    )


def control_args(engine: str = "podman", ident: str = "searxng", op: str = "pause") -> list[str]:
    return ["--engine", engine, "--container", ident, "--op", op]


class FakeEngine:
    """Records core.run calls and answers ps/op/inspect deterministically."""

    def __init__(
        self,
        *,
        ps: core.CmdResult | None = None,
        op: core.CmdResult | None = None,
        inspect: core.CmdResult | None = None,
    ) -> None:
        self.calls: list[tuple[list[str], float | None]] = []
        self.ps = ps if ps is not None else R(0, ps_line())
        self.op = op if op is not None else R(0, "searxng\n")
        self.inspect = inspect if inspect is not None else R(0, "running\n")

    def __call__(self, argv: list[str], timeout: float | None = None, **kwargs):
        self.calls.append((list(argv), timeout))
        verb = argv[1] if len(argv) > 1 else ""
        if verb == "ps":
            return self.ps
        if verb == "inspect":
            return self.inspect
        return self.op

    def op_calls(self) -> list[list[str]]:
        return [argv for argv, _ in self.calls if len(argv) > 1 and argv[1] in containers.CONTROL_OPS]


def run_control(
    argv: list[str],
    *,
    exe: str | None = "/usr/bin/podman",
    fake: FakeEngine | None = None,
) -> tuple[dict, FakeEngine, mock.MagicMock]:
    fake = fake or FakeEngine()
    which = mock.MagicMock(return_value=exe)
    with mock.patch.object(core, "which", which), \
            mock.patch.object(core, "run", side_effect=fake):
        result = containers.cmd_containers_control(argv, {})
    return result, fake, which


class RegistrationTests(unittest.TestCase):
    def test_commands_registered(self):
        for name in ("containers", "containers control"):
            self.assertIn(name, core.COMMANDS)
            self.assertTrue(callable(core.COMMANDS[name]["fn"]))


class ReadOnlyContainersCompatibilityTests(unittest.TestCase):
    def test_containers_shape_unchanged(self):
        def fake_run(argv, timeout=None, **kwargs):
            if argv[1:] == ["--version"]:
                return R(0, "Docker version 29.10.1, build deadbeef\n")
            if argv[1] == "info":
                return R(0, "")
            if argv[1:3] == ["ps", "-a"]:
                return R(0, ps_line() + "\n")
            raise AssertionError(f"unexpected argv {argv}")

        which = mock.MagicMock(side_effect=lambda name: "/usr/bin/docker" if name == "docker" else None)
        with mock.patch.object(core, "which", which), \
                mock.patch.object(core, "run", side_effect=fake_run), \
                mock.patch.object(core, "cache_put"):
            result = containers.cmd_containers([], {"json": True})

        data = result["data"]
        self.assertEqual(data["engines"], [{"name": "docker", "running": True, "version": "29.10.1"}])
        self.assertEqual(len(data["containers"]), 1)
        container = data["containers"][0]
        self.assertEqual(
            set(container),
            {"engine", "id", "name", "image", "state", "status", "ports", "created"},
        )
        self.assertEqual(container["engine"], "docker")
        self.assertEqual(container["id"], CID)
        self.assertEqual(container["name"], "searxng")
        self.assertEqual(container["state"], "running")
        self.assertEqual(container["image"], "searxng/searxng")
        self.assertEqual(result.get("warnings", []), [])


class ValidationTests(unittest.TestCase):
    def test_valid_identifiers(self):
        for ident in (
            "a",
            "searxng",
            "my.container_1",
            "Arch-C2_test.01",
            "A" * 64,
            CID,
            "0123456789abcdef" * 4,
        ):
            self.assertTrue(containers._valid_container_ident(ident), ident)

    def test_invalid_identifiers(self):
        for ident in (
            "",
            "-bad",
            ".bad",
            "_bad",
            "bad name",
            "bad/name",
            "bad:name",
            "bad$name",
            "a" * 65,
            "foo\x00",
            "searxng\n",
            None,
            123,
        ):
            self.assertFalse(containers._valid_container_ident(ident), repr(ident))

    def test_invalid_engine_no_engine_call(self):
        for bad in ("lxc", "Docker", "", "docker;rm"):
            result, fake, which = run_control(control_args(engine=bad))
            self.assertEqual(fake.calls, [])
            which.assert_not_called()
            data = result["data"]
            self.assertFalse(data["ok"])
            self.assertIsNone(data["exit_code"])
            self.assertIn("invalid --engine", data["error"])
            self.assertIn(bad, data["error"])
            self.assertTrue(result["warnings"])

    def test_invalid_op_no_engine_call(self):
        result, fake, which = run_control(control_args(op="bogus"))
        self.assertEqual(fake.calls, [])
        which.assert_not_called()
        data = result["data"]
        self.assertFalse(data["ok"])
        self.assertIsNone(data["exit_code"])
        self.assertIn("invalid --op 'bogus'", data["error"])
        for op in containers.CONTROL_OPS:
            self.assertIn(op, data["error"])
        # Remove/kill/exec are never accepted.
        for forbidden in ("rm", "remove", "kill", "exec", "reset"):
            res, fake2, _ = run_control(control_args(op=forbidden))
            self.assertEqual(fake2.calls, [])
            self.assertFalse(res["data"]["ok"])

    def test_invalid_container_no_engine_call(self):
        for bad in ("bad name!", "-leading", "a" * 65, ".hidden", "x;y"):
            argv = control_args(ident=bad)
            if bad.startswith("-"):
                argv = ["--engine", "podman", f"--container={bad}", "--op", "pause"]
            result, fake, which = run_control(argv)
            self.assertEqual(fake.calls, [])
            which.assert_not_called()
            data = result["data"]
            self.assertFalse(data["ok"])
            self.assertIn("--container must match", data["error"])


class ControlArgvTests(unittest.TestCase):
    def test_argv_mapping_per_op(self):
        before_state = {
            "start": "exited",
            "stop": "running",
            "restart": "running",
            "pause": "running",
            "unpause": "paused",
        }
        after_state = {
            "start": "running",
            "stop": "exited",
            "restart": "running",
            "pause": "paused",
            "unpause": "running",
        }
        for op in containers.CONTROL_OPS:
            with self.subTest(op=op):
                fake = FakeEngine(
                    ps=R(0, ps_line(state=before_state[op]) + "\n"),
                    op=R(0, "searxng\n"),
                    inspect=R(0, after_state[op] + "\n"),
                )
                result, fake, which = run_control(
                    control_args(engine="podman", ident="searxng", op=op),
                    exe="/usr/bin/podman",
                    fake=fake,
                )
                which.assert_called_once_with("podman")
                self.assertEqual(
                    fake.calls,
                    [
                        (["/usr/bin/podman", "ps", "-a", "--format", "{{json .}}"], containers.PS_TIMEOUT),
                        (["/usr/bin/podman", op, "searxng"], containers.CONTROL_TIMEOUT),
                        (
                            ["/usr/bin/podman", "inspect", "-f", "{{.State.Status}}", "searxng"],
                            containers.STATE_TIMEOUT,
                        ),
                    ],
                )
                self.assertEqual(containers.CONTROL_TIMEOUT, 30.0)
                data = result["data"]
                self.assertTrue(result["data"]["ok"])
                self.assertEqual(
                    data,
                    {
                        "ok": True,
                        "engine": "podman",
                        "container": {
                            "id": CID,
                            "name": "searxng",
                            "state_before": before_state[op],
                        },
                        "op": op,
                        "exit_code": 0,
                        "output": "searxng",
                        "stderr": "",
                        "error": None,
                        "state_after": after_state[op],
                    },
                )
                self.assertIn("ok", result["text"])

    def test_docker_engine_uses_docker_exe(self):
        fake = FakeEngine(op=R(0, "searxng\n"), inspect=R(0, "paused\n"))
        result, fake, which = run_control(
            control_args(engine="docker", ident="searxng", op="pause"),
            exe="/usr/bin/docker",
            fake=fake,
        )
        which.assert_called_once_with("docker")
        self.assertEqual(fake.op_calls(), [["/usr/bin/docker", "pause", "searxng"]])
        self.assertTrue(result["data"]["ok"])
        self.assertEqual(result["data"]["engine"], "docker")

    def test_full_hex_id_and_short_id_prefix(self):
        fake = FakeEngine(op=R(0, CID + "\n"), inspect=R(0, "paused\n"))
        result, fake, _ = run_control(
            control_args(ident=CID, op="pause"), fake=fake,
        )
        self.assertEqual(fake.op_calls(), [["/usr/bin/podman", "pause", CID]])
        self.assertEqual(result["data"]["container"]["id"], CID)

        fake2 = FakeEngine(op=R(0, CID + "\n"), inspect=R(0, "paused\n"))
        result2, fake2, _ = run_control(
            control_args(ident=CID[:12], op="pause"), fake=fake2,
        )
        self.assertTrue(result2["data"]["ok"])
        self.assertEqual(fake2.op_calls(), [["/usr/bin/podman", "pause", CID[:12]]])
        self.assertEqual(result2["data"]["container"]["name"], "searxng")

    def test_comma_separated_names(self):
        fake = FakeEngine(ps=R(0, ps_line(name="alias,searxng") + "\n"))
        result, fake, _ = run_control(control_args(ident="searxng"), fake=fake)
        self.assertTrue(result["data"]["ok"])
        self.assertEqual(result["data"]["container"]["name"], "alias,searxng")
        self.assertEqual(fake.op_calls(), [["/usr/bin/podman", "pause", "searxng"]])


class ControlRefusalTests(unittest.TestCase):
    def test_container_not_in_engine_list_is_refused(self):
        fake = FakeEngine(ps=R(0, ps_line(name="other-container") + "\n"))
        result, fake, _ = run_control(
            control_args(engine="podman", ident="searxng", op="stop"), fake=fake,
        )
        self.assertEqual(fake.op_calls(), [])
        self.assertEqual(len(fake.calls), 1)  # only the authoritative ps read
        data = result["data"]
        self.assertFalse(data["ok"])
        self.assertIsNone(data["exit_code"])
        self.assertIsNone(data["state_after"])
        self.assertIn("not found on podman", data["error"])
        self.assertIn("searxng", data["error"])
        self.assertTrue(result["warnings"])

    def test_container_only_on_other_engine_is_refused(self):
        # Podman lists only its own containers; asking podman for docker's container refuses.
        fake = FakeEngine(ps=R(0, ps_line(name="docker-only") + "\n"))
        result, fake, _ = run_control(
            control_args(engine="podman", ident="podman-only", op="pause"), fake=fake,
        )
        self.assertEqual(fake.op_calls(), [])
        self.assertFalse(result["data"]["ok"])
        self.assertIn("not found on podman", result["data"]["error"])

    def test_ambiguous_id_prefix_is_refused(self):
        ps = ps_line(cid="abc123" + "0" * 58, name="one") + "\n" + ps_line(
            cid="abc123" + "1" * 58, name="two"
        )
        fake = FakeEngine(ps=R(0, ps))
        result, fake, _ = run_control(
            control_args(ident="abc123", op="pause"), fake=fake,
        )
        self.assertEqual(fake.op_calls(), [])
        self.assertFalse(result["data"]["ok"])
        self.assertIn("ambiguous", result["data"]["error"])

    def test_ps_failure_refused_without_op(self):
        fake = FakeEngine(ps=R(1, "", "Cannot connect to the Docker daemon"))
        result, fake, _ = run_control(
            control_args(engine="docker", ident="searxng", op="pause"),
            exe="/usr/bin/docker",
            fake=fake,
        )
        self.assertEqual(fake.op_calls(), [])
        self.assertEqual(len(fake.calls), 1)
        data = result["data"]
        self.assertFalse(data["ok"])
        self.assertIsNone(data["exit_code"])
        self.assertIn("cannot list docker containers", data["error"])
        self.assertIn("ps failed", data["error"])

    def test_missing_engine_binary_degrades_gracefully(self):
        result, fake, which = run_control(
            control_args(engine="podman", ident="searxng", op="pause"), exe=None,
        )
        which.assert_called_once_with("podman")
        self.assertEqual(fake.calls, [])
        data = result["data"]
        self.assertFalse(data["ok"])
        self.assertIsNone(data["exit_code"])
        self.assertIn("engine binary not found", data["error"])
        self.assertTrue(any("container not touched" in warning for warning in result["warnings"]))


class ControlFailureTests(unittest.TestCase):
    def test_nonzero_exit_returns_structured_failure(self):
        long_stderr = "Error response from daemon:  " + ("x" * 3000) + "  \n"
        fake = FakeEngine(op=R(125, "partial out", long_stderr))
        result, fake, _ = run_control(
            control_args(engine="docker", ident="searxng", op="stop"),
            exe="/usr/bin/docker",
            fake=fake,
        )
        # No inspect refresh after a failed op.
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual(fake.calls[0][0][1], "ps")
        self.assertEqual(fake.calls[1][0], ["/usr/bin/docker", "stop", "searxng"])
        data = result["data"]
        self.assertFalse(data["ok"])
        self.assertEqual(data["exit_code"], 125)
        self.assertEqual(data["engine"], "docker")
        self.assertEqual(data["op"], "stop")
        self.assertEqual(data["container"], {"id": CID, "name": "searxng", "state_before": "running"})
        self.assertIn("failed (exit 125)", data["error"])
        self.assertIsNone(data["state_after"])
        self.assertTrue(data["stderr"].startswith("Error response from daemon:"))
        self.assertLessEqual(len(data["stderr"]), containers.MAX_OUTPUT_CHARS + 1)
        self.assertTrue(data["stderr"].endswith("…"))
        self.assertIn("partial out", data["output"])
        self.assertEqual(result["text"].split(": FAILED")[0], "docker stop searxng")
        self.assertTrue(result["warnings"])

    def test_success_with_inspect_failure_reports_null_state(self):
        fake = FakeEngine(op=R(0, "searxng\n"), inspect=R(1, "", "no such container"))
        result, fake, _ = run_control(control_args(op="pause"), fake=fake)
        data = result["data"]
        self.assertTrue(data["ok"])
        self.assertEqual(data["exit_code"], 0)
        self.assertIsNone(data["state_after"])
        self.assertEqual(len(fake.calls), 3)
        self.assertEqual(fake.op_calls(), [["/usr/bin/podman", "pause", "searxng"]])

    def test_success_output_capped_and_trimmed(self):
        fake = FakeEngine(op=R(0, "  " + ("y" * 2500) + "  \n"), inspect=R(0, " Paused \n"))
        result, _, _ = run_control(control_args(op="pause"), fake=fake)
        data = result["data"]
        self.assertTrue(data["ok"])
        self.assertTrue(data["output"].startswith("y"))
        self.assertLessEqual(len(data["output"]), containers.MAX_OUTPUT_CHARS + 1)
        self.assertEqual(data["state_after"], "paused")


if __name__ == "__main__":
    unittest.main()
