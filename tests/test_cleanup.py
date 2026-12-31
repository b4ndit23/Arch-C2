"""Tests for lib/archc2/commands/cleanup.py (stdlib unittest, no sudo).

Run from repo root:  python3 -m unittest tests.test_cleanup -v

All filesystem fixtures live in a temporary HOME. pnpm/journal runners are
mocked: no real package store pruning, no real journal vacuum, no sudo.
"""

from __future__ import annotations

import os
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
from archc2.commands import cleanup, storage  # noqa: E402


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


class CleanupTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name)
        patcher = mock.patch.object(cleanup.core, "HOME", self.home)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Default to non-root so tests are independent of the CI user; root
        # runner tests opt in explicitly with mock.patch.object(cleanup, "_is_root", ...).
        root_patcher = mock.patch.object(cleanup, "_is_root", return_value=False)
        root_patcher.start()
        self.addCleanup(root_patcher.stop)

    # ---- fixtures -------------------------------------------------------

    def _old_trash_file(self, name: str = "old.txt", size: int = 4096) -> Path:
        files = self.home / ".local" / "share" / "Trash" / "files"
        info = self.home / ".local" / "share" / "Trash" / "info"
        files.mkdir(parents=True, exist_ok=True)
        info.mkdir(parents=True, exist_ok=True)
        f = files / name
        f.write_bytes(b"x" * size)
        old = time.time() - 45 * 86400
        os.utime(f, (old, old))
        (info / f"{name}.trashinfo").write_text("[Trash Info]\nPath=/tmp/x\n")
        return f

    def _new_trash_file(self, name: str = "new.txt", size: int = 2048) -> Path:
        files = self.home / ".local" / "share" / "Trash" / "files"
        files.mkdir(parents=True, exist_ok=True)
        f = files / name
        f.write_bytes(b"y" * size)
        return f

    def _thumbnail_file(self, name: str = "thumb.png", size: int = 8192) -> tuple[Path, Path]:
        root = self.home / ".cache" / "thumbnails"
        root.mkdir(parents=True, exist_ok=True)
        f = root / name
        f.write_bytes(b"t" * size)
        return root, f

    def _pnpm_store_dir(self) -> Path:
        d = self.home / ".local" / "share" / "pnpm" / "store"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _real_temp_plan(self, pacman_bytes: int = 190 * 1024**2):
        """Plan + ctx that mirror _collect_plan for the temp-HOME fixtures."""
        files_dir, info_dir = cleanup._trash_paths()
        entries, _w = cleanup._old_trash_entries()
        sizes: dict[str, int] = {}
        if entries:
            sizes, _ok, _err = storage.du_map([str(p) for p in entries], timeout=10.0)
        ctx = {
            "trash_entries": entries,
            "trash_sizes": sizes,
            "trash_files_dir": files_dir,
            "trash_info_dir": info_dir,
        }
        thumb_dir = self.home / ".cache" / "thumbnails"
        pnpm_dir = self.home / ".local" / "share" / "pnpm" / "store"
        thumb_bytes, _ok, _err = storage.du_single(thumb_dir)
        pnpm_bytes, _ok, _err = storage.du_single(pnpm_dir)
        items = [
            cleanup._item("trash.old", sum(sizes.values()), str(files_dir)),
            cleanup._item("cache.thumbnails", thumb_bytes, str(thumb_dir)),
            cleanup._item("cache.pnpm_store", pnpm_bytes, str(pnpm_dir)),
            cleanup._item("cache.hermes", 45 * 1024**3, str(self.home / ".hermes")),
            cleanup._item("pkg.pacman_cache", pacman_bytes, "/var/cache/pacman/pkg"),
            cleanup._item("log.journal", 1024**3, "/var/log/journal"),
            cleanup._item("log.journal_user", 600 * 1024**2, "/var/log/journal"),
        ]
        plan = {
            "items": items,
            "total_safe_bytes": sum(i["bytes"] for i in items if i["safe"]),
            "total_root_bytes": sum(i["bytes"] for i in items if i["requires_root"]),
        }
        return plan, ctx

    def _patch_plan(self, plan: dict, ctx: dict, warnings: list[str] | None = None):
        return mock.patch.object(
            cleanup, "_collect_plan",
            return_value=(plan, ctx, warnings or []),
        )


class RegistrationTests(unittest.TestCase):
    def test_cleanup_commands_registered(self):
        self.assertIn("cleanup plan", core.COMMANDS)
        self.assertIn("cleanup run", core.COMMANDS)


class DryRunTests(CleanupTestCase):
    def test_dry_run_is_noop(self):
        old = self._old_trash_file()
        root, thumb = self._thumbnail_file()
        plan, ctx = self._real_temp_plan()
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_execute_item") as execute:
            out = cleanup.cmd_cleanup_run([], {})
        data = out["data"]
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["applied"], [])
        self.assertNotIn("results", data)  # dry-run shape unchanged
        self.assertEqual([i["id"] for i in data["plan"]["items"]],
                         ["trash.old", "cache.thumbnails", "cache.pnpm_store",
                          "cache.hermes", "pkg.pacman_cache", "log.journal", "log.journal_user"])
        execute.assert_not_called()
        self.assertTrue(old.exists())
        self.assertTrue(thumb.exists())
        self.assertEqual(len(list(root.iterdir())), 1)


class SafeApplyTests(CleanupTestCase):
    def test_yes_without_ids_applies_only_safe_items(self):
        old = self._old_trash_file()
        new = self._new_trash_file()
        root, thumb = self._thumbnail_file()
        plan, ctx = self._real_temp_plan()
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_apply_pnpm_store") as pnpm_run, \
             mock.patch.object(cleanup, "_apply_journal_user") as journal_run:
            out = cleanup.cmd_cleanup_run(["--yes"], {})
        data = out["data"]
        self.assertFalse(data["dry_run"])
        ids = [row["id"] for row in data["results"]]
        self.assertEqual(ids, ["trash.old", "cache.thumbnails"])
        self.assertEqual([row["id"] for row in data["applied"]], ids)
        pnpm_run.assert_not_called()
        journal_run.assert_not_called()

        self.assertFalse(old.exists())
        self.assertFalse((self.home / ".local/share/Trash/info" / "old.txt.trashinfo").exists())
        self.assertTrue(new.exists())  # fresh trash entry kept
        self.assertFalse(thumb.exists())
        self.assertEqual(list(root.iterdir()), [])

        for row in data["results"]:
            self.assertEqual(row["status"], "applied")
            self.assertTrue(row["ok"])
            self.assertGreater(row["bytes_before"], 0)
            self.assertGreaterEqual(row["bytes_after"], 0)
            self.assertEqual(row["freed_bytes"], row["bytes_before"] - row["bytes_after"])
            self.assertEqual(row["bytes_freed"], row["freed_bytes"])
            self.assertIsNone(row["error"])
            self.assertTrue(row["detail"])
        trash_row, thumb_row = data["results"]
        self.assertEqual(trash_row["bytes_after"], 0)
        self.assertGreater(trash_row["freed_bytes"], 0)
        self.assertGreater(thumb_row["freed_bytes"], 0)
        self.assertLess(thumb_row["bytes_after"], thumb_row["bytes_before"])


class PlanProbeNoiseTests(unittest.TestCase):
    """pkg.pacman_cache: root-owned download-* dirs make non-root du fail with
    Permission denied on a readable directory; that is a probe limitation, not
    a plan warning (other du errors and root runs still warn)."""

    def _collect(self, pac_result: tuple[int, bool, str], root: bool = False):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            with mock.patch.object(core, "HOME", home), \
                 mock.patch.object(cleanup, "_old_trash_entries", return_value=([], [])), \
                 mock.patch.object(cleanup, "_journal_user_usage", return_value=(0, None)), \
                 mock.patch.object(cleanup, "_orphan_names", return_value=[]), \
                 mock.patch.object(cleanup, "_is_root", return_value=root), \
                 mock.patch.object(storage, "du_map", return_value=({}, True, "")), \
                 mock.patch.object(storage, "du_single",
                                   side_effect=[(0, True, ""), (0, True, ""), pac_result]), \
                 mock.patch.object(storage, "hermes_cache_target",
                                   return_value=(str(home / "cache"), 0, None)), \
                 mock.patch.object(storage, "journal_usage", return_value=(1024, None)):
                return cleanup._collect_plan()

    def test_pacman_permission_denied_is_not_a_warning(self):
        err = ("du: cannot read directory '/var/cache/pacman/pkg/download-x': Permission denied\n"
               "du: cannot read directory '/var/cache/pacman/pkg/download-y': Permission denied")
        plan, _ctx, warnings = self._collect((4096, False, err))
        self.assertEqual(warnings, [])
        pac = next(i for i in plan["items"] if i["id"] == "pkg.pacman_cache")
        self.assertEqual(pac["bytes"], 4096)  # readable subtotal still reported

    def test_pacman_other_du_error_still_warns(self):
        _plan, _ctx, warnings = self._collect((0, False, "du: cannot access '/var/cache/pacman/pkg': No such file or directory"))
        self.assertTrue(any(w.startswith("pkg.pacman_cache:") for w in warnings))

    def test_pacman_permission_denied_warns_when_root(self):
        _plan, _ctx, warnings = self._collect((0, False, "du: cannot read directory '/x': Permission denied"), root=True)
        self.assertTrue(any(w.startswith("pkg.pacman_cache:") for w in warnings))


class NewRunnerTests(CleanupTestCase):
    def _synthetic_plan(self, ctx: dict | None = None, **bytes_by_id):
        items = []
        for item_id in cleanup.ALLOWLIST:
            if item_id == "pkg.orphans":
                continue
            items.append(cleanup._item(item_id, int(bytes_by_id.get(item_id, 0)), ""))
        plan = {
            "items": items,
            "total_safe_bytes": sum(i["bytes"] for i in items if i["safe"]),
            "total_root_bytes": sum(i["bytes"] for i in items if i["requires_root"]),
        }
        return plan, ctx or {}

    def test_pnpm_store_runner_fixed_argv_and_measured_freed(self):
        self._pnpm_store_dir()
        plan, ctx = self._synthetic_plan(**{"cache.pnpm_store": 120 * 1024**2})
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup.core, "run", return_value=R(0, "Removed 5 packages\n")) as run, \
             mock.patch.object(cleanup.storage, "du_single",
                               side_effect=[(1000, True, ""), (400, True, "")]) as du:
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "cache.pnpm_store"], {})
        run.assert_called_once_with(["pnpm", "store", "prune"], timeout=120.0)
        self.assertEqual(du.call_count, 2)
        rows = out["data"]["results"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["id"], "cache.pnpm_store")
        self.assertEqual(row["label"], "pnpm store cache")
        self.assertEqual(row["status"], "applied")
        self.assertEqual(row["bytes_before"], 1000)
        self.assertEqual(row["bytes_after"], 400)
        self.assertEqual(row["freed_bytes"], 600)
        self.assertEqual(row["bytes_freed"], 600)
        self.assertIsNone(row["error"])
        self.assertEqual(row["command"], "pnpm store prune")
        self.assertTrue(row["ok"])
        self.assertEqual(out["data"]["applied"], rows)

    def test_journal_user_is_root_item_with_manual_command(self):
        self.assertTrue(cleanup.ALLOWLIST["log.journal_user"]["requires_root"])
        self.assertNotIn("log.journal_user", cleanup.AUTOMATED_RUNNERS)
        self.assertIn("log.journal_user", cleanup.ROOT_RUNNERS)
        plan, ctx = self._synthetic_plan()
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup.core, "run", return_value=R(0)) as run:
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "log.journal_user"], {})
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "refused")
        self.assertIn("requires root", row["error"])
        self.assertIn(cleanup.ALLOWLIST["log.journal_user"]["command"], row["error"])
        self.assertEqual(row["command"], cleanup.ALLOWLIST["log.journal_user"]["command"])
        self.assertIn("sudo ", row["command"])
        self.assertIn("cleanup run --yes --id log.journal_user", row["command"])
        self.assertEqual(out["data"]["applied"], [])
        run.assert_not_called()

    def test_root_journal_user_runner_when_root_fixed_argv_and_measured_freed(self):
        plan, ctx = self._synthetic_plan()
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_is_root", return_value=True), \
             mock.patch.object(cleanup.core, "run", return_value=R(0, "Vacuuming done\n")) as run, \
             mock.patch.object(cleanup.storage, "journal_usage",
                               side_effect=[(1000, None), (300, None)]) as usage:
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "log.journal_user"], {})
        run.assert_called_once_with(["journalctl", "--vacuum-size=500M"], timeout=60.0)
        self.assertEqual(usage.call_count, 2)
        row = out["data"]["results"][0]
        self.assertEqual(row["id"], "log.journal_user")
        self.assertEqual(row["label"], "user systemd journal")
        self.assertEqual(row["status"], "applied")
        self.assertEqual(row["bytes_before"], 1000)
        self.assertEqual(row["bytes_after"], 300)
        self.assertEqual(row["freed_bytes"], 700)
        self.assertEqual(row["bytes_freed"], 700)
        self.assertIsNone(row["error"])
        self.assertEqual(row["command"], cleanup.ALLOWLIST["log.journal_user"]["command"])
        self.assertIn("root vacuum", row["detail"])

    def test_root_journal_runner_when_root_fixed_argv_and_measured_freed(self):
        plan, ctx = self._synthetic_plan()
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_is_root", return_value=True), \
             mock.patch.object(cleanup.core, "run", return_value=R(0, "Vacuuming done\n")) as run, \
             mock.patch.object(cleanup.storage, "journal_usage",
                               side_effect=[(2000, None), (500, None)]) as usage:
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "log.journal"], {})
        run.assert_called_once_with(["journalctl", "--vacuum-size=500M"], timeout=60.0)
        usage.assert_any_call(user=False, timeout=10.0)
        row = out["data"]["results"][0]
        self.assertEqual(row["id"], "log.journal")
        self.assertEqual(row["status"], "applied")
        self.assertEqual(row["freed_bytes"], 1500)
        self.assertEqual(row["command"], cleanup.ALLOWLIST["log.journal"]["command"])

    def test_root_permission_denied_is_skipped_not_applied_zero_bytes(self):
        plan, ctx = self._synthetic_plan(**{"log.journal_user": 630 * 1024**2})
        denied = R(0, "Vacuuming done, freed 0B of archived journals from /var/log/journal.\n",
                   "Failed to delete archived journal /var/log/journal/x/user-1000@x.journal~: Permission denied\n")
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_is_root", return_value=True), \
             mock.patch.object(cleanup.core, "run", return_value=denied), \
             mock.patch.object(cleanup.storage, "journal_usage",
                               side_effect=[(630 * 1024**2, None), (630 * 1024**2, None)]):
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "log.journal_user"], {})
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "skipped")
        self.assertFalse(row["ok"])
        self.assertNotEqual(row["status"], "applied")
        self.assertEqual(row["freed_bytes"], 0)
        self.assertIn("permission denied", row["error"].lower())
        self.assertIn("requires root", row["error"])
        self.assertIn("permission denied", row["detail"].lower())
        self.assertTrue(any("log.journal_user" in w for w in out["warnings"]))

    def test_root_pacman_cache_runner_fixed_argv_and_measured_freed(self):
        plan, ctx = self._synthetic_plan(**{"pkg.pacman_cache": 190 * 1024**2})
        res = R(0, "==> no candidate packages found for pruning\n")
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_is_root", return_value=True), \
             mock.patch.object(cleanup.core, "run", return_value=res) as run, \
             mock.patch.object(cleanup.storage, "du_single",
                               side_effect=[(190 * 1024**2, True, ""), (60 * 1024**2, True, "")]) as du:
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "pkg.pacman_cache"], {})
        run.assert_called_once_with(["/usr/sbin/paccache", "-rk2"], timeout=120.0)
        self.assertEqual(du.call_count, 2)
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "applied")
        self.assertEqual(row["freed_bytes"], 130 * 1024**2)
        self.assertEqual(row["command"], cleanup.ALLOWLIST["pkg.pacman_cache"]["command"])

    def test_root_orphans_runner_fixed_argv_validated_names(self):
        plan, ctx = self._synthetic_plan(ctx={"orphans": ["libfoo", "bar-bin"]})
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_is_root", return_value=True), \
             mock.patch.object(cleanup.core, "run", return_value=R(0, "removing...\n")) as run:
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "pkg.orphans"], {})
        run.assert_called_once_with(
            ["/usr/sbin/pacman", "-Rns", "--noconfirm", "libfoo", "bar-bin"], timeout=300.0
        )
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "applied")
        self.assertIn("2 orphan", row["detail"])
        self.assertEqual(row["command"], cleanup.ALLOWLIST["pkg.orphans"]["command"])

    def test_root_orphans_empty_guard_and_bad_names_refused(self):
        plan, ctx = self._synthetic_plan(ctx={"orphans": []})
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_is_root", return_value=True), \
             mock.patch.object(cleanup.core, "run") as run:
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "pkg.orphans"], {})
        run.assert_not_called()
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "applied")
        self.assertTrue(row["ok"])
        self.assertIn("no orphaned packages", row["detail"])

        plan, ctx = self._synthetic_plan(ctx={"orphans": ["ok-pkg", "--evil"]})
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_is_root", return_value=True), \
             mock.patch.object(cleanup.core, "run") as run:
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "pkg.orphans"], {})
        run.assert_not_called()
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "skipped")
        self.assertFalse(row["ok"])
        self.assertIn("refused", row["detail"])

    def test_pnpm_missing_reports_skipped_not_crash(self):
        plan, ctx = self._synthetic_plan()
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup.core, "run",
                               return_value=R(127, "", "pnpm: command not found")), \
             mock.patch.object(cleanup.storage, "du_single",
                               side_effect=[(1000, True, ""), (1000, True, "")]):
            out = cleanup.cmd_cleanup_run(["--yes", "--id", "cache.pnpm_store"], {})
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "skipped")
        self.assertFalse(row["ok"])
        self.assertIn("pnpm: command not found", row["error"])
        self.assertEqual(row["freed_bytes"], 0)
        self.assertTrue(any("cache.pnpm_store" in w for w in out.get("warnings", [])))

    def test_mixed_request_runs_and_refuses_in_order(self):
        plan, ctx = self._synthetic_plan(**{"pkg.pacman_cache": 190 * 1024**2})
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup.core, "run", return_value=R(0)) as run, \
             mock.patch.object(cleanup.storage, "du_single",
                               side_effect=[(1000, True, ""), (500, True, "")]):
            out = cleanup.cmd_cleanup_run(
                ["--yes", "--id", "cache.pnpm_store", "--id", "pkg.pacman_cache", "--id", "cache.pnpm_store"],
                {},
            )
        run.assert_called_once_with(["pnpm", "store", "prune"], timeout=120.0)
        rows = out["data"]["results"]
        self.assertEqual([r["id"] for r in rows], ["cache.pnpm_store", "pkg.pacman_cache"])
        self.assertEqual(rows[0]["status"], "applied")
        self.assertEqual(rows[0]["freed_bytes"], 500)
        self.assertEqual(rows[1]["status"], "refused")
        self.assertEqual(rows[1]["bytes_before"], 190 * 1024**2)
        self.assertEqual(rows[1]["freed_bytes"], 0)
        self.assertIn("requires root", rows[1]["error"])
        self.assertIn("run manually", rows[1]["error"])
        self.assertEqual(rows[1]["command"], cleanup.ALLOWLIST["pkg.pacman_cache"]["command"])
        self.assertEqual([r["id"] for r in out["data"]["applied"]], ["cache.pnpm_store"])


class RefusalTests(CleanupTestCase):
    def _synthetic_plan(self):
        items = [cleanup._item(i, 1024 * 1024, "") for i in cleanup.ALLOWLIST if i != "pkg.orphans"]
        return {
            "items": items,
            "total_safe_bytes": 0,
            "total_root_bytes": sum(i["bytes"] for i in items if i["requires_root"]),
        }, {}

    def _run_ids(self, ids: list[str]):
        plan, ctx = self._synthetic_plan()
        with self._patch_plan(plan, ctx), \
             mock.patch.object(cleanup, "_execute_item") as execute, \
             mock.patch.object(cleanup.core, "run") as run:
            out = cleanup.cmd_cleanup_run(["--yes"] + [x for i in ids for x in ("--id", i)], {})
        return out, execute, run

    def test_root_item_refused_with_manual_command(self):
        out, execute, run = self._run_ids(["pkg.pacman_cache"])
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "refused")
        self.assertEqual(row["freed_bytes"], 0)
        self.assertIn("requires root", row["error"])
        self.assertIn(cleanup.ALLOWLIST["pkg.pacman_cache"]["command"], row["error"])
        self.assertEqual(row["command"], cleanup.ALLOWLIST["pkg.pacman_cache"]["command"])
        self.assertEqual(out["data"]["applied"], [])
        execute.assert_not_called()
        run.assert_not_called()
        self.assertTrue(any(w.startswith("refused:") for w in out["warnings"]))

    def test_cache_hermes_refused_no_automated_runner(self):
        expected = "python3 ~/Hermes/shared/git/hermes-stack/bin/stack hygiene --disk-only --apply"
        self.assertEqual(cleanup.ALLOWLIST["cache.hermes"]["command"], expected)
        self.assertNotEqual(cleanup.ALLOWLIST["cache.hermes"]["command"], "prune Hermes cache")
        self.assertNotIn("cache.hermes", cleanup.AUTOMATED_RUNNERS)
        self.assertNotIn("cache.hermes", cleanup.ROOT_RUNNERS)
        out, execute, run = self._run_ids(["cache.hermes"])
        row = out["data"]["results"][0]
        self.assertEqual(row["id"], "cache.hermes")
        self.assertEqual(row["status"], "refused")
        self.assertIn("no automated runner", row["error"])
        self.assertIn("run manually", row["error"])
        self.assertIn(expected, row["error"])
        self.assertEqual(row["command"], expected)
        execute.assert_not_called()
        run.assert_not_called()

    def test_unknown_id_refused(self):
        out, execute, run = self._run_ids(["nope.wat"])
        row = out["data"]["results"][0]
        self.assertEqual(row["id"], "nope.wat")
        self.assertEqual(row["label"], "nope.wat")
        self.assertEqual(row["status"], "refused")
        self.assertIn("unknown cleanup id", row["error"])
        self.assertEqual(row["command"], "")
        self.assertEqual(row["bytes_before"], 0)
        self.assertEqual(row["freed_bytes"], 0)
        execute.assert_not_called()
        run.assert_not_called()

    def test_log_journal_root_suggestion_refused(self):
        out, execute, run = self._run_ids(["log.journal"])
        row = out["data"]["results"][0]
        self.assertEqual(row["status"], "refused")
        self.assertIn("requires root", row["error"])
        self.assertIn(cleanup.ALLOWLIST["log.journal"]["command"], row["error"])
        self.assertIn("cleanup run --yes --id log.journal", row["error"])
        self.assertNotIn("sudo journalctl", row["error"])
        execute.assert_not_called()
        run.assert_not_called()


class RunnerCommandConstantsTests(unittest.TestCase):
    def test_only_expected_ids_have_automated_and_root_runners(self):
        self.assertEqual(
            cleanup.AUTOMATED_RUNNERS,
            frozenset({"trash.old", "cache.thumbnails", "cache.pnpm_store"}),
        )
        for rid in cleanup.AUTOMATED_RUNNERS:
            spec = cleanup.ALLOWLIST[rid]
            self.assertFalse(spec["requires_root"], rid)
            self.assertNotIn("sudo", spec["command"].split(), rid)
        self.assertEqual(
            cleanup.ROOT_RUNNERS,
            frozenset({"pkg.pacman_cache", "log.journal", "log.journal_user", "pkg.orphans"}),
        )
        self.assertFalse(cleanup.ROOT_RUNNERS & cleanup.AUTOMATED_RUNNERS)
        for rid in cleanup.ROOT_RUNNERS:
            spec = cleanup.ALLOWLIST[rid]
            self.assertTrue(spec["requires_root"], rid)
            self.assertTrue(spec["command"].startswith("sudo "), rid)
            self.assertIn("cleanup run --yes --id", spec["command"], rid)
            self.assertIn(f"--id {rid}", spec["command"], rid)
        self.assertEqual(cleanup.PNPM_PRUNE_ARGV, ("pnpm", "store", "prune"))
        self.assertEqual(cleanup.PACCACHE_ARGV, ("/usr/sbin/paccache", "-rk2"))
        self.assertEqual(cleanup.JOURNAL_VACUUM_ARGV, ("journalctl", "--vacuum-size=500M"))
        self.assertEqual(cleanup.JOURNAL_USER_ROOT_ARGV, ("journalctl", "--vacuum-size=500M"))
        self.assertEqual(cleanup.PACMAN_ORPHANS_ARGV, ("/usr/sbin/pacman", "-Rns", "--noconfirm"))


if __name__ == "__main__":
    unittest.main()
