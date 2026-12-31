"""Tests for lib/archc2/commands/storage.py journals/logs probes (stdlib unittest).

Run from repo root:  python3 -m unittest tests.test_storage -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

from archc2 import core  # noqa: E402
from archc2.commands import cleanup, storage  # noqa: E402


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


def _write(path: Path, size: int, mtime: float | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


class RegistrationTests(unittest.TestCase):
    def test_storage_registered(self):
        self.assertIn("storage", core.COMMANDS)
        self.assertTrue(callable(core.COMMANDS["storage"]["fn"]))


class JournalBytesTests(unittest.TestCase):
    def test_parse_units(self):
        def usage(amount: str) -> str:
            return f"Archived and active journals take up {amount} in the file system."

        self.assertEqual(storage._parse_journal_bytes(usage("1G")), 1024**3)
        self.assertEqual(storage._parse_journal_bytes(usage("441.6M")), int(441.6 * 1024**2))
        self.assertEqual(storage._parse_journal_bytes(usage("512B")), 512)
        self.assertEqual(storage._parse_journal_bytes(usage("1.5K")), int(1.5 * 1024))
        self.assertEqual(storage._parse_journal_bytes(usage("2.5G")), int(2.5 * 1024**3))
        self.assertEqual(storage._parse_journal_bytes(usage("1024T")), 1024 * 1024**4)
        self.assertEqual(storage._parse_journal_bytes(usage("1,5G")), int(1.5 * 1024**3))

    def test_parse_rejects_garbage(self):
        for text in ("", "   ", "No journal files were found.", "take up ???", "M"):
            self.assertIsNone(storage._parse_journal_bytes(text), text)


class JournalUsageTests(unittest.TestCase):
    def test_system_usage_command_and_parse(self):
        with mock.patch.object(
            storage.core, "run", return_value=R(0, "Archived and active journals take up 1.2G in the file system.")
        ) as run:
            val, err = storage.journal_usage(user=False)
        self.assertIsNone(err)
        self.assertEqual(val, int(1.2 * 1024**3))
        run.assert_called_once_with(["journalctl", "--disk-usage"], timeout=5.0)

    def test_user_usage_command_and_parse(self):
        with mock.patch.object(
            storage.core, "run", return_value=R(0, "Archived and active journals take up 441.6M in the file system.")
        ) as run:
            val, err = storage.journal_usage(user=True)
        self.assertIsNone(err)
        self.assertEqual(val, int(441.6 * 1024**2))
        run.assert_called_once_with(["journalctl", "--user", "--disk-usage"], timeout=5.0)

    def test_failure_returns_none_and_error(self):
        with mock.patch.object(storage.core, "run", return_value=R(1, "", "No journal files were found.")):
            self.assertEqual(storage.journal_usage(user=True), (None, "No journal files were found."))
        with mock.patch.object(storage.core, "run", return_value=R(0, "weird output")):
            val, err = storage.journal_usage(user=False)
        self.assertIsNone(val)
        self.assertIn("could not parse", err or "")

    def test_journal_bytes_legacy_wrapper_keeps_zero_fallback(self):
        with mock.patch.object(storage, "journal_usage", return_value=(None, "boom")):
            self.assertEqual(storage._journal_bytes(), (0, "boom"))
        with mock.patch.object(storage, "journal_usage", return_value=(4096, None)):
            self.assertEqual(storage._journal_bytes(), (4096, None))


class ListBootsParsingTests(unittest.TestCase):
    SAMPLE = (
        "IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY\n"
        " -2 6f1c0d2e3f4a5b6c7d8e9f0a1b2c3d4e Tue 2026-12-16 09:00:00 CET  Tue 2026-12-16 10:00:00 CET\n"
        " -1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa Mon 2026-12-20 08:00:00 CET  Mon 2026-12-20 09:00:00 CET\n"
        "  0 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb Tue 2026-12-22 18:00:00 CET  Tue 2026-12-22 20:00:00 CET\n"
    )

    def test_counts_rows_not_header(self):
        self.assertEqual(storage._parse_list_boots(self.SAMPLE), 3)

    def test_header_only_is_zero(self):
        header = "IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY\n"
        self.assertEqual(storage._parse_list_boots(header), 0)

    def test_empty_and_no_journal_are_none(self):
        self.assertIsNone(storage._parse_list_boots(""))
        self.assertIsNone(storage._parse_list_boots("  \n"))
        self.assertIsNone(storage._parse_list_boots("No journal files were found.\n"))

    def test_journal_boots_uses_command(self):
        with mock.patch.object(storage.core, "run", return_value=R(0, self.SAMPLE)) as run:
            self.assertEqual(storage._journal_boots(user=True), 3)
        run.assert_called_once_with(
            ["journalctl", "--user", "--list-boots", "--no-pager"], timeout=5.0
        )
        with mock.patch.object(storage.core, "run", return_value=R(1, "", "nope")):
            self.assertIsNone(storage._journal_boots(user=False))


class ArchiveNameTests(unittest.TestCase):
    def test_log_archives(self):
        for name in (
            "pacman.log.1", "syslog.gz", "auth.log.xz", "foo.zst", "foo.bz2",
            "foo.lz4", "foo.z", "foo.old", "foo.log~", "FOO.GZ", "app.log.2024",
        ):
            self.assertTrue(storage._is_log_archive(name), name)
        for name in ("pacman.log", "syslog", "journal", "README"):
            self.assertFalse(storage._is_log_archive(name), name)

    def test_journal_files(self):
        self.assertEqual(storage._journal_kind("system.journal"), "system")
        self.assertEqual(storage._journal_kind("system@abc.journal~"), "system")
        self.assertEqual(storage._journal_kind("user-1000.journal"), "user")
        self.assertEqual(storage._journal_kind("user-1000@abc.journal~"), "user")
        self.assertEqual(storage._journal_kind("remote-remote.journal"), "other")
        self.assertTrue(storage._is_journal_archive("system@abc.journal"))
        self.assertTrue(storage._is_journal_archive("user-1000@abc.journal~"))
        self.assertFalse(storage._is_journal_archive("system.journal"))
        self.assertFalse(storage._is_journal_archive("user-1000.journal"))


class ScanLogsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "log"
        self.root.mkdir()
        self.t1 = 1_700_000_000.0
        self.t2 = 1_700_086_400.0
        _write(self.root / "app.log", 1000, self.t1)
        _write(self.root / "app.log.1", 300, self.t2)
        _write(self.root / "app.log.gz", 200, self.t1)
        _write(self.root / "old.txt~", 50, self.t1)
        _write(self.root / "sub" / "daemon.log", 500, self.t2)
        _write(self.root / "sub" / "deeper" / "inner.log", 10, self.t1)
        # journal subtree must be excluded from /var/log totals
        _write(self.root / "journal" / "machine" / "system.journal", 9999, self.t1)

    def tearDown(self):
        self._tmp.cleanup()

    def test_totals_top_files_and_archives(self):
        logs = storage._scan_logs(root=self.root, top_n=3)
        self.assertTrue(logs["available"])
        self.assertEqual(logs["dir"], str(self.root))
        # 1000 + 300 + 200 + 50 + 500 + 10 (journal subtree excluded)
        self.assertEqual(logs["total_bytes"], 2060)
        self.assertEqual(logs["file_count"], 6)
        self.assertEqual([f["bytes"] for f in logs["files"]], [1000, 500, 300])
        self.assertEqual(
            [Path(f["path"]).name for f in logs["files"]],
            ["app.log", "daemon.log", "app.log.1"],
        )
        self.assertEqual(logs["archives"], {"count": 3, "bytes": 550})
        self.assertEqual(logs["unreadable"], [])
        self.assertFalse(logs["truncated"])
        newest = logs["files"][0]
        self.assertIsNotNone(newest["mtime"])
        self.assertEqual(datetime.fromisoformat(newest["mtime"]).timestamp(), self.t1)

    def test_depth_cap(self):
        logs = storage._scan_logs(root=self.root, max_depth=1)
        paths = {Path(f["path"]).name for f in logs["files"]}
        self.assertIn("daemon.log", paths)
        self.assertNotIn("inner.log", paths)
        self.assertEqual(logs["total_bytes"], 2050)

    def test_entry_cap_marks_truncated(self):
        logs = storage._scan_logs(root=self.root, max_entries=2)
        self.assertTrue(logs["truncated"])
        self.assertLessEqual(logs["file_count"], 2)

    def test_missing_root_degrades(self):
        logs = storage._scan_logs(root=self.root / "does-not-exist")
        self.assertFalse(logs["available"])
        self.assertIsNone(logs["total_bytes"])
        self.assertIsNone(logs["file_count"])
        self.assertIsNone(logs["archives"]["count"])
        self.assertIsNone(logs["archives"]["bytes"])
        self.assertEqual(logs["files"], [])
        self.assertEqual(logs["unreadable"], [])

    def test_permission_errors_are_tolerated_and_listed(self):
        locked = self.root / "secret"
        _write(locked / "locked.log", 777, self.t1)
        real_scandir = os.scandir

        def fake_scandir(path):
            if Path(path).name == "secret":
                raise PermissionError(13, "Permission denied", str(path))
            return real_scandir(path)

        with mock.patch.object(storage.os, "scandir", side_effect=fake_scandir):
            logs = storage._scan_logs(root=self.root)
        self.assertTrue(logs["available"])
        self.assertEqual(logs["unreadable"], [str(locked)])
        self.assertEqual(logs["total_bytes"], 2060)  # locked.log not counted
        self.assertNotIn("locked.log", {Path(f["path"]).name for f in logs["files"]})

    def test_unreadable_root_marks_unavailable(self):
        with mock.patch.object(storage.os, "scandir", side_effect=PermissionError(13, "denied")):
            logs = storage._scan_logs(root=self.root)
        self.assertFalse(logs["available"])
        self.assertIsNone(logs["total_bytes"])
        self.assertEqual(logs["unreadable"], [str(self.root)])


class ScanJournalFilesTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "journal"
        machine = self.root / "machine-id"
        _write(machine / "system.journal", 100, 1_700_000_000.0)
        _write(machine / "system@boot1.journal", 200, 1_700_010_000.0)
        _write(machine / "system@old.journal~", 50, 1_699_000_000.0)
        _write(machine / "user-1000.journal", 70, 1_700_020_000.0)
        _write(machine / "user-1000@boot1.journal~", 30, 1_700_005_000.0)
        _write(machine / "remote" / "remote.journal", 5, 1_700_030_000.0)
        _write(self.root / "system.journal", 7, 1_700_040_000.0)

    def tearDown(self):
        self._tmp.cleanup()

    def test_classifies_system_user_and_other(self):
        stats, unreadable = storage._scan_journal_files(roots=(str(self.root),))
        self.assertEqual(unreadable, [])
        sys_stats = stats["system"]
        self.assertEqual(sys_stats["file_count"], 4)  # 3 in machine-id + 1 at root
        self.assertEqual(sys_stats["archived_count"], 2)
        self.assertEqual(sys_stats["file_bytes"], 357)
        self.assertEqual(sys_stats["dirs"], [str(self.root)])
        usr_stats = stats["user"]
        self.assertEqual(usr_stats["file_count"], 2)
        self.assertEqual(usr_stats["archived_count"], 1)
        self.assertEqual(usr_stats["file_bytes"], 100)
        other = stats["other"]
        self.assertEqual(other["file_count"], 1)
        self.assertEqual(other["file_bytes"], 5)
        self.assertEqual(other["archived_count"], 0)
        oldest = datetime.fromisoformat(sys_stats["oldest_mtime"]).timestamp()
        newest = datetime.fromisoformat(sys_stats["newest_mtime"]).timestamp()
        self.assertEqual(oldest, 1_699_000_000.0)
        self.assertEqual(newest, 1_700_040_000.0)
        self.assertTrue(storage._dirs_writable(sys_stats["dirs"]))

    def test_no_roots_returns_null_counts(self):
        stats, unreadable = storage._scan_journal_files(roots=(str(self.root / "missing"),))
        self.assertEqual(unreadable, [])
        for kind in ("system", "user", "other"):
            self.assertIsNone(stats[kind]["file_count"])
            self.assertIsNone(stats[kind]["file_bytes"])
            self.assertIsNone(stats[kind]["archived_count"])
            self.assertIsNone(stats[kind]["oldest_mtime"])
            self.assertEqual(stats[kind]["dirs"], [])

    def test_unreadable_root_listed_without_losing_other_root(self):
        blocked = Path(self._tmp.name) / "blocked"
        _write(blocked / "system.journal", 11, 1_700_000_000.0)
        real_scandir = os.scandir

        def fake_scandir(path):
            if Path(path) == blocked:
                raise PermissionError(13, "Permission denied", str(path))
            return real_scandir(path)

        with mock.patch.object(storage.os, "scandir", side_effect=fake_scandir):
            stats, unreadable = storage._scan_journal_files(roots=(str(self.root), str(blocked)))
        self.assertEqual(unreadable, [str(blocked)])
        self.assertEqual(stats["system"]["file_count"], 4)

    def test_all_roots_unreadable_gives_null_counts(self):
        with mock.patch.object(storage.os, "scandir", side_effect=PermissionError(13, "denied")):
            stats, unreadable = storage._scan_journal_files(roots=(str(self.root),))
        self.assertEqual(unreadable, [str(self.root)])
        self.assertIsNone(stats["system"]["file_count"])
        self.assertIsNone(stats["user"]["file_count"])


class ScanJournalsCompositionTests(unittest.TestCase):
    def test_degraded_user_journal_and_unreadable_logs_warn(self):
        fake_stats = storage._empty_journal_stats()
        fake_stats["system"] = {
            "dirs": ["/var/log/journal"], "file_count": 2, "file_bytes": 300,
            "archived_count": 1, "oldest_mtime": "2026-12-20T00:00:00+01:00",
            "newest_mtime": "2026-12-22T00:00:00+01:00",
        }
        fake_logs = {
            "dir": "/var/log", "available": True, "total_bytes": 1234, "file_count": 3,
            "files": [], "archives": {"count": 1, "bytes": 10}, "unreadable": ["/var/log/audit"],
            "truncated": False,
        }

        def fake_usage(user=False, timeout=5.0):
            return (None, "No journal files were found.") if user else (1024**3, None)

        with mock.patch.object(storage, "journal_usage", side_effect=fake_usage), \
             mock.patch.object(storage, "_journal_boots", return_value=None), \
             mock.patch.object(storage, "_scan_journal_files", return_value=(fake_stats, [])), \
             mock.patch.object(storage, "_scan_logs", return_value=fake_logs):
            journals, warnings, probe = storage._scan_journals()

        self.assertEqual(probe, (1024**3, None))
        self.assertEqual(journals["system"]["bytes"], 1024**3)
        self.assertTrue(journals["system"]["available"])
        self.assertEqual(journals["system"]["file_count"], 2)
        self.assertIsNone(journals["user"]["bytes"])
        self.assertFalse(journals["user"]["available"])
        self.assertEqual(journals["logs"]["total_bytes"], 1234)
        self.assertTrue(any(w.startswith("user journal:") for w in warnings))
        self.assertTrue(any(w.startswith("logs: 1 directory under /var/log not readable") for w in warnings))
        self.assertFalse(any(w.startswith("system journal:") for w in warnings))
        ids = [s["id"] for s in journals["suggestions"]]
        self.assertEqual(ids, ["log.journal", "log.journal_user", "log.journal_time"])
        for suggestion in journals["suggestions"]:
            self.assertIn("scope", suggestion)
            self.assertIn("cleanup_id", suggestion)
            self.assertIn("executable", suggestion)
            self.assertIn("requires_root", suggestion)
            self.assertEqual(suggestion["plan_only"], not suggestion["executable"])
        by_id = {s["id"]: s for s in journals["suggestions"]}
        self.assertEqual(by_id["log.journal"]["cleanup_id"], "log.journal")
        self.assertFalse(by_id["log.journal"]["executable"])
        self.assertEqual(by_id["log.journal_user"]["cleanup_id"], "log.journal_user")
        self.assertFalse(by_id["log.journal_user"]["executable"])
        self.assertTrue(by_id["log.journal_user"]["requires_root"])
        self.assertIn("cleanup run --yes --id log.journal_user", by_id["log.journal_user"]["command"])
        self.assertIsNone(by_id["log.journal_time"]["cleanup_id"])
        self.assertFalse(by_id["log.journal_time"]["executable"])

    def test_missing_logs_root_warns(self):
        with mock.patch.object(storage, "journal_usage", return_value=(None, "journalctl missing")), \
             mock.patch.object(storage, "_journal_boots", return_value=None), \
             mock.patch.object(storage, "_scan_journal_files", return_value=(storage._empty_journal_stats(), [])), \
             mock.patch.object(storage, "_scan_logs", return_value=storage._empty_logs()):
            journals, warnings, probe = storage._scan_journals()
        self.assertEqual(probe, (0, "journalctl missing"))
        self.assertIsNone(journals["system"]["bytes"])
        self.assertFalse(journals["logs"]["available"])
        self.assertTrue(any(w.startswith("system journal:") for w in warnings))
        self.assertTrue(any(w.startswith("logs: /var/log not readable") for w in warnings))

    def test_cache_scan_reuses_journal_probe_without_duplicate_warning(self):
        with mock.patch.object(storage, "_simple_cache_dirs", return_value=[]), \
             mock.patch.object(storage, "hermes_cache_dirs", return_value=[]):
            caches, warnings = storage._scan_caches(journal_probe=(2048, None))
        self.assertEqual(caches["journal_bytes"], 2048)
        self.assertFalse(any(w.startswith("journal:") for w in warnings))

        with mock.patch.object(storage, "_simple_cache_dirs", return_value=[]), \
             mock.patch.object(storage, "hermes_cache_dirs", return_value=[]):
            caches, warnings = storage._scan_caches(journal_probe=(0, "boom"))
        self.assertEqual(caches["journal_bytes"], 0)
        # _scan_journals already emits the system-journal warning
        self.assertFalse(any(w.startswith("journal:") for w in warnings))

    def test_suggestions_agree_with_cleanup_allowlist(self):
        for suggestion in storage._journal_suggestions():
            self.assertEqual(suggestion["plan_only"], not suggestion["executable"], suggestion["id"])
            self.assertEqual(
                suggestion["cleanup_id"],
                suggestion["id"] if suggestion["id"] in cleanup.ALLOWLIST else None,
                suggestion["id"],
            )
            if suggestion["executable"]:
                self.assertFalse(suggestion["requires_root"], suggestion["id"])
                self.assertIn(suggestion["cleanup_id"], cleanup.AUTOMATED_RUNNERS)
            spec = cleanup.ALLOWLIST.get(suggestion["id"])
            if spec is None:
                continue
            self.assertEqual(spec["command"], suggestion["command"])
            self.assertEqual(spec["requires_root"], suggestion["requires_root"])
            self.assertFalse(spec["safe"], suggestion["id"])
        self.assertIn("log.journal_user", cleanup.ALLOWLIST)
        self.assertIn("sudo ", cleanup.ALLOWLIST["log.journal"]["command"])
        self.assertIn("cleanup run --yes --id log.journal", cleanup.ALLOWLIST["log.journal"]["command"])
        self.assertTrue(cleanup.ALLOWLIST["log.journal_user"]["requires_root"])
        self.assertIn("cleanup run --yes --id log.journal_user", cleanup.ALLOWLIST["log.journal_user"]["command"])


class DeepScanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "home"
        self.home.mkdir()
        self._home_patch = mock.patch.object(storage.core, "HOME", self.home)
        self._home_patch.start()
        self.addCleanup(self._home_patch.stop)
        self.addCleanup(self._tmp.cleanup)

    def test_find_uses_printf_sorted_ties_and_timeout_keeps_partial(self):
        home = str(self.home)
        du = R(0, f"100\t{home}/b\n300\t{home}/a\n{500}\t{home}\n")
        # rc 124 with complete lines plus an incomplete final record (no trailing \n)
        find = R(124, f"300\t{home}/movie_b.mkv\n300\t{home}/movie_a.mkv\n100\t{home}/cut")
        with mock.patch.object(storage.core, "run", side_effect=[du, find]) as run:
            top_dirs, big_files, warnings = storage._deep_scan()
        self.assertEqual(run.call_args_list[0].args[0],
                         ["du", "-x", "--max-depth=1", "-B1", "--", home])
        find_argv = run.call_args_list[1].args[0]
        self.assertEqual(find_argv[:6],
                         ["find", home, "-xdev", "-type", "f", "-size"])
        self.assertEqual(find_argv[6], "+200M")
        self.assertEqual(find_argv[7:], ["-printf", r"%s\t%p\n"])
        self.assertEqual(run.call_args_list[1].kwargs["timeout"], storage.DEEP_FIND_TIMEOUT)
        self.assertEqual([d["bytes"] for d in top_dirs], [300, 100])
        # tie-break by path, incomplete record dropped (not a phantom file)
        self.assertEqual([f["path"] for f in big_files],
                         [f"{home}/movie_a.mkv", f"{home}/movie_b.mkv"])
        self.assertTrue(any("find timed out" in w and "partial" in w for w in warnings))
        self.assertTrue(any("incomplete final record" in w for w in warnings))
        self.assertFalse(any("du timed out" in w for w in warnings))

    def test_find_gets_full_budget_after_du(self):
        home = str(self.home)
        with mock.patch.object(storage, "DEEP_BUDGET_S", 200.0), \
             mock.patch.object(storage, "DEEP_FIND_TIMEOUT", 90.0), \
             mock.patch.object(storage.core, "run", side_effect=[R(0, ""), R(0, "")]) as run:
            top_dirs, big_files, warnings = storage._deep_scan()
        self.assertEqual(run.call_args_list[1].kwargs["timeout"], 90.0)
        self.assertEqual(top_dirs, [])
        self.assertEqual(big_files, [])
        self.assertEqual(warnings, [])

    def test_incomplete_deep_scan_not_cached_and_old_key_ignored(self):
        journals = {"system": {}, "user": {}, "logs": {}, "suggestions": []}
        caches = {k: 0 for k in (
            "pacman_bytes", "journal_bytes", "trash_bytes", "thumb_bytes",
            "pip_cache_bytes", "npm_cache_bytes", "pnpm_store_bytes", "hermes_cache_bytes",
        )}
        with mock.patch.object(storage, "_scan_disks", return_value=([], None)), \
             mock.patch.object(storage, "_scan_journals", return_value=(journals, [], (0, None))), \
             mock.patch.object(storage, "_scan_caches", return_value=(caches, [])), \
             mock.patch.object(storage, "_deep_scan",
                               return_value=(None, [{"path": "/x/big.iso", "bytes": 10}],
                                             ["deep scan: find timed out after 90s (partial: 1 big files before timeout); big_files may be incomplete"])), \
             mock.patch.object(storage.core, "cache_put") as put:
            out = storage.cmd_storage(["--deep"], {})
        put.assert_not_called()
        self.assertEqual(storage.DEEP_CACHE_KEY, "storage_deep_v2")
        self.assertTrue(any("incomplete result not cached" in w for w in out["warnings"]))
        self.assertEqual(out["data"]["big_files"], [{"path": "/x/big.iso", "bytes": 10}])

        with mock.patch.object(storage, "_scan_disks", return_value=([], None)), \
             mock.patch.object(storage, "_scan_journals", return_value=(journals, [], (0, None))), \
             mock.patch.object(storage, "_scan_caches", return_value=(caches, [])), \
             mock.patch.object(storage.core, "cache_get", return_value=None) as get:
            out = storage.cmd_storage([], {})
        get.assert_called_once_with("storage_deep_v2", storage.DEEP_TTL_S)
        self.assertIsNone(out["data"]["big_files"])


class MiscHelpersTests(unittest.TestCase):
    def test_iso_mtime(self):
        self.assertIsNone(storage._iso_mtime(None))
        self.assertIsNone(storage._iso_mtime(float("nan")))
        iso = storage._iso_mtime(1_700_000_000.0)
        self.assertIsNotNone(iso)
        self.assertEqual(datetime.fromisoformat(iso).timestamp(), 1_700_000_000.0)

    def test_scan_logs_live_host_shape(self):
        logs = storage._scan_logs()
        if not logs["available"]:
            self.skipTest("/var/log not readable")
        self.assertGreaterEqual(logs["total_bytes"], 0)
        self.assertLessEqual(len(logs["files"]), storage.LOG_TOP_N)
        sizes = [f["bytes"] for f in logs["files"]]
        self.assertEqual(sizes, sorted(sizes, reverse=True))
        for entry in logs["files"]:
            self.assertTrue(entry["path"].startswith(logs["dir"] + "/"))
            self.assertNotIn("/journal/", entry["path"])


if __name__ == "__main__":
    unittest.main()
