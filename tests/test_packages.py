"""Tests for lib/archc2/commands/packages.py installed/audit commands.

Run from repo root:  python3 -m unittest tests.test_packages -v
No network access: the tracker fetch is mocked or served from a temp cache dir.
"""

from __future__ import annotations

import io
import json
import sys
import tarfile
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

from archc2 import core  # noqa: E402
from archc2.commands import packages  # noqa: E402


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


QI_TEXT = """\
Name            : alpha
Version         : 1.0-1
Architecture    : x86_64
Groups          : None
Installed Size  : 1.50 MiB
Install Date    : Tue Nov 10 14:36:30 2026
Install Reason  : Explicitly installed

Name            : beta-libs
Version         : 2:0.9-2
Architecture    : any
Groups          : kf6 qt6
Installed Size  : 2048.00 KiB
Install Date    : Mon Jan  5 08:00:00 2026
Install Reason  : Installed as a dependency for another package
"""


class RegistrationTests(unittest.TestCase):
    def test_commands_registered(self):
        for name in ("packages installed", "packages graph", "packages audit"):
            self.assertIn(name, core.COMMANDS)
            self.assertTrue(callable(core.COMMANDS[name]["fn"]))


class QiParsingTests(unittest.TestCase):
    def test_parse_kv_blocks(self):
        blocks = packages._parse_kv_blocks(QI_TEXT)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0]["Name"], "alpha")
        self.assertEqual(blocks[0]["Version"], "1.0-1")
        self.assertEqual(blocks[0]["Installed Size"], "1.50 MiB")
        self.assertEqual(blocks[0]["Groups"], "None")
        self.assertEqual(blocks[1]["Groups"], "kf6 qt6")
        self.assertEqual(blocks[1]["Install Date"], "Mon Jan  5 08:00:00 2026")

    def test_parse_kv_block_returns_first(self):
        block = packages._parse_kv_block(QI_TEXT)
        self.assertIsNotNone(block)
        self.assertEqual(block["Name"], "alpha")

    def test_parse_size(self):
        self.assertEqual(packages._parse_size("1.50 MiB"), 1572864)
        self.assertEqual(packages._parse_size("2048.00 KiB"), 2097152)
        self.assertEqual(packages._parse_size("512 B"), 512)
        self.assertIsNone(packages._parse_size(None))

    def test_parse_install_date(self):
        iso = packages._parse_install_date("Tue Nov 10 14:36:30 2026")
        self.assertIsNotNone(iso)
        parsed = datetime.fromisoformat(iso)
        self.assertEqual((parsed.year, parsed.month, parsed.day), (2026, 11, 10))
        self.assertEqual((parsed.hour, parsed.minute, parsed.second), (14, 36, 30))
        self.assertIsNotNone(parsed.tzinfo)

        iso2 = packages._parse_install_date("Mon Jan  5 08:00:00 2026")
        parsed2 = datetime.fromisoformat(iso2)
        self.assertEqual((parsed2.year, parsed2.month, parsed2.day), (2026, 1, 5))
        self.assertEqual((parsed2.hour, parsed2.minute), (8, 0))

        self.assertIsNone(packages._parse_install_date("garbage"))
        self.assertIsNone(packages._parse_install_date(None))


class LocalDbTests(unittest.TestCase):
    def test_parse_local_desc(self):
        text = "%NAME%\nfoo\n\n%VERSION%\n1.2-1\n\n%GROUPS%\nkf6\nqt6\n\n%REASON%\n1\n"
        fields = packages._parse_local_desc(text)
        self.assertEqual(fields["NAME"], ["foo"])
        self.assertEqual(fields["VERSION"], ["1.2-1"])
        self.assertEqual(fields["GROUPS"], ["kf6", "qt6"])
        self.assertEqual(fields["REASON"], ["1"])

    def test_read_local_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "foo-1.2-1").mkdir()
            (root / "foo-1.2-1" / "desc").write_text(
                "%NAME%\nfoo\n\n%VERSION%\n1.2-1\n\n%ARCH%\nx86_64\n\n"
                "%SIZE%\n12345\n\n%REASON%\n1\n\n%INSTALLDATE%\n1794317796\n\n"
                "%GROUPS%\nbase-devel\n\n",
                encoding="utf-8",
            )
            (root / "bar-2.0-1").mkdir()
            (root / "bar-2.0-1" / "desc").write_text(
                "%NAME%\nbar\n\n%VERSION%\n2.0-1\n\n%SIZE%\n999\n\n%ARCH%\nany\n",
                encoding="utf-8",
            )
            rows = packages._read_local_db(root)
        by_name = {r["name"]: r for r in rows}
        self.assertEqual(set(by_name), {"foo", "bar"})
        self.assertEqual(by_name["foo"]["bytes"], 12345)
        self.assertFalse(by_name["foo"]["explicit"])
        self.assertEqual(by_name["foo"]["groups"], ["base-devel"])
        self.assertEqual(by_name["foo"]["arch"], "x86_64")
        self.assertIsNotNone(by_name["foo"]["installed_at"])
        self.assertTrue(by_name["bar"]["explicit"])  # no %REASON% section → explicit
        self.assertEqual(by_name["bar"]["arch"], "any")
        self.assertIsNone(by_name["bar"]["installed_at"])


class SyncRepoMapTests(unittest.TestCase):
    def _db(self, path: Path, entries: dict[str, str]) -> None:
        with tarfile.open(path, "w:gz") as tar:
            for pkg, name in entries.items():
                data = f"%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n".encode()
                info = tarfile.TarInfo(f"{pkg}-1.0-1/desc")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

    def test_sync_repo_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._db(root / "core.db", {"alpha": "alpha"})
            self._db(root / "extra.db", {"beta": "beta", "gamma": "gamma"})
            mapping = packages._sync_repo_map(root)
        self.assertEqual(mapping, {"alpha": "core", "beta": "extra", "gamma": "extra"})

    def test_sync_repo_map_missing_dir(self):
        self.assertEqual(packages._sync_repo_map("/nonexistent/sync"), {})


class ClusterTests(unittest.TestCase):
    def _rows(self):
        big = packages.SINGLETON_PROMOTE_BYTES + 5 * 1024 * 1024
        return [
            {"name": "android-studio", "bytes": big},
            {"name": "python-a", "bytes": 600},
            {"name": "python-b", "bytes": 500},
            {"name": "ca-certificates-mozilla", "bytes": 50},
            {"name": "ca-certificates-utils", "bytes": 60},
            {"name": "nano", "bytes": 100},
            {"name": "jq", "bytes": 200},
        ]

    def test_clusters_group_promote_other(self):
        rows = self._rows()
        clusters, assignment = packages._build_clusters(rows)
        by_name = {c["name"]: c for c in clusters}
        total = sum(r["bytes"] for r in rows)

        self.assertEqual(by_name["python"]["count"], 2)
        self.assertEqual(by_name["python"]["bytes"], 1100)
        self.assertEqual(by_name["python"]["packages"], ["python-a", "python-b"])
        self.assertFalse(by_name["python"]["truncated"])
        # longest common token prefix is used as the family label
        self.assertIn("ca-certificates", by_name)
        self.assertEqual(by_name["ca-certificates"]["count"], 2)
        self.assertEqual(by_name["ca-certificates"]["bytes"], 110)
        # large singleton is promoted to its own cluster
        self.assertEqual(by_name["android-studio"]["count"], 1)
        self.assertEqual(by_name["android-studio"]["bytes"], rows[0]["bytes"])
        # small singletons fall into other
        self.assertEqual(by_name["other"]["count"], 2)
        self.assertEqual(by_name["other"]["bytes"], 300)
        self.assertEqual(by_name["other"]["packages"], ["jq", "nano"])

        self.assertEqual(assignment["python-a"], "python")
        self.assertEqual(assignment["ca-certificates-utils"], "ca-certificates")
        self.assertEqual(assignment["android-studio"], "android-studio")
        self.assertEqual(assignment["jq"], "other")
        self.assertEqual(set(assignment), {r["name"] for r in rows})

        # sorted by bytes desc, percent sums to ~100
        sizes = [c["bytes"] for c in clusters]
        self.assertEqual(sizes, sorted(sizes, reverse=True))
        self.assertAlmostEqual(sum(c["percent"] for c in clusters), 100.0, places=1)
        for c in clusters:
            self.assertAlmostEqual(c["percent"], round(100.0 * c["bytes"] / total, 2), places=2)

    def test_cluster_package_cap_and_truncation(self):
        rows = [{"name": f"python-pkg{i:02d}", "bytes": 10} for i in range(45)]
        clusters, assignment = packages._build_clusters(rows)
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["name"], "python")
        self.assertEqual(cluster["count"], 45)
        self.assertTrue(cluster["truncated"])
        self.assertEqual(len(cluster["packages"]), packages.CLUSTER_PACKAGE_CAP)
        self.assertEqual(len(assignment), 45)

    def test_empty_rows(self):
        clusters, assignment = packages._build_clusters([])
        self.assertEqual(clusters, [])
        self.assertEqual(assignment, {})


class CollectInstalledTests(unittest.TestCase):
    def test_collect_resolves_repo_and_explicit(self):
        local_rows = [
            {"name": "foo", "version": "1.0-1", "repo": None, "bytes": 300,
             "explicit": True, "groups": [], "arch": "x86_64", "installed_at": None},
            {"name": "bar", "version": "2.0-1", "repo": None, "bytes": 100,
             "explicit": False, "groups": ["g"], "arch": "any", "installed_at": None},
            {"name": "baz", "version": "3.0-1", "repo": None, "bytes": 200,
             "explicit": False, "groups": [], "arch": "x86_64", "installed_at": None},
        ]

        def fake_run(argv, timeout=None, **kwargs):
            if argv[:2] == ["pacman", "-Qe"]:
                return R(0, "foo\n")
            if argv[:2] == ["pacman", "-Qd"]:
                return R(0, "bar\nbaz\n")
            raise AssertionError(f"unexpected run {argv}")

        warnings: list[str] = []
        with mock.patch.object(packages, "_read_local_db", return_value=local_rows), \
                mock.patch.object(packages, "_sync_repo_map", return_value={"foo": "extra", "bar": "core"}), \
                mock.patch.object(core, "run", side_effect=fake_run):
            rows = packages._collect_installed(warnings)
        self.assertEqual(warnings, [])
        by_name = {r["name"]: r for r in rows}
        self.assertEqual(by_name["foo"]["repo"], "extra")
        self.assertTrue(by_name["foo"]["explicit"])
        self.assertEqual(by_name["bar"]["repo"], "core")
        self.assertFalse(by_name["bar"]["explicit"])
        self.assertEqual(by_name["baz"]["repo"], "aur")
        self.assertFalse(by_name["baz"]["explicit"])
        # sorted by bytes desc
        self.assertEqual([r["name"] for r in rows], ["foo", "baz", "bar"])

    def test_collect_falls_back_to_pacman_qi_and_install_reason(self):
        def fake_run(argv, timeout=None, **kwargs):
            if argv[:2] == ["pacman", "-Qi"]:
                return R(0, QI_TEXT)
            if argv[:2] == ["pacman", "-Qe"]:
                return R(1, "", "no explicit packages")
            if argv[:2] == ["pacman", "-Qd"]:
                return R(1, "", "")
            if argv[:2] == ["pacman", "-Qm"]:
                return R(0, "beta-libs\n")
            raise AssertionError(f"unexpected run {argv}")

        warnings: list[str] = []
        with mock.patch.object(packages, "_read_local_db", return_value=[]), \
                mock.patch.object(packages, "_sync_repo_map", return_value={}), \
                mock.patch.object(core, "run", side_effect=fake_run):
            rows = packages._collect_installed(warnings)
        by_name = {r["name"]: r for r in rows}
        self.assertEqual(set(by_name), {"alpha", "beta-libs"})
        self.assertEqual(by_name["alpha"]["bytes"], 1572864)
        self.assertTrue(by_name["alpha"]["explicit"])
        self.assertEqual(by_name["alpha"]["groups"], [])
        self.assertEqual(by_name["beta-libs"]["bytes"], 2097152)
        self.assertFalse(by_name["beta-libs"]["explicit"])
        self.assertEqual(by_name["beta-libs"]["groups"], ["kf6", "qt6"])
        self.assertEqual(by_name["alpha"]["repo"], "unknown")
        self.assertEqual(by_name["beta-libs"]["repo"], "aur")
        self.assertTrue(any("sync databases" in w for w in warnings))

    def test_installed_command_shape(self):
        big = packages.SINGLETON_PROMOTE_BYTES + 600
        rows = [
            {"name": "android-studio", "version": "2", "repo": "aur", "bytes": big,
             "explicit": True, "groups": [], "arch": "x86_64", "installed_at": None},
            {"name": "python-a", "version": "1", "repo": "extra", "bytes": 600,
             "explicit": True, "groups": [], "arch": "x86_64", "installed_at": None},
            {"name": "python-b", "version": "1", "repo": "extra", "bytes": 500,
             "explicit": True, "groups": [], "arch": "x86_64", "installed_at": None},
        ]
        with mock.patch.object(packages, "_collect_installed", return_value=rows):
            res = packages.cmd_installed([], {})
        data = res["data"]
        self.assertEqual(data["totals"]["count"], 3)
        self.assertEqual(data["totals"]["total_bytes"], big + 600 + 500)
        self.assertEqual(data["totals"]["explicit"], 3)
        self.assertEqual(data["totals"]["dependency"], 0)
        self.assertEqual(data["totals"]["official"], 2)
        self.assertEqual(data["totals"]["foreign"], 1)
        self.assertEqual(data["totals"]["third_party"], 0)
        self.assertEqual(data["totals"]["repos"], {"aur": 1, "extra": 2})
        self.assertEqual(data["totals"]["cluster_count"], len(data["clusters"]))
        by_name = {r["name"]: r for r in data["installed"]}
        self.assertEqual(by_name["android-studio"]["cluster"], "android-studio")
        self.assertEqual(by_name["python-a"]["cluster"], "python")
        self.assertEqual(by_name["python-b"]["cluster"], "python")
        self.assertEqual(data["clusters"][0]["name"], "android-studio")
        self.assertEqual(data["clusters"][1]["name"], "python")
        self.assertEqual(data["clusters"][1]["count"], 2)
        self.assertIn("text", res)


class VerCmpTests(unittest.TestCase):
    def test_vercmp_pair(self):
        with mock.patch.object(core, "run", return_value=R(0, "-1\n")):
            self.assertEqual(packages._vercmp_pair("1.0-1", "2.0-1"), -1)
        with mock.patch.object(core, "run", return_value=R(0, "1\n")):
            self.assertEqual(packages._vercmp_pair("2.0-1", "1.0-1"), 1)
        with mock.patch.object(core, "run", return_value=R(127, "", "not found")):
            self.assertIsNone(packages._vercmp_pair("1.0", "2.0"))
        with mock.patch.object(core, "run", return_value=R(0, "garbage\n")):
            self.assertIsNone(packages._vercmp_pair("1.0", "2.0"))


def _entry(name, packages_list, status, severity="High", fixed=None, affected="1.0-1",
           issues=None, type_="arbitrary code execution"):
    return {
        "name": name,
        "packages": packages_list,
        "status": status,
        "severity": severity,
        "type": type_,
        "affected": affected,
        "fixed": fixed,
        "issues": issues or [],
        "advisories": [],
    }


class TrackerParseTests(unittest.TestCase):
    def test_parse_tracker_feed(self):
        raw = json.dumps([
            {
                "name": "AVG-100",
                "packages": ["foo", "bar"],
                "status": "Fixed",
                "severity": "High",
                "type": "arbitrary code execution",
                "affected": "1.0-1",
                "fixed": "1.1-1",
                "issues": ["CVE-2026-0001"],
                "advisories": ["ASA-202601-1"],
            },
            {"name": "AVG-101", "packages": [], "status": "Unknown"},
            {"name": "AVG-102", "packages": ["baz"], "status": "Vulnerable"},
            "not a dict",
        ])
        entries = packages._parse_tracker_feed(raw)
        self.assertEqual(len(entries), 2)
        first = entries[0]
        self.assertEqual(first["name"], "AVG-100")
        self.assertEqual(first["packages"], ["foo", "bar"])
        self.assertEqual(first["fixed"], "1.1-1")
        self.assertEqual(first["issues"], ["CVE-2026-0001"])
        self.assertEqual(first["advisories"], ["ASA-202601-1"])
        self.assertEqual(entries[1]["fixed"], None)
        self.assertEqual(entries[1]["issues"], [])

    def test_parse_tracker_feed_rejects_bad_shape(self):
        for raw in ("not json", "{}", "[]", '[{"packages": []}]'):
            with self.assertRaises(ValueError):
                packages._parse_tracker_feed(raw)


class MatchTrackerTests(unittest.TestCase):
    @staticmethod
    def _fake_vercmp(a: str, b: str):
        # versions are plain numbers in these fixtures
        fa, fb = float(a), float(b)
        return (fa > fb) - (fa < fb)

    def test_match_semantics(self):
        entries = [
            _entry("AVG-1", ["foo"], "Fixed", fixed="2.0", issues=["CVE-1"]),
            _entry("AVG-2", ["foo"], "Fixed", fixed="1.5", issues=["CVE-2"]),  # equal
            _entry("AVG-3", ["foo"], "Fixed", fixed="1.0", issues=["CVE-3"]),  # installed newer
            _entry("AVG-4", ["foo"], "Not affected", fixed="9.0", issues=["CVE-4"]),
            _entry("AVG-5", ["bar"], "Vulnerable", fixed=None, issues=["CVE-5"]),
            _entry("AVG-6", ["bar"], "Unknown", fixed=None, issues=["CVE-6"]),
            _entry("AVG-7", ["bar"], "Fixed", fixed=None, issues=["CVE-7"]),
            _entry("AVG-8", ["missing"], "Fixed", fixed="9.0", issues=["CVE-8"]),
        ]
        installed = {"foo": "1.5", "bar": "3.0"}
        vulnerable, unfixed, mentioned, checked, uncomparable = packages._match_tracker(
            entries, installed, vercmp_fn=self._fake_vercmp, workers=2
        )
        self.assertEqual(set(vulnerable), {"foo"})
        self.assertEqual([e["name"] for e in vulnerable["foo"]["issues"]], ["AVG-1"])
        self.assertEqual(vulnerable["foo"]["installed"], "1.5")
        self.assertEqual(set(unfixed), {"bar"})
        self.assertEqual([e["name"] for e in unfixed["bar"]["issues"]], ["AVG-5"])
        self.assertEqual(mentioned, {"foo", "bar"})
        self.assertEqual(checked, {"foo", "bar"})
        self.assertEqual(uncomparable, 0)

    def test_uncomparable_skipped(self):
        entries = [_entry("AVG-1", ["foo"], "Fixed", fixed="2.0")]
        vulnerable, _unfixed, _mentioned, _checked, uncomparable = packages._match_tracker(
            entries, {"foo": "1.0"}, vercmp_fn=lambda a, b: None, workers=1
        )
        self.assertEqual(vulnerable, {})
        self.assertEqual(uncomparable, 1)

    def test_format_findings_urls_and_order(self):
        entry_low = _entry("AVG-10", ["foo"], "Fixed", severity="Low", fixed="2.0",
                           issues=["CVE-10"])
        entry_crit = _entry("AVG-11", ["foo"], "Fixed", severity="Critical", fixed="2.0",
                            issues=["CVE-11"])
        finding_map = {
            "foo": {"package": "foo", "installed": "1.0", "issues": [entry_low, entry_crit]},
            "bar": {"package": "bar", "installed": "1.0", "issues": [entry_low]},
        }
        findings = packages._format_findings(finding_map)
        self.assertEqual([f["package"] for f in findings], ["foo", "bar"])
        foo = findings[0]
        self.assertEqual(foo["url"], "https://security.archlinux.org/package/foo")
        self.assertEqual(foo["issues"][0]["id"], "AVG-11")  # severity-sorted
        self.assertEqual(foo["issues"][0]["url"], "https://security.archlinux.org/AVG-11")
        self.assertEqual(foo["issues"][0]["cve"], ["CVE-11"])
        self.assertEqual(foo["issues"][0]["severity"], "Critical")
        self.assertEqual(foo["issues"][0]["fixed"], "2.0")
        self.assertEqual(foo["issues"][0]["status"], "Fixed")


class AuditCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(core, "CACHE_DIR", Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.entries = [_entry("AVG-1", ["foo"], "Fixed", fixed="2.0")]
        self.cached_payload = {
            "url": packages.AUDIT_FEED_URL,
            "fetched_at": "2026-12-22T10:00:00+01:00",
            "fetched_ts": time.time() - 60,
            "last_modified": "Mon, 22 Dec 2026 09:00:00 GMT",
            "issues": self.entries,
        }

    def test_fresh_cache_skips_network(self):
        core.cache_put(packages.AUDIT_CACHE_KEY, self.cached_payload)
        warnings: list[str] = []
        with mock.patch.object(packages, "_fetch_tracker",
                               side_effect=AssertionError("network should not be hit")):
            feed = packages._load_audit_feed(False, warnings)
        self.assertEqual(feed["source"], "cache")
        self.assertTrue(feed["available"])
        self.assertEqual(feed["issues"], self.entries)
        self.assertEqual(warnings, [])
        self.assertIsInstance(feed["cache_age_s"], int)
        self.assertLess(feed["cache_age_s"], 3600)

    def test_expired_cache_falls_back_to_stale_on_error(self):
        stale = dict(self.cached_payload, fetched_ts=time.time() - packages.AUDIT_TTL_S - 600)
        core.cache_put(packages.AUDIT_CACHE_KEY, stale)
        warnings: list[str] = []
        with mock.patch.object(packages, "_fetch_tracker", side_effect=OSError("offline")):
            feed = packages._load_audit_feed(False, warnings)
        self.assertEqual(feed["source"], "stale-cache")
        self.assertTrue(feed["available"])
        self.assertEqual(feed["issues"], self.entries)
        self.assertEqual(len(warnings), 1)
        self.assertIn("stale cache", warnings[0])
        self.assertIn("offline", warnings[0])

    def test_no_cache_and_error_is_unavailable(self):
        warnings: list[str] = []
        with mock.patch.object(packages, "_fetch_tracker", side_effect=OSError("offline")):
            feed = packages._load_audit_feed(False, warnings)
        self.assertEqual(feed["source"], "unavailable")
        self.assertFalse(feed["available"])
        self.assertEqual(feed["issues"], [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("unavailable", warnings[0])

    def test_refresh_fetches_and_writes_cache(self):
        core.cache_put(packages.AUDIT_CACHE_KEY, self.cached_payload)
        warnings: list[str] = []
        with mock.patch.object(packages, "_fetch_tracker",
                               return_value=(self.entries, "Tue, 23 Dec 2026 00:00:00 GMT")) as fetch:
            feed = packages._load_audit_feed(True, warnings)
            self.assertEqual(fetch.call_count, 1)
        self.assertEqual(feed["source"], "network")
        self.assertEqual(feed["last_modified"], "Tue, 23 Dec 2026 00:00:00 GMT")
        self.assertEqual(feed["cache_age_s"], 0)
        self.assertEqual(warnings, [])
        stored = core.cache_get(packages.AUDIT_CACHE_KEY, None)
        self.assertEqual(stored["issues"], self.entries)
        self.assertGreater(stored["fetched_ts"], 0)

        # subsequent call is served from the fresh cache
        with mock.patch.object(packages, "_fetch_tracker",
                               side_effect=AssertionError("network should not be hit")):
            feed2 = packages._load_audit_feed(False, warnings)
        self.assertEqual(feed2["source"], "cache")

    def test_cached_payload_without_issues_is_ignored(self):
        core.cache_put(packages.AUDIT_CACHE_KEY, {"fetched_ts": time.time(), "issues": []})
        warnings: list[str] = []
        with mock.patch.object(packages, "_fetch_tracker", side_effect=OSError("offline")):
            feed = packages._load_audit_feed(False, warnings)
        self.assertFalse(feed["available"])
        self.assertEqual(warnings[0].count("unavailable"), 1)


class AuditCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(core, "CACHE_DIR", Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_audit_end_to_end(self):
        entries = [
            _entry("AVG-1", ["foo"], "Fixed", severity="High", fixed="2.0",
                   issues=["CVE-2026-0001"]),
            _entry("AVG-2", ["bar"], "Vulnerable", severity="Medium", fixed=None,
                   issues=["CVE-2026-0002"]),
        ]

        def fake_run(argv, timeout=None, **kwargs):
            if argv[:2] == ["vercmp", "1.0"]:
                return R(0, "-1\n")
            raise AssertionError(f"unexpected run {argv}")

        out = json.dumps(entries)
        with mock.patch.object(packages, "_installed_map", return_value={"foo": "1.0", "bar": "3.0"}), \
                mock.patch.object(packages, "_fetch_tracker",
                                  return_value=(packages._parse_tracker_feed(out), None)), \
                mock.patch.object(core, "run", side_effect=fake_run):
            res = packages.cmd_audit([], {})

        data = res["data"]
        self.assertEqual(data["available"], True)
        self.assertEqual(data["feed"]["source"], "network")
        self.assertEqual(data["feed"]["entries"], 2)
        self.assertEqual(data["feed"]["ttl_s"], packages.AUDIT_TTL_S)
        self.assertIn("AUR", data["note"])
        self.assertEqual(data["links"]["tracker"], "https://security.archlinux.org/")
        self.assertEqual(data["links"]["package"], "https://security.archlinux.org/package/{name}")
        self.assertEqual(data["links"]["issue"], "https://security.archlinux.org/{id}")
        counts = data["counts"]
        self.assertEqual(counts["checked"], 2)
        self.assertEqual(counts["matched"], 2)
        self.assertEqual(counts["affected_packages"], 1)
        self.assertEqual(counts["issues"], 1)
        self.assertEqual(counts["unfixed_packages"], 1)
        self.assertEqual(counts["unfixed_issues"], 1)
        self.assertEqual(counts["tracker_entries"], 2)
        self.assertEqual(counts["uncomparable"], 0)
        vuln = data["vulnerable"][0]
        self.assertEqual(vuln["package"], "foo")
        self.assertEqual(vuln["installed"], "1.0")
        self.assertEqual(vuln["url"], "https://security.archlinux.org/package/foo")
        self.assertEqual(vuln["issues"][0]["id"], "AVG-1")
        self.assertEqual(vuln["issues"][0]["fixed"], "2.0")
        self.assertEqual(vuln["issues"][0]["url"], "https://security.archlinux.org/AVG-1")
        self.assertEqual(data["unfixed"][0]["package"], "bar")
        self.assertIsNone(data["unfixed"][0]["issues"][0]["fixed"])
        self.assertIn("affected package", res["text"])
        self.assertNotIn("warnings", res)

    def test_audit_offline_without_cache_is_soft_failure(self):
        warnings_out: list[str] = []
        with mock.patch.object(packages, "_installed_map", return_value={"foo": "1.0"}), \
                mock.patch.object(packages, "_fetch_tracker", side_effect=OSError("network down")):
            res = packages.cmd_audit([], {})
        data = res["data"]
        self.assertFalse(data["available"])
        self.assertEqual(data["feed"]["source"], "unavailable")
        self.assertEqual(data["vulnerable"], [])
        self.assertEqual(data["unfixed"], [])
        self.assertEqual(data["counts"]["checked"], 1)
        self.assertEqual(data["counts"]["affected_packages"], 0)
        self.assertEqual(len(res["warnings"]), 1)
        self.assertIn("unavailable", res["warnings"][0])


# ---------------------------------------------------------------------------
# packages graph
# ---------------------------------------------------------------------------

GRAPH_SPECS = [
    # name, version, size, reason, depends, provides
    ("app", "1.0-1", 3000, 1,
     ["libfoo>=2.0", "sh", "libfoo=2.0-1", "app", "ghost>=9.0"], ["app-alias"]),
    ("bash", "5.2-1", 1000, 0, ["glibc>=2.38"], ["sh"]),
    ("glibc", "2.40-1", 9000, 0, [], ["ld-linux.so=2-64"]),
    ("libfoo", "2.0-1", 5000, 0, ["glibc"], ["libfoo.so=1-64"]),
    ("orphanish", "1.0-1", 100, 0, [], []),
    ("python-a", "1.0-1", 100, 1, [], []),
    ("python-b", "1.0-1", 100, 0, [], []),
    ("tool", "1.0-1", 400, 1, ["libfoo.so", "zsh-alias=1.0"], []),
    ("zsh", "5.9-1", 1000, 0, [], ["sh", "zsh-alias"]),
]
GRAPH_EXPLICIT = {"app", "python-a", "tool"}
GRAPH_REPOS = {
    "app": "extra", "bash": "core", "glibc": "core", "libfoo": "extra", "tool": "extra",
}


def _write_graph_fixture(root: Path) -> None:
    for name, version, size, reason, depends, provides in GRAPH_SPECS:
        sections = [
            f"%NAME%\n{name}",
            f"%VERSION%\n{version}",
            f"%SIZE%\n{size}",
            "%ARCH%\nx86_64",
            f"%REASON%\n{reason}",
        ]
        if depends:
            sections.append("%DEPENDS%\n" + "\n".join(depends))
        if provides:
            sections.append("%PROVIDES%\n" + "\n".join(provides))
        pkg_dir = root / f"{name}-{version}"
        pkg_dir.mkdir()
        (pkg_dir / "desc").write_text("\n\n".join(sections) + "\n\n", encoding="utf-8")


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        _write_graph_fixture(self.root)

    def _fake_run(self, argv, timeout=None, **kwargs):
        if argv[:2] == ["pacman", "-Qe"]:
            return R(0, "\n".join(sorted(GRAPH_EXPLICIT)) + "\n")
        if argv[:2] == ["pacman", "-Qd"]:
            names = [s[0] for s in GRAPH_SPECS if s[0] not in GRAPH_EXPLICIT]
            return R(0, "\n".join(sorted(names)) + "\n")
        raise AssertionError(f"unexpected run {argv}")

    def _run_graph(self, argv):
        orig_read = packages._read_local_db
        with mock.patch.object(packages, "_read_local_db",
                               side_effect=lambda *a, **k: orig_read(self.root)), \
                mock.patch.object(packages, "_sync_repo_map", return_value=dict(GRAPH_REPOS)), \
                mock.patch.object(core, "run", side_effect=self._fake_run):
            return packages.cmd_graph(argv, {})

    def test_local_db_keeps_depends_and_provides(self):
        rows = packages._read_local_db(self.root)
        by_name = {r["name"]: r for r in rows}
        self.assertEqual(by_name["app"]["depends"],
                         ["libfoo>=2.0", "sh", "libfoo=2.0-1", "app", "ghost>=9.0"])
        self.assertEqual(by_name["app"]["provides"], ["app-alias"])
        self.assertEqual(by_name["zsh"]["provides"], ["sh", "zsh-alias"])
        self.assertEqual(by_name["glibc"]["depends"], [])

    def test_strip_dep_constraint(self):
        self.assertEqual(packages._strip_dep_constraint("glibc>=2.38"), "glibc")
        self.assertEqual(packages._strip_dep_constraint("libfoo<=2.0"), "libfoo")
        self.assertEqual(packages._strip_dep_constraint("libfoo=2.0-1"), "libfoo")
        self.assertEqual(packages._strip_dep_constraint("libfoo<3"), "libfoo")
        self.assertEqual(packages._strip_dep_constraint("libfoo>1"), "libfoo")
        self.assertEqual(packages._strip_dep_constraint("libfoo.so=2-64"), "libfoo.so")
        self.assertEqual(packages._strip_dep_constraint("sh"), "sh")

    def test_graph_full_shape_and_resolution(self):
        res = self._run_graph([])
        data = res["data"]
        self.assertNotIn("warnings", res)
        self.assertEqual(data["focus"], None)
        self.assertTrue(data["generated_at"])
        datetime.fromisoformat(data["generated_at"])

        names = [n["name"] for n in data["nodes"]]
        self.assertEqual(names, sorted(names))
        self.assertEqual(names, [s[0] for s in sorted(GRAPH_SPECS)])
        self.assertEqual([n["id"] for n in data["nodes"]], names)

        edges = [(e["source"], e["target"]) for e in data["edges"]]
        self.assertEqual(edges, [
            ("app", "bash"),
            ("app", "libfoo"),
            ("bash", "glibc"),
            ("libfoo", "glibc"),
            ("tool", "libfoo"),
            ("tool", "zsh"),
        ])
        self.assertEqual(edges, sorted(edges))
        self.assertEqual(len(edges), len(set(edges)))
        self.assertTrue(all(e["kind"] == "depends" for e in data["edges"]))
        self.assertNotIn(("app", "app"), edges)  # self-edge dropped
        self.assertEqual(data["counts"], {
            "nodes": 9, "edges": 6, "unresolved_deps": 1, "truncated": False,
        })

        self.assertEqual(data["clusters"], [
            {"name": "other", "count": 7, "bytes": 19500},
            {"name": "python", "count": 2, "bytes": 200},
        ])
        self.assertEqual(sum(c["count"] for c in data["clusters"]), data["counts"]["nodes"])
        self.assertEqual(sum(c["bytes"] for c in data["clusters"]),
                         sum(n["bytes"] for n in data["nodes"]))
        self.assertIn("clusters:", res["text"])
        self.assertIn("other 7", res["text"])
        self.assertIn("python 2", res["text"])

        by_name = {n["name"]: n for n in data["nodes"]}
        self.assertEqual(by_name["app"]["depends"], 2)
        self.assertEqual(by_name["app"]["required_by"], 0)
        self.assertEqual(by_name["bash"]["depends"], 1)
        self.assertEqual(by_name["bash"]["required_by"], 1)
        self.assertEqual(by_name["glibc"]["depends"], 0)
        self.assertEqual(by_name["glibc"]["required_by"], 2)
        self.assertEqual(by_name["libfoo"]["required_by"], 2)
        self.assertEqual(by_name["tool"]["depends"], 2)
        self.assertEqual(by_name["zsh"]["required_by"], 1)

        # rows match packages installed: repo / explicit / bytes / version / cluster
        self.assertEqual(by_name["app"]["version"], "1.0-1")
        self.assertEqual(by_name["app"]["bytes"], 3000)
        self.assertEqual(by_name["app"]["repo"], "extra")
        self.assertTrue(by_name["app"]["explicit"])
        self.assertFalse(by_name["bash"]["explicit"])
        self.assertEqual(by_name["bash"]["repo"], "core")
        self.assertEqual(by_name["zsh"]["repo"], "aur")
        self.assertEqual(by_name["python-a"]["cluster"], "python")
        self.assertEqual(by_name["python-b"]["cluster"], "python")
        self.assertEqual(by_name["app"]["cluster"], "other")
        self.assertIn("graph:", res["text"])

    def test_provides_fallback_picks_first_provider_sorted_by_name(self):
        # both bash and zsh provide "sh"; bash sorts first and must win
        data = self._run_graph([])["data"]
        edges = {(e["source"], e["target"]) for e in data["edges"]}
        self.assertIn(("app", "bash"), edges)
        self.assertNotIn(("app", "zsh"), edges)
        # versioned soname alias resolves through %PROVIDES% stripping
        self.assertIn(("tool", "libfoo"), edges)
        self.assertIn(("tool", "zsh"), edges)

    def test_graph_deterministic_sorted(self):
        first = self._run_graph([])["data"]
        second = self._run_graph([])["data"]
        self.assertEqual(first["nodes"], second["nodes"])
        self.assertEqual(first["edges"], second["edges"])
        self.assertEqual(first["clusters"], second["clusters"])
        self.assertEqual(first["counts"], second["counts"])

        # input row order does not matter
        rows = packages._read_local_db(self.root)
        a = packages._build_graph(rows)
        b = packages._build_graph(list(reversed(rows)))
        self.assertEqual(a, b)
        names = [n["name"] for n in a["nodes"]]
        self.assertEqual(names, sorted(names))
        pairs = [(e["source"], e["target"]) for e in a["edges"]]
        self.assertEqual(pairs, sorted(pairs))
        self.assertEqual(len(pairs), len(set(pairs)))

    def test_graph_focus_ego_subgraph(self):
        depth1 = self._run_graph(["--focus", "app", "--depth", "1"])["data"]
        self.assertEqual(depth1["focus"], {"name": "app", "depth": 1})
        self.assertEqual([n["name"] for n in depth1["nodes"]], ["app", "bash", "libfoo"])
        self.assertEqual([(e["source"], e["target"]) for e in depth1["edges"]],
                         [("app", "bash"), ("app", "libfoo")])
        # degrees are recomputed inside the returned subgraph
        by_name = {n["name"]: n for n in depth1["nodes"]}
        self.assertEqual((by_name["app"]["depends"], by_name["app"]["required_by"]), (2, 0))
        self.assertEqual((by_name["bash"]["depends"], by_name["bash"]["required_by"]), (0, 1))
        self.assertEqual((by_name["libfoo"]["depends"], by_name["libfoo"]["required_by"]), (0, 1))
        self.assertEqual(depth1["counts"],
                         {"nodes": 3, "edges": 2, "unresolved_deps": 1, "truncated": False})
        # clusters are recomputed for the focus subgraph, not copied from the full graph
        self.assertEqual(depth1["clusters"], [{"name": "other", "count": 3, "bytes": 9000}])

        depth2 = self._run_graph(["--focus", "app", "--depth", "2"])["data"]
        self.assertEqual([n["name"] for n in depth2["nodes"]],
                         ["app", "bash", "glibc", "libfoo", "tool"])
        self.assertEqual([(e["source"], e["target"]) for e in depth2["edges"]], [
            ("app", "bash"),
            ("app", "libfoo"),
            ("bash", "glibc"),
            ("libfoo", "glibc"),
            ("tool", "libfoo"),
        ])
        self.assertEqual(depth2["counts"]["nodes"], 5)
        self.assertEqual(depth2["counts"]["edges"], 5)
        self.assertEqual(depth2["focus"], {"name": "app", "depth": 2})
        self.assertEqual(depth2["clusters"], [{"name": "other", "count": 5, "bytes": 18400}])

        depth0 = self._run_graph(["--focus", "app", "--depth", "0"])["data"]
        self.assertEqual(depth0["focus"], {"name": "app", "depth": 0})
        self.assertEqual([n["name"] for n in depth0["nodes"]], ["app"])
        self.assertEqual(depth0["edges"], [])
        self.assertEqual(depth0["counts"]["nodes"], 1)
        self.assertEqual(depth0["counts"]["edges"], 0)
        self.assertEqual(depth0["nodes"][0]["depends"], 0)
        self.assertEqual(depth0["nodes"][0]["required_by"], 0)
        self.assertEqual(depth0["clusters"], [{"name": "other", "count": 1, "bytes": 3000}])

    def test_graph_focus_python_cluster(self):
        data = self._run_graph(["--focus", "python-a", "--depth", "0"])["data"]
        self.assertEqual(data["clusters"], [{"name": "python", "count": 1, "bytes": 100}])

    def test_graph_default_depth_is_one(self):
        res = self._run_graph(["--focus", "app"])
        self.assertEqual(res["data"]["focus"], {"name": "app", "depth": 1})
        self.assertEqual(res["data"]["counts"]["nodes"], 3)

    def test_graph_unknown_focus_warns_empty(self):
        res = self._run_graph(["--focus", "nope", "--depth", "2"])
        data = res["data"]
        self.assertEqual(data["nodes"], [])
        self.assertEqual(data["edges"], [])
        self.assertEqual(data["clusters"], [])
        self.assertEqual(data["focus"], {"name": "nope", "depth": 2})
        self.assertEqual(data["counts"],
                         {"nodes": 0, "edges": 0, "unresolved_deps": 0, "truncated": False})
        self.assertEqual(len(res["warnings"]), 1)
        self.assertIn("package not installed: nope", res["warnings"][0])

    def test_graph_node_cap_marks_truncated(self):
        rows = [
            {"name": f"p{i:02d}", "version": "1", "repo": "core", "bytes": 1,
             "explicit": True, "depends": [], "provides": []}
            for i in range(5)
        ]
        with mock.patch.object(packages, "GRAPH_NODE_CAP", 2):
            graph = packages._build_graph(rows)
        self.assertTrue(graph["counts"]["truncated"])
        self.assertEqual([n["name"] for n in graph["nodes"]], ["p00", "p01"])
        # cluster summary is computed from the returned (truncated) node set
        self.assertEqual(graph["clusters"], [{"name": "other", "count": 2, "bytes": 2}])

    def test_graph_clusters_tie_break_by_name(self):
        rows = [
            {"name": "mid-a", "version": "1", "repo": "core", "bytes": 1, "explicit": True,
             "depends": [], "provides": []},
            {"name": "mid-b", "version": "1", "repo": "core", "bytes": 2, "explicit": True,
             "depends": [], "provides": []},
            {"name": "mid-c", "version": "1", "repo": "core", "bytes": 3, "explicit": True,
             "depends": [], "provides": []},
            {"name": "zeta-a", "version": "1", "repo": "core", "bytes": 4, "explicit": True,
             "depends": [], "provides": []},
            {"name": "zeta-b", "version": "1", "repo": "core", "bytes": 5, "explicit": True,
             "depends": [], "provides": []},
            {"name": "alpha-a", "version": "1", "repo": "core", "bytes": 6, "explicit": True,
             "depends": [], "provides": []},
            {"name": "alpha-b", "version": "1", "repo": "core", "bytes": 7, "explicit": True,
             "depends": [], "provides": []},
        ]
        forward = packages._build_graph(rows)
        backward = packages._build_graph(list(reversed(rows)))
        expected = [
            {"name": "mid", "count": 3, "bytes": 6},
            {"name": "alpha", "count": 2, "bytes": 13},
            {"name": "zeta", "count": 2, "bytes": 9},
        ]
        self.assertEqual(forward["clusters"], expected)
        self.assertEqual(backward["clusters"], expected)
        self.assertEqual([c["name"] for c in forward["clusters"]], ["mid", "alpha", "zeta"])

    def test_empty_graph_helper_includes_clusters(self):
        graph = packages._empty_graph(None, 1)
        self.assertEqual(graph["clusters"], [])

    def test_graph_bad_depth_is_usage_error(self):
        with self.assertRaises(SystemExit):
            packages.cmd_graph(["--depth", "4"], {})

