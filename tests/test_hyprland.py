"""Tests for lib/archc2/commands/hyprland.py windowrule editing.

Run from repo root:  python3 -m unittest tests.test_hyprland -v

All tests operate on temp copies/fixtures of hyprland.lua; the live config is
never read or written and `Hyprland --verify-config` is mocked.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

from archc2 import core  # noqa: E402
from archc2.commands import hyprland  # noqa: E402


def R(rc: int = 0, out: str = "", err: str = "") -> core.CmdResult:
    return core.CmdResult(rc, out, err, 0, [])


HYPR_FIXTURE = '''-- hyprland.lua fixture for windowrule set tests (temp copies only)
local mainMod = "SUPER"

---------------------
---- BINDS ----
---------------------
hl.bind("SUPER + K", hl.dsp.window.kill())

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
hl.window_rule({ name = "pip", match = { title = "^(Picture-in-Picture)$" }, float = true })

-- Title + extra fields
hl.window_rule({
    name = "extra",
    match = { class = "^(Foo)$", title = "bar" },
    float = true,
    fullscreen = true,
    border_size = 2,
    opacity = { 0.8, 0.5 },
})

-- Canonical formatting (a no-op patch must leave it byte-identical)
hl.window_rule({
    name = "canonical",
    match = { class = "^(Canon)$" },
    float = true,
})

-- Indented rule
    hl.window_rule({
        name = "indented",
        match = { class = "^(Indent)$" },
        float = true,
    })

-- Single-line rule with a trailing comment
hl.window_rule({ name = "zen", match = { class = "^(zen)$" }, opacity = "1 0.9" }) -- zen rule

-- Non-editable: loop-generated
for i = 1, 2 do
    hl.window_rule({ name = "loop-rule", match = { class = "^(Loop)$" }, float = true })
end

-- Non-editable: extra code after the call
hl.window_rule({ name = "aftercode", match = { class = "^(After)$" }, float = true }) ; print("x")

-- Non-editable: name is an expression
hl.window_rule({ name = prefix .. "name", match = { class = "^(Expr)$" }, float = true })

-- Non-editable: hyprlang fallback
windowrule = float, class:^(Old)$

-- Old pin rules (kept commented):
-- hl.window_rule({ name = "old-pin", match = { class = "^(xpad)$" }, pin = true })
'''


def _rules(text: str) -> list[dict]:
    return hyprland._parse_lua_config(text)["windowrules"]


def _rule_by_name(text: str, name: str) -> dict:
    matches = [r for r in _rules(text) if r.get("name") == name]
    assert len(matches) == 1, (name, matches)
    return matches[0]


def _rule_by_raw_part(text: str, part: str) -> dict:
    matches = [r for r in _rules(text) if part in r.get("raw", "")]
    assert len(matches) == 1, (part, matches)
    return matches[0]


def _rule_span(lines: list[str], start_idx: int) -> tuple[int, int]:
    code = [hyprland._strip_lua_comment(ln) for ln in lines]
    m = hyprland._HL_WINDOW_RULE.search(code[start_idx])
    assert m, start_idx
    _inner, end, _close = hyprland._collect_call_span(code, start_idx, m.end() - 1)
    return start_idx, end


class HyprlandRuleEditableTests(unittest.TestCase):
    def test_summary_marks_editable_rules(self):
        rules = _rules(HYPR_FIXTURE)
        for name in ("alacritty", "pip", "extra", "canonical", "indented", "zen"):
            rule = _rule_by_name(HYPR_FIXTURE, name)
            self.assertTrue(rule["editable"], (name, rule))
            self.assertIsNone(rule["editable_reason"], name)

        hy = next(r for r in rules if r["raw"].startswith("windowrule ="))
        self.assertFalse(hy["editable"])
        self.assertIn("hyprlang windowrule", hy["editable_reason"])

        loop_rules = [r for r in rules if r.get("name") == "loop-rule"]
        self.assertEqual(len(loop_rules), 2)
        for rule in loop_rules:
            self.assertFalse(rule["editable"])
            self.assertIn("loop", rule["editable_reason"])

        after = _rule_by_name(HYPR_FIXTURE, "aftercode")
        self.assertFalse(after["editable"])
        self.assertIn("additional code", after["editable_reason"])

        expr = _rule_by_raw_part(HYPR_FIXTURE, "Expr")
        self.assertFalse(expr["editable"])
        self.assertIn("not a parseable", expr["editable_reason"])

        # commented-out rule is not parsed at all
        self.assertFalse(any("old-pin" in r["raw"] for r in rules))

    def test_strict_parser_rejects_expressions_and_keeps_literals(self):
        ok, val = hyprland._parse_strict_rule_call(
            '{ name = "x", match = { class = "^(X)$" }, size = { 800, 600 }, '
            'opacity = "0.9 0.4", flag = true }'
        )
        self.assertTrue(ok)
        self.assertEqual(val["match"], {"class": "^(X)$"})
        self.assertEqual(val["size"], [800, 600])
        self.assertEqual(val["opacity"], "0.9 0.4")
        self.assertTrue(val["flag"])

        for bad in (
            '{ name = "x" .. suffix, match = { class = "x" } }',
            '{ name = "x", match = { class = someVar } }',
            '{ match = { class = "x" }, [1] = "y" }',
            'not a table',
        ):
            ok, val = hyprland._parse_strict_rule_call(bad)
            self.assertFalse(ok, bad)
            self.assertIsNone(val, bad)

    def test_command_registered(self):
        self.assertIn("hyprland windowrule set", core.COMMANDS)
        self.assertTrue(callable(core.COMMANDS["hyprland windowrule set"]["fn"]))


class HyprlandRuleLinesTests(unittest.TestCase):
    def test_single_match_reports_rule_line(self):
        rules = _rules(HYPR_FIXTURE)
        matchers = hyprland._compile_rule_matchers(rules)
        alacritty = _rule_by_name(HYPR_FIXTURE, "alacritty")
        client = {"class": "Alacritty", "title": "term", "initialClass": "Alacritty"}
        self.assertTrue(hyprland._client_has_rule(client, matchers))
        self.assertEqual(hyprland._client_rule_lines(client, matchers), [alacritty["line"]])

    def test_multiple_matches_report_all_lines_in_order(self):
        text = (
            'hl.window_rule({ name = "one", match = { class = "^(Foo)$" }, float = true })\n'
            'hl.window_rule({ name = "two", match = { class = "^Foo$" }, pin = true })\n'
            'hl.window_rule({ name = "three", match = { class = "^(Other)$" }, float = true })\n'
        )
        rules = _rules(text)
        matchers = hyprland._compile_rule_matchers(rules)
        lines = [r["line"] for r in rules if r["name"] in ("one", "two")]
        client = {"class": "Foo", "title": "x"}
        self.assertTrue(hyprland._client_has_rule(client, matchers))
        self.assertEqual(hyprland._client_rule_lines(client, matchers), lines)
        self.assertEqual(len(lines), 2)

    def test_regex_and_initial_class_matches(self):
        text = (
            'hl.window_rule({ name = "class-regex", match = { class = "^([Ff]oo)$" }, float = true })\n'
            'hl.window_rule({ name = "initial-class", match = { initialClass = "^(Alacritty)$" }, pin = true })\n'
            'hl.window_rule({ name = "never", match = { title = "^Never$" }, float = true })\n'
        )
        rules = _rules(text)
        matchers = hyprland._compile_rule_matchers(rules)
        class_line = _rule_by_name(text, "class-regex")["line"]
        initial_line = _rule_by_name(text, "initial-class")["line"]
        client = {"class": "foo", "title": "x", "initialClass": "Alacritty"}
        self.assertTrue(hyprland._client_has_rule(client, matchers))
        self.assertEqual(hyprland._client_rule_lines(client, matchers), [class_line, initial_line])
        self.assertEqual(
            hyprland._client_rule_lines({"class": "foot", "title": "x", "initialClass": "Term"}, matchers),
            [],
        )

    def test_unsupported_and_unparseable_rules_are_unknown_with_no_lines(self):
        text = (
            'hl.window_rule({ name = "bad-regex", match = { class = "([" }, float = true })\n'
            'hl.window_rule({ name = "extra", match = { class = "^(Alacritty)$", workspace = "1" }, float = true })\n'
            'hl.window_rule({ name = "bad-value", match = { class = 5 }, float = true })\n'
            'hl.window_rule({ name = "good", match = { class = "^(Other)$" }, float = true })\n'
        )
        rules = _rules(text)
        matchers = hyprland._compile_rule_matchers(rules)
        good_line = _rule_by_name(text, "good")["line"]
        unknown_client = {"class": "Alacritty", "title": "x"}
        self.assertIsNone(hyprland._client_has_rule(unknown_client, matchers))
        self.assertEqual(hyprland._client_rule_lines(unknown_client, matchers), [])
        # a definite match on another rule still reports only that known line
        good_client = {"class": "Other", "title": "x"}
        self.assertTrue(hyprland._client_has_rule(good_client, matchers))
        self.assertEqual(hyprland._client_rule_lines(good_client, matchers), [good_line])
        # unparseable / missing line metadata never fabricates a line number
        custom = hyprland._compile_rule_matchers([{"match": {"class": "^(Foo)$"}, "line": None}])
        self.assertTrue(hyprland._client_has_rule({"class": "Foo"}, custom))
        self.assertEqual(hyprland._client_rule_lines({"class": "Foo"}, custom), [])

    def test_norm_client_defaults_rule_lines_empty(self):
        norm = hyprland._norm_client({"address": "0x1", "class": "Foo"})
        self.assertEqual(norm["rule_lines"], [])
        self.assertIsNone(norm["has_rule"])
        not_running = hyprland._not_running_data({})
        self.assertEqual(not_running["clients"], [])

    def test_summary_sets_rule_lines_per_client(self):
        text = (
            'hl.window_rule({ name = "foo", match = { class = "^(Foo)$" }, float = true })\n'
            'hl.window_rule({ name = "foo-second", match = { title = "second" }, float = true })\n'
            'hl.window_rule({ name = "bar", match = { class = "^(Bar)$" }, float = true })\n'
        )
        rules = _rules(text)
        line_by_name = {r["name"]: r["line"] for r in rules}
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        cfg = Path(td.name) / "hyprland.lua"
        cfg.write_text(text, encoding="utf-8")
        raw_clients = [
            {"address": "0x1", "class": "Foo", "title": "second", "workspace": {"id": 1, "name": "1"},
             "at": [0, 0], "size": [100, 100], "monitor": 0, "pid": 1},
            {"address": "0x2", "class": "Baz", "title": "none", "workspace": {"id": 2, "name": "2"},
             "at": [0, 0], "size": [100, 100], "monitor": 0, "pid": 2},
            {"address": "0x3", "class": "Bar", "title": "x", "workspace": {"id": 1, "name": "1"},
             "at": [0, 0], "size": [100, 100], "monitor": 0, "pid": 3},
        ]

        def fake_hyprctl(sig, *args, timeout=None):
            if args == ("-j", "monitors"):
                return ([{"id": 0, "name": "eDP-1", "width": 1920, "height": 1080,
                          "refreshRate": 60.0, "x": 0, "y": 0,
                          "activeWorkspace": {"id": 1}, "scale": 1.0}], R())
            if args == ("-j", "workspaces"):
                return ([], R())
            if args == ("-j", "activewindow"):
                return ({}, R())
            if args == ("-j", "clients"):
                return ([dict(c) for c in raw_clients], R())
            if args == ("-j", "configerrors"):
                return ([], R())
            return None, R(1, "", f"unexpected hyprctl args {args}")

        with mock.patch.object(hyprland, "_config_path", return_value=cfg), \
                mock.patch.object(hyprland, "_discover_instance",
                                  return_value=("sig", Path("/run/user/1000/hypr/sig"))), \
                mock.patch.object(hyprland, "_hyprctl", side_effect=fake_hyprctl):
            res = hyprland.cmd_summary([], {})

        data = res["data"]
        by_addr = {c["address"]: c for c in data["clients"]}
        self.assertEqual(by_addr["0x1"]["rule_lines"], [line_by_name["foo"], line_by_name["foo-second"]])
        self.assertTrue(by_addr["0x1"]["has_rule"])
        self.assertEqual(by_addr["0x2"]["rule_lines"], [])
        self.assertFalse(by_addr["0x2"]["has_rule"])
        self.assertEqual(by_addr["0x3"]["rule_lines"], [line_by_name["bar"]])
        self.assertTrue(by_addr["0x3"]["has_rule"])


class HyprlandWindowRuleSetTests(unittest.TestCase):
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

    def _run(self, cfg, state, calls, argv, rc=0, out="config ok", err=""):
        with mock.patch.object(hyprland, "_config_path", return_value=cfg), \
                mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(core, "which", return_value="/usr/bin/Hyprland-fake"), \
                mock.patch.object(core, "run", side_effect=self._fake_verify(calls, rc=rc, out=out, err=err)):
            return hyprland.cmd_windowrule_set(argv, {})

    def _set(self, cfg, state, calls, rule, patch, **kw):
        argv = [
            "--line", str(rule["line"]),
            "--expect-raw", rule["raw"],
            "--patch", json.dumps(patch),
        ]
        return self._run(cfg, state, calls, argv, **kw)

    def test_set_name_class_rewrites_only_the_call(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        original_bytes = cfg.read_bytes()
        rule = _rule_by_name(original, "alacritty")
        orig_lines = original.splitlines()
        start, end = _rule_span(orig_lines, rule["line"] - 1)
        verify_calls: list = []

        res = self._set(cfg, state, verify_calls, rule, {"name": "alacritty-2", "class": "^(Kitty)$"})

        data = res["data"]
        self.assertTrue(data["ok"], data)
        self.assertIsNone(data["error"])
        self.assertEqual(data["file"], str(cfg))
        self.assertTrue(data["verified"])
        self.assertTrue(data["changed"])
        self.assertTrue(data["edited"])
        self.assertTrue(data["editable"])
        self.assertIsNone(data["editable_reason"])
        self.assertEqual(data["verify_errors"], [])
        self.assertEqual(data["line"], rule["line"])
        self.assertEqual(data["expect_raw"], rule["raw"])
        self.assertEqual(data["applied"], {
            "live": False,
            "reload_required": True,
            "reloaded": False,
            "note": "saved to disk; Hyprland is NOT reloaded automatically — press Reload in the Hyprland panel to apply",
        })
        self.assertEqual(data["before"]["name"], "alacritty")
        self.assertEqual(data["before"]["line"], rule["line"])
        self.assertEqual(data["before"]["match"], {"class": "^(Alacritty)$"})
        self.assertNotIn("editable", data["before"])
        self.assertEqual(data["after"]["name"], "alacritty-2")
        self.assertEqual(data["after"]["line"], rule["line"])
        self.assertEqual(data["after"]["match"], {"class": "^(Kitty)$"})
        self.assertEqual(data["after"]["props"], {
            "float": True, "size": [950, 700], "opacity": "0.9 0.4",
        })

        new_text = cfg.read_text(encoding="utf-8")
        new_lines = new_text.splitlines()
        new_rule = _rule_by_name(new_text, "alacritty-2")
        nstart, nend = _rule_span(new_lines, new_rule["line"] - 1)
        self.assertEqual(nstart, start)
        self.assertEqual(new_lines[:nstart], orig_lines[:start])
        self.assertEqual(new_lines[nend + 1:], orig_lines[end + 1:])
        self.assertEqual(new_lines[nstart:nend + 1], [
            "hl.window_rule({",
            '    name = "alacritty-2",',
            '    match = { class = "^(Kitty)$" },',
            "    float = true,",
            "    size = { 950, 700 },",
            '    opacity = "0.9 0.4",',
            "})",
        ])
        self.assertEqual(data["after"]["raw"], (
            'hl.window_rule({ name = "alacritty-2", match = { class = "^(Kitty)$" }, '
            'float = true, size = { 950, 700 }, opacity = "0.9 0.4", })'
        ))

        backup = Path(data["backup"])
        self.assertTrue(backup.exists())
        self.assertEqual(backup.parent, state / "backups")
        self.assertEqual(backup.read_bytes(), original_bytes)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual((state / "backups").stat().st_mode & 0o777, 0o700)
        self.assertEqual(len(verify_calls), 1)
        self.assertEqual(verify_calls[0][1], "--verify-config")
        self.assertEqual(list(cfg.parent.glob(".hyprland-verify-*")), [])

    def test_set_add_remove_props_and_size_opacity(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        rule = _rule_by_name(original, "alacritty")
        verify_calls: list = []

        res = self._set(cfg, state, verify_calls, rule, {
            "float": False, "pin": True, "center": True, "size": None, "opacity": None,
        })
        data = res["data"]
        self.assertTrue(data["ok"], data)
        self.assertEqual(data["after"]["props"], {"pin": True, "center": True})
        new_text = cfg.read_text(encoding="utf-8")
        new_rule = _rule_by_name(new_text, "alacritty")
        lines = new_text.splitlines()
        start, end = _rule_span(lines, new_rule["line"] - 1)
        self.assertEqual(lines[start:end + 1], [
            "hl.window_rule({",
            '    name = "alacritty",',
            '    match = { class = "^(Alacritty)$" },',
            "    pin = true,",
            "    center = true,",
            "})",
        ])

        # second edit on the rewritten rule: remove pin, re-add size/opacity, add float
        verify_calls2: list = []
        res2 = self._set(cfg, state, verify_calls2, new_rule, {
            "float": True, "pin": False, "size": [800, 600], "opacity": [0.9, 0.5],
        })
        data2 = res2["data"]
        self.assertTrue(data2["ok"], data2)
        self.assertEqual(data2["before"]["props"], {"pin": True, "center": True})
        self.assertEqual(data2["after"]["props"], {
            "float": True, "center": True, "size": [800, 600], "opacity": "0.9 0.5",
        })
        final = cfg.read_text(encoding="utf-8")
        self.assertIn("    float = true,\n", final)
        self.assertIn("    center = true,\n", final)
        self.assertIn("    size = { 800, 600 },\n", final)
        self.assertIn('    opacity = "0.9 0.5",\n', final)
        self.assertNotIn("    pin = true,\n", final)

    def test_set_preserves_extra_match_and_props(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        rule = _rule_by_name(original, "extra")
        verify_calls: list = []
        res = self._set(cfg, state, verify_calls, rule, {"name": "extra-2"})
        data = res["data"]
        self.assertTrue(data["ok"], data)
        new_text = cfg.read_text(encoding="utf-8")
        new_rule = _rule_by_name(new_text, "extra-2")
        self.assertEqual(new_rule["match"], {"class": "^(Foo)$", "title": "bar"})
        self.assertEqual(new_rule["props"], {
            "float": True, "opacity": "0.8 0.5", "fullscreen": True, "border_size": 2,
        })
        lines = new_text.splitlines()
        start, end = _rule_span(lines, new_rule["line"] - 1)
        self.assertEqual(lines[start:end + 1], [
            "hl.window_rule({",
            '    name = "extra-2",',
            '    match = { class = "^(Foo)$", title = "bar" },',
            "    float = true,",
            '    opacity = "0.8 0.5",',
            "    fullscreen = true,",
            "    border_size = 2,",
            "})",
        ])

    def test_set_single_line_and_indented_formatting(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        orig_lines = original.splitlines()
        zen = _rule_by_name(original, "zen")
        zstart, zend = _rule_span(orig_lines, zen["line"] - 1)
        verify_calls: list = []
        res = self._set(cfg, state, verify_calls, zen, {"name": "zen-browser"})
        data = res["data"]
        self.assertTrue(data["ok"], data)
        new_text = cfg.read_text(encoding="utf-8")
        new_lines = new_text.splitlines()
        new_zen = _rule_by_name(new_text, "zen-browser")
        nstart, nend = _rule_span(new_lines, new_zen["line"] - 1)
        self.assertEqual(nstart, zstart)
        self.assertEqual(new_lines[nstart:nend + 1], [
            "hl.window_rule({",
            '    name = "zen-browser",',
            '    match = { class = "^(zen)$" },',
            '    opacity = "1 0.9",',
            "}) -- zen rule",
        ])
        self.assertEqual(new_lines[:nstart], orig_lines[:zstart])
        # the original single line was replaced by 5 lines
        self.assertEqual(new_lines[nend + 1:], orig_lines[zend + 1:])
        self.assertEqual(len(new_lines), len(orig_lines) + 4)
        self.assertEqual(new_zen["props"], {"opacity": "1 0.9"})

        # indented multi-line rule keeps its outer indentation
        indented = _rule_by_name(new_text, "indented")
        verify_calls2: list = []
        res2 = self._set(cfg, state, verify_calls2, indented, {"name": "indented-2"})
        self.assertTrue(res2["data"]["ok"], res2["data"])
        final_text = cfg.read_text(encoding="utf-8")
        final_lines = final_text.splitlines()
        new_ind = _rule_by_name(final_text, "indented-2")
        istart, iend = _rule_span(final_lines, new_ind["line"] - 1)
        self.assertEqual(final_lines[istart:iend + 1], [
            "    hl.window_rule({",
            '        name = "indented-2",',
            '        match = { class = "^(Indent)$" },',
            "        float = true,",
            "    })",
        ])

    def test_set_noop_leaves_file_unchanged(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        rule = _rule_by_name(original, "canonical")
        verify_calls: list = []
        res = self._set(cfg, state, verify_calls, rule, {"float": True})
        data = res["data"]
        self.assertTrue(data["ok"], data)
        self.assertTrue(data["verified"])
        self.assertFalse(data["changed"])
        self.assertFalse(data["edited"])
        self.assertIsNone(data["backup"])
        self.assertEqual(cfg.read_text(encoding="utf-8"), original)
        self.assertEqual(verify_calls, [])
        self.assertFalse((state / "backups").exists())

    def test_set_stale_refusals_write_nothing(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        rule = _rule_by_name(original, "alacritty")
        verify_calls: list = []
        res = self._run(cfg, state, verify_calls, [
            "--line", str(rule["line"]),
            "--expect-raw", "hl.window_rule({ name = \"WRONG\" })",
            "--patch", json.dumps({"float": False}),
        ])
        data = res["data"]
        self.assertFalse(data["ok"])
        self.assertTrue(data["stale"])
        self.assertEqual(data["current_raw"], rule["raw"])
        self.assertIn("stale", data["error"])
        self.assertFalse(data["changed"])
        self.assertIsNone(data["backup"])
        self.assertEqual(cfg.read_text(encoding="utf-8"), original)
        self.assertEqual(verify_calls, [])

        # the file changed under our feet: same line, different content
        changed = original.replace('class = "^(Alacritty)$"', 'class = "^(Changed)$"')
        cfg.write_text(changed, encoding="utf-8")
        verify_calls2: list = []
        res2 = self._run(cfg, state, verify_calls2, [
            "--line", str(rule["line"]),
            "--expect-raw", rule["raw"],
            "--patch", json.dumps({"float": False}),
        ])
        data2 = res2["data"]
        self.assertFalse(data2["ok"])
        self.assertTrue(data2["stale"])
        self.assertIn("^(Changed)$", data2["current_raw"])
        self.assertEqual(cfg.read_text(encoding="utf-8"), changed)
        self.assertEqual(verify_calls2, [])
        self.assertFalse((state / "backups").exists())

    def test_set_sha256_expect(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        rule = _rule_by_name(original, "alacritty")
        digest = hashlib.sha256(rule["raw"].encode("utf-8")).hexdigest()
        verify_calls: list = []
        res = self._run(cfg, state, verify_calls, [
            "--line", str(rule["line"]),
            "--expect-raw", "sha256:" + digest,
            "--patch", json.dumps({"center": True}),
        ])
        data = res["data"]
        self.assertTrue(data["ok"], data)
        self.assertEqual(data["expect_raw"], "sha256:" + digest)
        self.assertTrue(data["changed"])
        self.assertEqual(data["after"]["props"]["center"], True)

        bad = self._run(cfg, state, [], [
            "--line", str(rule["line"]),
            "--expect-raw", "sha256:" + "0" * 64,
            "--patch", json.dumps({"center": False}),
        ])
        self.assertFalse(bad["data"]["ok"])
        self.assertTrue(bad["data"]["stale"])
        self.assertEqual(bad["data"]["current_raw"], data["after"]["raw"])

        invalid = self._run(cfg, state, [], [
            "--line", str(rule["line"]),
            "--expect-raw", "sha256:nothex",
            "--patch", json.dumps({"center": False}),
        ])
        self.assertFalse(invalid["data"]["ok"])
        self.assertIn("invalid sha256", invalid["data"]["error"])

    def test_set_noneditable_rules_refused(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        cases = [
            (next(r for r in _rules(original) if r["raw"].startswith("windowrule =")),
             "hyprlang"),
            ([r for r in _rules(original) if r.get("name") == "loop-rule"][0],
             "loop"),
            (_rule_by_name(original, "aftercode"), "additional code"),
            (_rule_by_raw_part(original, "Expr"), "not a parseable"),
        ]
        for rule, needle in cases:
            with self.subTest(needle=needle):
                verify_calls: list = []
                res = self._set(cfg, state, verify_calls, rule, {"float": False})
                data = res["data"]
                self.assertFalse(data["ok"])
                self.assertFalse(data["editable"])
                self.assertIn(needle, data["editable_reason"])
                self.assertIn("not editable", data["error"])
                self.assertFalse(data["changed"])
                self.assertIsNone(data["backup"])
                self.assertEqual(verify_calls, [])
                self.assertEqual(cfg.read_text(encoding="utf-8"), original)

    def test_set_rejects_bad_patches(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        rule = _rule_by_name(original, "alacritty")
        bad_patches = [
            "not json",
            "{}",
            "[]",
            '"text"',
            '{"bogus": 1}',
            '{"name": "Bad_Name"}',
            '{"name": ""}',
            '{"name": "' + "a" * 33 + '"}',
            '{"name": 5}',
            '{"class": ""}',
            '{"class": 7}',
            '{"class": "a\\nb"}',
            '{"title": "' + "x" * 201 + '"}',
            '{"float": "yes"}',
            '{"float": 1}',
            '{"float": null}',
            '{"pin": "true"}',
            '{"center": 0}',
            '{"size": nullx}',
            '{"size": [10, 700]}',
            '{"size": [800, 10001]}',
            '{"size": [800.0, 700]}',
            '{"size": [800]}',
            '{"size": "800x600"}',
            '{"size": true}',
            '{"opacity": [0.9]}',
            '{"opacity": [1.2, 0.5]}',
            '{"opacity": [-0.1, 0.5]}',
            '{"opacity": ["0.9", 0.5]}',
            '{"opacity": [true, 0.5]}',
            '{"opacity": "0.9 0.5"}',
        ]
        for raw_patch in bad_patches:
            with self.subTest(patch=raw_patch):
                verify_calls: list = []
                res = self._run(cfg, state, verify_calls, [
                    "--line", str(rule["line"]),
                    "--expect-raw", rule["raw"],
                    "--patch", raw_patch,
                ])
                data = res["data"]
                self.assertFalse(data["ok"], (raw_patch, data))
                self.assertTrue(data["error"])
                self.assertFalse(data["changed"])
                self.assertIsNone(data["backup"])
                self.assertEqual(verify_calls, [])
                self.assertEqual(cfg.read_text(encoding="utf-8"), original)

        # bad --line / expect_raw are refused before touching the file
        for argv in (
            ["--line", "0", "--expect-raw", rule["raw"], "--patch", '{"float": true}'],
            ["--line", str(rule["line"]), "--expect-raw", "", "--patch", '{"float": true}'],
            ["--line", str(rule["line"]), "--expect-raw", "a\nb", "--patch", '{"float": true}'],
            ["--line", "9999", "--expect-raw", rule["raw"], "--patch", '{"float": true}'],
        ):
            with self.subTest(argv=argv[:2]):
                verify_calls: list = []
                res = self._run(cfg, state, verify_calls, argv)
                self.assertFalse(res["data"]["ok"])
                self.assertEqual(verify_calls, [])
                self.assertEqual(cfg.read_text(encoding="utf-8"), original)

        # boundary values are accepted
        verify_calls2: list = []
        res_ok = self._set(cfg, state, verify_calls2, rule, {
            "size": [50, 10000], "opacity": [0, 1], "class": "x" * 200,
        })
        self.assertTrue(res_ok["data"]["ok"], res_ok["data"])
        self.assertEqual(res_ok["data"]["after"]["props"]["size"], [50, 10000])
        self.assertEqual(res_ok["data"]["after"]["props"]["opacity"], "0 1")
        self.assertEqual(res_ok["data"]["after"]["match"]["class"], "x" * 200)

    def test_set_verify_failure_leaves_original(self):
        _base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        original_bytes = cfg.read_bytes()
        rule = _rule_by_name(original, "alacritty")
        verify_calls: list = []
        res = self._set(cfg, state, verify_calls, rule, {"float": False},
                        rc=1, out="", err="boom: bad lua")
        data = res["data"]
        self.assertFalse(data["ok"])
        self.assertFalse(data["verified"])
        self.assertFalse(data["changed"])
        self.assertTrue(data["backup"])
        self.assertTrue(Path(data["backup"]).exists())
        self.assertEqual(Path(data["backup"]).read_bytes(), original_bytes)
        self.assertTrue(data["verify_errors"])
        self.assertIn("boom", " ".join(data["verify_errors"]))
        self.assertEqual(data["before"]["name"], "alacritty")
        self.assertEqual(data["after"]["name"], "alacritty")
        self.assertTrue(data["editable"])
        self.assertFalse(data["edited"])
        self.assertEqual(cfg.read_bytes(), original_bytes)
        self.assertEqual(len(verify_calls), 1)
        self.assertEqual(list(cfg.parent.glob(".hyprland-verify-*")), [])

    def test_set_refuses_symlink_and_missing_binary(self):
        base, cfg, state = self._tmp()
        original = cfg.read_text(encoding="utf-8")
        rule = _rule_by_name(original, "alacritty")
        link = base / "link.lua"
        link.symlink_to(cfg)
        verify_calls: list = []
        res = self._set(link, state, verify_calls, rule, {"float": False})
        self.assertFalse(res["data"]["ok"])
        self.assertIn("symlink", res["data"]["error"])
        self.assertEqual(verify_calls, [])
        self.assertEqual(cfg.read_text(encoding="utf-8"), original)

        with mock.patch.object(hyprland, "_config_path", return_value=cfg), \
                mock.patch.object(hyprland, "_backup_dir", return_value=state / "backups"), \
                mock.patch.object(core, "which", return_value=None), \
                mock.patch.object(core, "run", side_effect=AssertionError("must not run")):
            res2 = hyprland.cmd_windowrule_set([
                "--line", str(rule["line"]),
                "--expect-raw", rule["raw"],
                "--patch", json.dumps({"float": False}),
            ], {})
        self.assertFalse(res2["data"]["ok"])
        self.assertIn("Hyprland binary not found", res2["data"]["error"])
        self.assertIsNone(res2["data"]["backup"])
        self.assertEqual(cfg.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
