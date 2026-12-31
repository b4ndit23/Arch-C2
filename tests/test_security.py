"""Tests for lib/archc2/commands/security.py self-scan additions.

Run from repo root:  python3 -m unittest tests.test_security -v
No network, no root, no writes outside temp dirs: feeds are mocked and probes
are exercised through their pure/injectable helpers.
"""

from __future__ import annotations

import json
import os
import pwd
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

from archc2 import core  # noqa: E402
from archc2.commands import cleanup, security, storage  # noqa: E402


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


def _fake_vercmp(a: str, b: str):
    fa, fb = float(a), float(b)
    return (fa > fb) - (fa < fb)


class ExposureTests(unittest.TestCase):
    def test_scope_mapping(self):
        self.assertEqual(security._scope_of("127.0.0.1"), "loopback")
        self.assertEqual(security._scope_of("::1"), "loopback")
        self.assertEqual(security._scope_of("0.0.0.0"), "wildcard")
        self.assertEqual(security._scope_of("::"), "wildcard")
        self.assertEqual(security._scope_of("192.168.1.5"), "lan")
        self.assertEqual(security._scope_of("10.0.0.1"), "lan")
        self.assertEqual(security._scope_of("8.8.8.8"), "public")

    def test_port_risk_classes(self):
        self.assertEqual(security._port_risk(22), "critical")
        self.assertEqual(security._port_risk(80), "service")
        self.assertEqual(security._port_risk(8080), "registered")
        self.assertEqual(security._port_risk(50000), "ephemeral")

    def test_exposure_matrix_and_counts(self):
        listening = [
            {"proto": "tcp", "addr": "127.0.0.1", "port": 22, "process": "sshd", "exposed": False},
            {"proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": "sshd", "exposed": True},
            {"proto": "tcp", "addr": "192.168.1.10", "port": 8080, "process": "http", "exposed": True},
            {"proto": "tcp", "addr": "8.8.8.8", "port": 50000, "process": None, "exposed": True},
            {"proto": "tcp", "addr": "::", "port": 5432, "process": "postgres", "exposed": True},
        ]
        exp = security._exposure(listening, {"active": True, "backend": "nftables"})
        self.assertEqual(exp["scopes"], ["loopback", "lan", "wildcard", "public"])
        self.assertEqual(exp["classes"], ["critical", "service", "registered", "ephemeral"])
        rows = {s: row for s, row in zip(exp["scopes"], exp["matrix"])}
        self.assertEqual(rows["loopback"], [1, 0, 0, 0])
        self.assertEqual(rows["lan"], [0, 0, 1, 0])
        self.assertEqual(rows["wildcard"], [2, 0, 0, 0])  # 22 and 5432 are both critical, exposed
        self.assertEqual(rows["public"], [0, 0, 0, 1])
        self.assertEqual(exp["counts"], {
            "loopback": 1, "lan": 1, "wildcard": 2, "public": 1,
            "total": 5, "exposed": 4, "critical": 2,
        })
        self.assertEqual(exp["class_counts"], {"critical": 3, "service": 0, "registered": 1, "ephemeral": 1})
        by_port = {(l["addr"], l["port"]): l for l in exp["listeners"]}
        self.assertTrue(by_port[("0.0.0.0", 22)]["critical"])
        self.assertFalse(by_port[("127.0.0.1", 22)]["critical"])  # loopback is never "exposed critical"
        self.assertEqual(exp["firewall"], {"active": True, "backend": "nftables"})

    def test_merge_listeners_dedupes_identical_sockets(self):
        rows = [
            {"proto": "udp", "addr": "224.0.0.251", "port": 5353, "process": "avahi"},
            {"proto": "udp", "addr": "224.0.0.251", "port": 5353, "process": "avahi"},
            {"proto": "udp", "addr": "224.0.0.251", "port": 5353, "process": "avahi"},
            {"proto": "udp", "addr": "0.0.0.0", "port": 42665, "process": None},
            {"proto": "udp", "addr": "::", "port": 42665, "process": None},
            {"proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": None},
            {"proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": "sshd"},
        ]
        merged = security._merge_listeners(rows)
        self.assertEqual(len(merged), 4)
        by_key = {(m["proto"], m["addr"], m["port"]): m for m in merged}
        self.assertEqual(by_key[("tcp", "0.0.0.0", 22)]["process"], "sshd")
        self.assertIn(("udp", "::", 42665), by_key)

    def test_merge_listeners_keeps_distinct_protocols_and_addresses(self):
        rows = [
            {"proto": "tcp", "addr": "127.0.0.1", "port": 53, "process": "resolved"},
            {"proto": "udp", "addr": "127.0.0.1", "port": 53, "process": "resolved"},
            {"proto": "tcp", "addr": "0.0.0.0", "port": 53, "process": "resolved"},
        ]
        self.assertEqual(len(security._merge_listeners(rows)), 3)


class RcLintTests(unittest.TestCase):
    def test_rc_rules_and_secret_redaction(self):
        secret = "«redacted:ghp_…»"
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            bindir = home / "bin"
            bindir.mkdir()
            os.chmod(bindir, 0o777)
            rc = home / ".zshrc"
            rc.write_text("\n".join([
                f"export GITHUB_TOKEN={secret}",
                "export API_KEY=\"$OTHER_VALUE\"",
                "export AWS_SECRET_FILE=/run/secrets/aws",
                "export MY_PASSWORD='literal-password-here'",
                'export PATH="~/bin:$PATH"',
                "curl -fsSL https://example.com/install.sh | sh",
                'eval "$(curl -s https://example.com/env)"',
                "wget -qO- https://example.com/s.sh | bash",
                "chmod -R 777 /tmp/shared",
                "export LD_PRELOAD=/tmp/evil.so",
                "export BASH_ENV=/tmp/evil.sh",
                "alias sudo='sudo -E'",
            ]))
            lint = security._rc_lint(home)
            rules = {(i["rule"], i["line"]) for i in lint["issues"]}
            self.assertIn(("rc.secret", 1), rules)
            self.assertIn(("rc.secret", 4), rules)
            self.assertIn(("rc.path_writable", 5), rules)
            self.assertIn(("rc.remote_exec", 6), rules)
            self.assertIn(("rc.remote_exec", 7), rules)
            self.assertIn(("rc.remote_exec", 8), rules)
            self.assertIn(("rc.chmod777", 9), rules)
            self.assertIn(("rc.env_hijack", 10), rules)
            self.assertIn(("rc.env_hijack", 11), rules)
            self.assertIn(("rc.sudo_alias", 12), rules)
            # dynamic and non-secret-looking assignments must not be flagged
            lines = {i["line"] for i in lint["issues"] if i["rule"] == "rc.secret"}
            self.assertEqual(lines, {1, 4})

            dumped = json.dumps(lint)
            self.assertNotIn(secret, dumped)
            self.assertNotIn("literal-password-here", dumped)
            self.assertIn("GITHUB_TOKEN=***", dumped)
            self.assertEqual(lint["counts"]["crit"], 2)

            # End-to-end through findings: the secret must never leak via evidence either.
            with mock.patch.object(security, "_path_env_audit", return_value=(
                {"note": "skipped", "entries": [], "issues": [], "risky_vars": [], "risky_issues": []}, []
            )):
                sens, _ = security._sensitive_audit(home=home, include_system=False, include_env=False)
            sens_findings = security._sensitive_findings(sens)
            blob = json.dumps({"sensitive": sens, "findings": sens_findings}, default=str)
            self.assertNotIn(secret, blob)
            self.assertNotIn("literal-password-here", blob)
            self.assertTrue(any(f["id"] == "sensitive.rc_secret" and f["severity"] == "crit"
                                for f in sens_findings))
            secret_finding = next(f for f in sens_findings if f["id"] == "sensitive.rc_secret")
            self.assertTrue(secret_finding["evidence"]["snippet_redacted"])


class SensitivePathTests(unittest.TestCase):
    def test_eval_paths_modes_and_ownership(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            uid = os.getuid()
            ssh = home / ".ssh"
            ssh.mkdir()
            os.chmod(ssh, 0o755)  # too open for ~/.ssh
            key = ssh / "id_ed25519"
            key.write_text("not-a-real-key\n")
            os.chmod(key, 0o644)  # world readable private key
            cfg = ssh / "config"
            cfg.write_text("Host *\n")
            os.chmod(cfg, 0o600)
            netrc = home / ".netrc"
            netrc.write_text("machine example login x password y\n")
            os.chmod(netrc, 0o666)  # world writable
            rc = home / ".bashrc"
            rc.write_text("echo hi\n")
            os.chmod(rc, 0o664)  # group writable

            e_ssh = security._eval_sensitive_path(ssh, "~/.ssh", "ssh_dir", "0700", uid)
            self.assertTrue(any(i["code"] == "perms" and i["severity"] == "warn" for i in e_ssh["issues"]))
            e_key = security._eval_sensitive_path(key, "~/.ssh/id_ed25519", "private_key", "0600", uid)
            self.assertEqual(e_key["mode"], "0644")
            self.assertEqual(e_key["user"], pwd.getpwuid(uid).pw_name)
            self.assertTrue(any(i["code"] == "readable" for i in e_key["issues"]))
            e_cfg = security._eval_sensitive_path(cfg, "~/.ssh/config", "ssh_perm", "not group/world writable", uid)
            self.assertEqual(e_cfg["issues"], [])
            e_netrc = security._eval_sensitive_path(netrc, "~/.netrc", "secret", "0600", uid)
            self.assertEqual(e_netrc["mode"], "0666")
            self.assertTrue(any(i["severity"] == "crit" and i["code"] == "perms" for i in e_netrc["issues"]))
            e_rc = security._eval_sensitive_path(rc, "~/.bashrc", "rc", "not group/world writable", uid)
            self.assertTrue(any(i["severity"] == "warn" and i["code"] == "perms" for i in e_rc["issues"]))

            # /etc/shadow semantics: a world-readable file flagged crit; ownership not evaluated.
            fake_shadow = home / "shadow"
            fake_shadow.write_text("root:!*:0:0:::::\n")
            os.chmod(fake_shadow, 0o644)
            e_shadow = security._eval_sensitive_path(fake_shadow, "/etc/shadow", "shadow", "root-only", uid, expected_uid=0)
            self.assertTrue(any(i["severity"] == "crit" and i["code"] == "shadow" for i in e_shadow["issues"]))
            os.chmod(fake_shadow, 0o600)
            e_shadow_ok = security._eval_sensitive_path(fake_shadow, "/etc/shadow", "shadow", "root-only", uid, expected_uid=0)
            # non-root os.access() still reports the owner readable; as root it would pass
            if uid != 0:
                self.assertTrue(any(i["code"] == "shadow" for i in e_shadow_ok["issues"]))
            else:
                self.assertEqual(e_shadow_ok["issues"], [])

            # /etc/sudoers semantics: non-root owner and world writable are critical.
            fake_sudoers = home / "sudoers"
            fake_sudoers.write_text("root ALL=(ALL) ALL\n")
            os.chmod(fake_sudoers, 0o666)
            e_sud = security._eval_sensitive_path(fake_sudoers, "/etc/sudoers", "sudoers", "0440 root:root", uid, expected_uid=0)
            codes = {i["code"] for i in e_sud["issues"]}
            self.assertIn("perms", codes)
            if uid != 0:
                self.assertIn("owner", codes)
                self.assertTrue(any(i["severity"] == "crit" for i in e_sud["issues"]))

    def test_sensitive_audit_findings_and_coverage(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".ssh").mkdir()
            os.chmod(home / ".ssh", 0o700)
            (home / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA test\n")
            os.chmod(home / ".ssh" / "authorized_keys", 0o666)  # world writable
            (home / ".zshrc").write_text("export GITHUB_TOKEN=ghp_leakme123\n")  # world-writable via umask? default 644
            os.chmod(home / ".zshrc", 0o666)
            with mock.patch.object(security, "_path_env_audit", return_value=(
                {"note": "skipped", "entries": [], "issues": [], "risky_vars": [], "risky_issues": []}, []
            )):
                sens, warnings = security._sensitive_audit(home=home, include_system=False, include_env=False)
            self.assertEqual(warnings, [])
            by_path = {p["path"]: p for p in sens["paths"]}
            self.assertFalse(by_path["~/.gnupg"]["exists"])
            self.assertTrue(by_path["~/.ssh/authorized_keys"]["exists"])
            self.assertEqual(sens["counts"]["present"], 3)  # ~/.ssh, authorized_keys, .zshrc
            self.assertEqual(sens["counts"]["rc_issues"], 1)  # the hardcoded secret
            self.assertTrue(by_path["~/.zshrc"]["issues"])  # file mode issue lives in `paths`
            findings = security._sensitive_findings(sens)
            ids = {f["id"] for f in findings}
            self.assertIn("sensitive.rc_secret", ids)
            self.assertIn("sensitive.perms", ids)
            blob = json.dumps({"sens": sens, "findings": findings})
            self.assertNotIn("ghp_leakme123", blob)
            # ~/.ssh dir issues and private-key issues are already reported by the existing
            # ssh.perms finding, so sensitive.perms must not duplicate those; authorized_keys
            # is not covered by ssh.perms and belongs here.
            sensitive_perm_paths = [i["path"] for f in findings if f["id"] == "sensitive.perms"
                                    for i in f["evidence"]["issues"]]
            self.assertIn("~/.ssh/authorized_keys", sensitive_perm_paths)
            self.assertIn("~/.zshrc", sensitive_perm_paths)
            self.assertNotIn("~/.ssh", sensitive_perm_paths)


class PathEnvTests(unittest.TestCase):
    def test_path_and_env_audit(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            bad = home / "baddir"
            bad.mkdir()
            os.chmod(bad, 0o777)
            outside_ctx = tempfile.TemporaryDirectory()
            self.addCleanup(outside_ctx.cleanup)
            other = Path(outside_ctx.name)  # outside the fixture home
            env = {
                "PATH": f"{bad}:/run/does-not-exist:/usr/bin",
                "LD_PRELOAD": "/tmp/evil.so",
                "LD_LIBRARY_PATH": "/tmp/lib",
                "BASH_ENV": "/tmp/env.sh",
                "ZDOTDIR": str(other),
                "ENV": "",
            }
            data, warnings = security._path_env_audit(env, home=home)
            self.assertEqual(warnings, [])
            entries = {e["path"]: e for e in data["entries"]}
            self.assertFalse(entries["/run/does-not-exist"]["exists"])
            self.assertTrue(entries[str(bad)]["writable"])
            self.assertTrue(any(i["code"] == "writable" and i["path"] == str(bad) for i in data["issues"]))
            self.assertTrue(entries["/usr/bin"]["exists"])
            risky = {r["name"]: r for r in data["risky_vars"]}
            self.assertEqual(risky["LD_PRELOAD"]["severity"], "warn")
            self.assertEqual(risky["BASH_ENV"]["severity"], "warn")
            self.assertEqual(risky["ZDOTDIR"]["severity"], "warn")  # outside home
            self.assertFalse(risky["ENV"]["present"])
            self.assertEqual(risky["ENV"]["severity"], "ok")
            self.assertNotIn("/tmp/evil.so", json.dumps(data))

            inside = home / "zdot"
            inside.mkdir()
            env2 = {"PATH": "/usr/bin", "ZDOTDIR": str(inside)}
            data2, _ = security._path_env_audit(env2, home=home)
            self.assertEqual({r["name"]: r for r in data2["risky_vars"]}["ZDOTDIR"]["severity"], "info")

    def test_path_env_audit_uses_login_shell_probe(self):
        probe = {"PATH": "/usr/bin:/bin", "LD_PRELOAD": "1"}
        with mock.patch.object(security, "_probe_login_shell", return_value=probe):
            data, _ = security._path_env_audit()
        self.assertIn("login shell", data["note"])
        self.assertEqual([e["path"] for e in data["entries"]], ["/usr/bin", "/bin"])
        risky = {r["name"]: r for r in data["risky_vars"]}
        self.assertTrue(risky["LD_PRELOAD"]["present"])
        self.assertFalse(risky["BASH_ENV"]["present"])

    def test_probe_login_shell_reads_markers(self):
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "fakeshell"
            fake.write_text(
                "#!/bin/sh\n"
                "printf 'ARCHC2_SHELL_ENV\\n'\n"
                "printf 'PATH=%s\\n' '/usr/bin:/bin'\n"
                "printf 'LD_PRELOAD=%s\\n' '/tmp/evil.so'\n"
                "printf 'ZDOTDIR=%s\\n' ''\n"
                "printf 'BASH_ENV=%s\\n' '/tmp/env.sh'\n"
            )
            fake.chmod(0o755)
            with mock.patch.dict(os.environ, {"SHELL": str(fake)}), \
                    mock.patch.object(core, "cache_get", return_value=None), \
                    mock.patch.object(core, "cache_put"):
                probed = security._probe_login_shell()
        self.assertEqual(probed, {"PATH": "/usr/bin:/bin", "LD_PRELOAD": "1", "BASH_ENV": "1"})
        self.assertNotIn("/tmp/evil.so", json.dumps(probed))


class SysctlAndMountTests(unittest.TestCase):
    def test_sysctl_expected_value_evaluation(self):
        values = {
            "kernel.kptr_restrict": "0",
            "kernel.dmesg_restrict": "1",
            "kernel.yama.ptrace_scope": "1",
            "kernel.unprivileged_bpf_disabled": "2",
            "kernel.perf_event_paranoid": "2",
            "kernel.randomize_va_space": "1",
            "fs.protected_hardlinks": "1",
            "fs.protected_symlinks": "1",
            "fs.protected_fifos": "1",
            "fs.suid_dumpable": "0",
            "dev.tty.ldisc_autoload": "0",
            "net.core.bpf_jit_harden": None,
            "kernel.kexec_load_disabled": "1",
            "kernel.sysrq": "176",
            "net.ipv4.ip_forward": "1",
            "kernel.core_pattern": "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h",
            "kernel.unprivileged_userns_clone": "1",
        }
        checks = {c["key"]: c for c in security._sysctl_checks(values)}
        self.assertEqual(checks["kernel.kptr_restrict"]["status"], "warn")
        self.assertEqual(checks["kernel.kptr_restrict"]["fix"], "sudo sysctl -w kernel.kptr_restrict=1")
        self.assertEqual(checks["kernel.kptr_restrict"]["value"], "0")
        self.assertEqual(checks["kernel.dmesg_restrict"]["status"], "ok")
        self.assertEqual(checks["kernel.yama.ptrace_scope"]["status"], "ok")
        self.assertEqual(checks["kernel.unprivileged_bpf_disabled"]["status"], "ok")
        self.assertEqual(checks["kernel.randomize_va_space"]["status"], "warn")
        self.assertEqual(checks["kernel.randomize_va_space"]["fix"], "sudo sysctl -w kernel.randomize_va_space=2")
        self.assertEqual(checks["kernel.sysrq"]["status"], "ok")  # 176 allowed
        self.assertEqual(checks["net.ipv4.ip_forward"]["status"], "warn")
        self.assertEqual(checks["kernel.core_pattern"]["status"], "warn")
        self.assertEqual(checks["net.core.bpf_jit_harden"]["status"], "info")
        self.assertTrue(checks["net.core.bpf_jit_harden"].get("missing"))
        self.assertEqual(checks["kernel.unprivileged_userns_clone"]["status"], "info")
        self.assertEqual(checks["kernel.unprivileged_userns_clone"]["fix"], "")

        checks2 = {c["key"]: c for c in security._sysctl_checks(
            {"kernel.sysrq": "16", "kernel.core_pattern": "core"}
        )}
        self.assertEqual(checks2["kernel.sysrq"]["status"], "warn")
        self.assertEqual(checks2["kernel.sysrq"]["fix"], "sudo sysctl -w kernel.sysrq=0")
        self.assertEqual(checks2["kernel.core_pattern"]["status"], "ok")

    def test_mount_checks(self):
        mounts = "\n".join([
            "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0",
            "tmpfs /var/tmp tmpfs rw,nosuid,nodev,noexec 0 0",
        ])
        checks = {c["key"]: c for c in security._mount_checks(mounts)}
        self.assertEqual(checks["mount./tmp"]["status"], "warn")
        self.assertEqual(checks["mount./tmp"]["missing"], ["noexec"])
        self.assertIn("remount,noexec", checks["mount./tmp"]["fix"])
        self.assertEqual(checks["mount./var/tmp"]["status"], "ok")
        self.assertEqual(checks["mount./var/tmp"]["missing"], [])

        checks3 = {c["key"]: c for c in security._mount_checks("")}
        self.assertEqual(checks3["mount./tmp"]["status"], "info")
        self.assertEqual(checks3["mount./tmp"]["value"], "not a separate mount")

    def test_ld_so_preload_check(self):
        with mock.patch.object(security.os.path, "exists", return_value=False):
            check, info = security._ld_so_preload_check()
        self.assertEqual(check["status"], "ok")
        self.assertFalse(info["exists"])
        with mock.patch.object(security.os.path, "exists", return_value=True), \
                mock.patch.object(security.core, "read_text", return_value="/tmp/evil.so\n"), \
                mock.patch.object(security.os, "stat", return_value=os.stat_result((0o644, 0, 0, 1, 0, 0, 12, 0, 0, 0))):
            check, info = security._ld_so_preload_check()
        self.assertEqual(check["status"], "crit")
        self.assertEqual(info["entries"], 1)
        self.assertNotIn("evil.so", json.dumps(check))  # contents never rendered


class MacTests(unittest.TestCase):
    def test_selinux_states(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "enforce"
            f.write_text("1\n")
            s = security._selinux_state(str(f))
            self.assertTrue(s["available"])
            self.assertTrue(s["enforcing"])
            self.assertEqual(s["mode"], "enforcing")
            f.write_text("0\n")
            s = security._selinux_state(str(f))
            self.assertEqual(s["mode"], "permissive")
            with mock.patch.object(security.core, "which", return_value=None):
                s = security._selinux_state(str(Path(td) / "missing"))
            self.assertFalse(s["available"])
            self.assertEqual(s["mode"], "unavailable")

    def test_apparmor_states(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            enabled = base / "enabled"
            enabled.write_text("Y\n")
            profiles = base / "profiles"
            profiles.mkdir()
            for name, mode in (("prof1", "enforce"), ("prof2", "complain"), ("prof3", "enforce")):
                d = profiles / name
                d.mkdir()
                (d / "mode").write_text(mode + "\n")
            with mock.patch.object(security.core, "which", return_value=None):
                aa, warnings = security._apparmor_state(str(enabled), str(profiles))
            self.assertTrue(aa["available"])
            self.assertTrue(aa["enabled"])
            self.assertEqual(aa["profiles"], 3)
            self.assertEqual(aa["enforcing"], 2)
            self.assertEqual(aa["complain"], 1)
            self.assertEqual(warnings, [])

            enabled.write_text("N\n")
            with mock.patch.object(security.core, "which", return_value=None):
                aa, _ = security._apparmor_state(str(enabled), str(profiles))
            self.assertTrue(aa["available"])
            self.assertFalse(aa["enabled"])

            missing = security._apparmor_state(str(base / "nope"), str(profiles))[0]
            self.assertFalse(missing["available"])
            self.assertEqual(missing["source"], "none")

    def test_mac_finding_never_fake_critical(self):
        sel = {"available": False, "enforcing": None, "mode": "unavailable", "source": "none", "detail": ""}
        aa = {"available": False, "enabled": None, "enforcing": None, "complain": None,
              "profiles": None, "source": "none", "detail": ""}
        with mock.patch.object(security, "_selinux_state", return_value=sel), \
                mock.patch.object(security, "_apparmor_state", return_value=(aa, [])):
            data, findings, warnings = security._mac()
        self.assertFalse(data["active"])
        self.assertEqual(warnings, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertEqual(findings[0]["id"], "mac.lsm")
        self.assertEqual(findings[0]["category"], "mac")

        sel_on = dict(sel, available=True, enforcing=True, mode="enforcing")
        aa_on = dict(aa, available=True, enabled=True, enforcing=5)
        with mock.patch.object(security, "_selinux_state", return_value=sel_on), \
                mock.patch.object(security, "_apparmor_state", return_value=(aa_on, [])):
            data, findings, _ = security._mac()
        self.assertTrue(data["active"])
        self.assertEqual(findings[0]["severity"], "ok")
        self.assertIn("SELinux is enforcing", findings[0]["detail"])


class CveTests(unittest.TestCase):
    FEED = {
        "available": True,
        "source": "cache",
        "fetched_at": "2026-12-22T20:00:00+00:00",
        "last_modified": None,
        "cache_age_s": 42,
        "issues": [
            _entry("AVG-100", ["foo"], "Fixed", severity="High", fixed="2.0", issues=["CVE-2026-0001"]),
            _entry("AVG-101", ["foo"], "Vulnerable", severity="Low", fixed=None, issues=["CVE-2026-0002"]),
            _entry("AVG-102", ["bar"], "Fixed", severity="Medium", fixed="2.0", issues=["CVE-2026-0003"]),
            _entry("AVG-103", ["baz"], "Fixed", severity="Unknown", fixed="2.0", issues=["CVE-2026-0004"]),
            _entry("AVG-104", ["not-installed"], "Fixed", severity="Critical", fixed="2.0", issues=["CVE-2026-0005"]),
            _entry("AVG-105", ["bar"], "Vulnerable", severity="Low", fixed=None, issues=["CVE-2026-0006"]),
        ],
    }

    def test_cve_match_severity_mapping_and_findings(self):
        warnings: list[str] = []
        cve, findings = security._cve_scan(
            warnings,
            feed=self.FEED,
            installed_map={"foo": "1.0", "bar": "1.0", "baz": "1.0"},
            vercmp_fn=_fake_vercmp,
        )
        self.assertEqual(warnings, [])
        self.assertTrue(cve["available"])
        self.assertFalse(cve["offline"])
        self.assertEqual(cve["feed"]["source"], "cache")
        self.assertEqual(cve["feed"]["cache_age_s"], 42)
        self.assertEqual(cve["feed"]["entries"], 6)
        self.assertTrue(cve["feed"]["cache_used"])
        self.assertFalse(cve["feed"]["stale"])
        self.assertEqual(cve["counts"]["checked"], 3)
        self.assertEqual(cve["counts"]["vulnerable"], 3)
        self.assertEqual(cve["counts"]["unfixed"], 2)
        self.assertEqual(cve["counts"]["vulnerable_issues"], 3)
        self.assertEqual(cve["counts"]["tracker_entries"], 6)
        self.assertIn("AUR/foreign packages are not covered", cve["note"])

        vuln = {p["package"]: p for p in cve["vulnerable"]}
        self.assertEqual(set(vuln), {"foo", "bar", "baz"})
        foo_issue = vuln["foo"]["issues"][0]
        self.assertEqual(foo_issue["id"], "AVG-100")
        self.assertEqual(foo_issue["cve"], ["CVE-2026-0001"])
        self.assertEqual(foo_issue["fixed"], "2.0")
        self.assertEqual(foo_issue["url"], "https://security.archlinux.org/AVG-100")
        self.assertEqual({p["package"] for p in cve["unfixed"]}, {"foo", "bar"})
        self.assertEqual(cve["unfixed_total"], 2)

        sev = {f["evidence"]["package"]: f["severity"] for f in findings}
        self.assertEqual(sev, {"foo": "crit", "bar": "warn", "baz": "info"})
        ids = {f["evidence"]["package"]: f["id"] for f in findings}
        self.assertEqual(set(ids.values()), {"cve.vulnerable_package"})
        foo_f = next(f for f in findings if f["evidence"]["package"] == "foo")
        self.assertEqual(foo_f["fix"], "sudo pacman -Syu foo")
        self.assertIn("AVG-100", foo_f["detail"])
        self.assertIn("CVE-2026-0001", foo_f["detail"])
        self.assertIn("https://security.archlinux.org/AVG-100", foo_f["detail"])
        self.assertEqual(len(foo_f["evidence"]["issues"]), 1)
        self.assertEqual(foo_f["evidence"]["issues"][0]["id"], "AVG-100")
        self.assertEqual(foo_f["evidence"]["issues"][0]["cve"], ["CVE-2026-0001"])
        self.assertEqual(foo_f["evidence"]["issues"][0]["url"], "https://security.archlinux.org/AVG-100")
        self.assertEqual(foo_f["evidence"]["issues"][0]["severity"], "High")

    def test_cve_offline_cache_miss_no_fabricated_data(self):
        warnings: list[str] = []
        offline_feed = {"available": False, "source": "unavailable", "issues": []}
        with mock.patch.object(security.pkg_audit, "_load_audit_feed",
                               return_value=offline_feed) as mocked:
            cve, findings = security._cve_scan(
                warnings, installed_map={"foo": "1.0"}, vercmp_fn=_fake_vercmp
            )
        self.assertFalse(cve["available"])
        self.assertTrue(cve["offline"])
        self.assertEqual(cve["vulnerable"], [])
        self.assertEqual(cve["unfixed"], [])
        self.assertEqual(cve["counts"]["vulnerable"], 0)
        self.assertEqual(findings, [])
        kwargs = mocked.call_args.kwargs
        self.assertIs(kwargs.get("allow_network"), False)
        self.assertEqual(mocked.call_args.args[0], False)  # no --refresh

        empty = security._cve_unavailable(warnings, "tracker cache unavailable; network fetch disabled")
        self.assertFalse(empty["available"])
        self.assertIn("tracker cache unavailable; network fetch disabled", warnings)

    def test_cve_survives_matcher_exception(self):
        warnings: list[str] = []
        with mock.patch.object(security.pkg_audit, "_match_tracker", side_effect=RuntimeError("boom")):
            cve, findings = security._cve_scan(
                warnings, feed=self.FEED, installed_map={"foo": "1.0"}, vercmp_fn=_fake_vercmp
            )
        self.assertTrue(cve["available"])
        self.assertEqual(cve["vulnerable"], [])
        self.assertEqual(findings, [])
        self.assertTrue(any("CVE tracker match failed" in w for w in warnings))


class CleanupRootPolicySecurityTests(unittest.TestCase):
    """Root cleanup stays manual; root CLI runners are fixed-argv."""

    def _result(self, rc=0, out="", err=""):
        return core.CmdResult(rc, out, err, 0, [])

    def test_cleanup_has_no_shell_true_and_no_sudo_in_argv(self):
        source = Path(cleanup.__file__).read_text()
        self.assertNotIn("shell=True", source)
        self.assertNotIn("shell = True", source)
        self.assertNotIn("os.system", source)
        for argv in (
            cleanup.PNPM_PRUNE_ARGV, cleanup.PACCACHE_ARGV,
            cleanup.JOURNAL_VACUUM_ARGV, cleanup.JOURNAL_USER_ROOT_ARGV,
            cleanup.PACMAN_ORPHANS_ARGV,
        ):
            self.assertNotIn("sudo", argv)
            self.assertNotIn("sh", argv)
            self.assertNotIn("bash", argv)
            self.assertNotIn("-c", argv)

    def test_non_root_root_items_never_spawn_anything(self):
        items = [cleanup._item(rid, 100, "") for rid in cleanup.ROOT_RUNNERS]
        plan = {"items": items, "total_safe_bytes": 0, "total_root_bytes": len(items) * 100}
        argv = ["--yes"] + [x for rid in sorted(cleanup.ROOT_RUNNERS) for x in ("--id", rid)]
        with mock.patch.object(cleanup, "_collect_plan", return_value=(plan, {}, [])), \
             mock.patch.object(cleanup, "_is_root", return_value=False), \
             mock.patch.object(cleanup.core, "run") as run:
            out = cleanup.cmd_cleanup_run(argv, {})
        run.assert_not_called()
        for row in out["data"]["results"]:
            self.assertEqual(row["status"], "refused")
            self.assertIn("requires root", row["error"])
            self.assertIn(row["command"], row["error"])

    def test_root_runners_are_allowlisted_fixed_argv_without_shell(self):
        items = [cleanup._item(rid, 100, "") for rid in cleanup.ROOT_RUNNERS]
        plan = {"items": items, "total_safe_bytes": 0, "total_root_bytes": len(items) * 100}
        ctx = {"orphans": ["orphan-pkg"]}
        calls = []
        def fake_run(argv, **kwargs):
            calls.append((list(argv), kwargs))
            return self._result(0, "ok\n")
        with mock.patch.object(cleanup, "_collect_plan", return_value=(plan, ctx, [])), \
             mock.patch.object(cleanup, "_is_root", return_value=True), \
             mock.patch.object(cleanup.core, "run", side_effect=fake_run), \
             mock.patch.object(cleanup.storage, "du_single", return_value=(100, True, "")), \
             mock.patch.object(cleanup.storage, "journal_usage", return_value=(100, None)):
            for rid in sorted(cleanup.ROOT_RUNNERS):
                cleanup.cmd_cleanup_run(["--yes", "--id", rid], {})
        self.assertEqual(len(calls), len(cleanup.ROOT_RUNNERS))
        allowed_bins = {"/usr/sbin/paccache", "/usr/sbin/pacman", "journalctl"}
        for argv, kwargs in calls:
            self.assertIsInstance(argv, list)
            self.assertIn(argv[0], allowed_bins)
            for bad in ("sudo", "sh", "bash", "-c", "&&", ";", "|"):
                self.assertNotIn(bad, argv)
            self.assertEqual(set(kwargs), {"timeout"})
            self.assertNotIn("shell", kwargs)
        by_bin = {argv[0]: argv for argv, _ in calls}
        self.assertEqual(by_bin["/usr/sbin/paccache"], ["/usr/sbin/paccache", "-rk2"])
        self.assertEqual(by_bin["/usr/sbin/pacman"],
                         ["/usr/sbin/pacman", "-Rns", "--noconfirm", "orphan-pkg"])
        self.assertEqual(by_bin["journalctl"], ["journalctl", "--vacuum-size=500M"])

    def test_suggestions_manual_root_commands_match_cleanup_allowlist(self):
        for suggestion in storage._journal_suggestions():
            if suggestion["executable"]:
                self.assertFalse(suggestion["requires_root"])
                continue
            self.assertTrue(suggestion["plan_only"])
            spec = cleanup.ALLOWLIST.get(suggestion["id"])
            if spec is not None:
                self.assertEqual(spec["command"], suggestion["command"])
                self.assertTrue(spec["requires_root"])


class RegistrationTests(unittest.TestCase):
    def test_security_command_registered(self):
        self.assertIn("security", core.COMMANDS)
        self.assertTrue(callable(core.COMMANDS["security"]["fn"]))


if __name__ == "__main__":
    unittest.main()