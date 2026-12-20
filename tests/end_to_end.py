"""Runs the real program on temporary trees with real permission bits.

Usage: python3 end_to_end.py PATH_TO_PERMISSION_AUDITOR
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

PROGRAM = ""
IS_ROOT = os.geteuid() == 0
UNUSED_ID = 3999999001


class EndToEnd(unittest.TestCase):
    def setUp(self):
        old_umask = os.umask(0o022)
        self.addCleanup(os.umask, old_umask)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = os.path.join(temp.name, "tree")
        os.mkdir(self.root, 0o755)

    def path(self, name):
        return os.path.join(self.root, name)

    def set_mode(self, path, mode):
        os.chmod(path, mode)
        # The system may silently drop special bits, which would void the test.
        self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), mode)

    def make_file(self, name, mode=0o644):
        with open(self.path(name), "w") as file:
            file.write("x")
        # On macOS a new file takes the directory's group, and setgid is only
        # allowed for a group the user belongs to.
        os.chown(self.path(name), -1, os.getegid())
        self.set_mode(self.path(name), mode)

    def make_dir(self, name, mode=0o755):
        os.mkdir(self.path(name))
        self.set_mode(self.path(name), mode)

    def run_program(self, *args):
        return subprocess.run([PROGRAM, *args], capture_output=True, timeout=60)

    def audit(self, *options, root=None, code):
        """Runs with --json, checks the exit code and returns the parsed report."""
        result = self.run_program("--json", *options, root or self.root)
        self.assertEqual(result.returncode, code, result)
        return json.loads(result.stdout.decode("utf-8"))

    def found(self, report):
        """The findings as (path relative to the root, rule) pairs."""
        return [(os.path.relpath(f["path"], self.root), f["rule"]) for f in report["findings"]]

    def test_clean_tree(self):
        self.make_file("a")
        self.make_dir("d")
        self.make_file("d/b", 0o755)
        report = self.audit(code=0)
        self.assertEqual(report["paths_checked"], 4)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["unreadable"], [])

    def test_modes_on_disk(self):
        self.make_file("group-exec", 0o775)
        self.make_file("id_rsa", 0o644)
        self.make_file("open", 0o666)
        self.make_file("setgid", 0o2755)
        self.make_file("setuid", 0o4755)
        report = self.audit(code=2)
        self.assertEqual(
            self.found(report),
            [
                ("group-exec", "group-writable-executable"),
                ("id_rsa", "sensitive-world-readable"),
                ("open", "world-writable-file"),
                ("setgid", "setgid-executable"),
                ("setuid", "setuid-executable"),
            ],
        )
        self.assertEqual(report["findings"][4]["mode"], "4755")

    def test_sticky_bit(self):
        self.make_dir("sticky", 0o1777)
        self.make_dir("unsafe", 0o777)
        self.assertEqual(self.found(self.audit(code=2)), [("unsafe", "world-writable-dir")])

    def test_root_itself_is_checked(self):
        self.set_mode(self.root, 0o777)
        self.assertEqual(self.found(self.audit(code=2)), [(".", "world-writable-dir")])

    def test_symlinks_are_not_followed_or_flagged(self):
        outside = self.root + "-outside"
        os.mkdir(outside)
        with open(os.path.join(outside, "open"), "w"):
            pass
        os.chmod(os.path.join(outside, "open"), 0o666)
        os.symlink(outside, self.path("to-dir"))
        os.symlink(os.path.join(outside, "open"), self.path("to-file"))
        os.symlink("missing", self.path("broken"))
        os.symlink(".", self.path("loop"))
        for name in os.listdir(self.root):
            if sys.platform == "darwin":  # Linux symlinks are always 0777
                os.chmod(self.path(name), 0o777, follow_symlinks=False)
            self.assertEqual(stat.S_IMODE(os.lstat(self.path(name)).st_mode), 0o777)
        self.assertEqual(self.audit(code=0)["paths_checked"], 5)

    def test_symlink_given_as_root_is_followed(self):
        self.make_file("open", 0o666)
        link = self.root + "-link"
        os.symlink(self.root, link)
        report = self.audit(root=link, code=2)
        self.assertEqual([f["path"] for f in report["findings"]], [link + "/open"])

    def test_single_file_and_trailing_slash(self):
        self.make_file("open", 0o666)
        self.assertEqual(self.audit(root=self.path("open"), code=2)["paths_checked"], 1)
        report = self.audit("--exclude", "/open", root=self.root + "/", code=0)
        self.assertEqual(report["paths_checked"], 1)

    @unittest.skipIf(IS_ROOT, "root can read every directory")
    def test_unreadable_directory_is_reported(self):
        self.make_dir("locked", 0o000)
        self.addCleanup(os.chmod, self.path("locked"), 0o700)
        report = self.audit(code=3)
        self.assertEqual(report["paths_checked"], 2)
        self.assertEqual(
            report["unreadable"], [{"path": self.path("locked"), "error": "Permission denied"}]
        )
        self.assertEqual(self.audit("--exclude", "locked", code=0)["unreadable"], [])
        self.make_file("open", 0o666)
        self.assertEqual(len(self.audit(code=2)["unreadable"]), 1)
        self.assertIn(b"Could not read: 1\n", self.run_program(self.root).stdout)

    @unittest.skipIf(IS_ROOT, "root can read every directory")
    def test_unreadable_path_is_escaped(self):
        self.make_dir("lock\ned", 0o000)
        self.addCleanup(os.chmod, self.path("lock\ned"), 0o700)
        result = self.run_program(self.root)
        self.assertEqual(result.returncode, 3)
        self.assertIn(b"/lock\\ned: Permission denied\n", result.stdout)
        self.assertEqual(result.stdout.count(b"\n"), 4)

    @unittest.skipIf(IS_ROOT, "root can read every directory")
    def test_unreadable_root_is_not_clean(self):
        self.set_mode(self.root, 0o000)
        self.addCleanup(os.chmod, self.root, 0o700)
        self.assertEqual(len(self.audit(code=3)["unreadable"]), 1)

    @unittest.skipIf(IS_ROOT, "root can search every directory")
    def test_directory_without_search_permission(self):
        self.make_dir("d")
        self.make_file("d/a")
        self.set_mode(self.path("d"), 0o444)
        self.addCleanup(os.chmod, self.path("d"), 0o700)
        report = self.audit(code=3)
        self.assertEqual([u["path"] for u in report["unreadable"]], [self.path("d/a")])

    @unittest.skipUnless(IS_ROOT, "only root can give a file to an unused ID")
    def test_unknown_owner_and_group(self):
        self.make_file("orphan")
        os.chown(self.path("orphan"), UNUSED_ID, UNUSED_ID)
        self.assertEqual(
            self.found(self.audit(code=2)),
            [("orphan", "unknown-owner"), ("orphan", "unknown-group")],
        )

    @unittest.skipUnless(IS_ROOT, "only root can give a link to an unused ID")
    def test_advice_for_links_does_not_touch_the_target(self):
        self.make_file("target")
        os.symlink("target", self.path("link"))
        os.lchown(self.path("link"), UNUSED_ID, UNUSED_ID)
        before = os.lstat(self.path("target"))
        report = self.audit(code=2)
        self.assertEqual(self.found(report), [("link", "unknown-owner"), ("link", "unknown-group")])
        for finding in report["findings"]:
            command, option = finding["fix"].split()[:2]
            subprocess.run([command, option, "0", self.path("link")], check=True)
        self.audit(code=0)
        # chown on the target would change its ctime even if the owner stayed the same.
        self.assertEqual(os.lstat(self.path("target")).st_ctime_ns, before.st_ctime_ns)

    def test_odd_file_names(self):
        names = ["new\nline", 'quo"te', "back\\slash", "esc\x1b[31m", "caf\xe9", " space ", "-dash"]
        for name in names:
            self.make_file(name, 0o666)
        report = self.audit(code=2)
        # macOS may store accents in another Unicode form, so compare with listdir.
        self.assertEqual(
            sorted(os.path.basename(f["path"]) for f in report["findings"]),
            sorted(os.listdir(self.root)),
        )
        self.assertEqual(len(report["findings"]), len(names))

        text = self.run_program(self.root).stdout
        # Three lines per finding and three for the totals: no name added a line.
        self.assertEqual(text.count(b"\n"), 3 * len(names) + 3)
        self.assertIn(b"/new\\nline\n", text)
        self.assertNotIn(b"\x1b", text)

    def test_name_that_is_not_utf8(self):
        path = os.fsencode(self.root) + b"/bad\xff"
        try:
            with open(path, "w"):
                pass
        except OSError:
            self.skipTest("this filesystem only accepts UTF-8 names")
        os.chmod(path, 0o666)
        finding = self.audit(code=2)["findings"][0]
        self.assertTrue(finding["path"].endswith("/bad\N{REPLACEMENT CHARACTER}"))
        self.assertEqual(bytes.fromhex(finding["path_hex"]), path)
        report = self.audit(root=path, code=2)
        self.assertEqual(bytes.fromhex(report["root_hex"]), path)

    def test_path_longer_than_the_system_limit(self):
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.root)
        for _ in range(25):  # 25 * 200 is over the limit on Linux (4096) and macOS (1024)
            os.mkdir("d" * 200)
            os.chdir("d" * 200)
        report = self.audit(code=3)
        self.assertEqual(len(report["unreadable"]), 1)
        self.assertIn("name too long", report["unreadable"][0]["error"])

    def test_min_severity(self):
        self.make_file("high", 0o666)
        self.make_file("low", 0o2755)
        self.make_file("medium", 0o775)
        for level, expected in (
            ("low", ["high", "low", "medium"]),
            ("medium", ["high", "medium"]),
            ("high", ["high"]),
        ):
            report = self.audit("--min-severity", level, code=2)
            self.assertEqual([name for name, _ in self.found(report)], expected)
        self.audit("--min-severity=high", "--exclude", "high", code=0)

    def test_exclude_skips_the_whole_subtree(self):
        self.make_dir("a")
        self.make_dir("a/cache")
        self.make_file("a/cache/open", 0o666)
        self.make_file("open", 0o666)
        report = self.audit("--exclude", "cache", code=2)
        self.assertEqual(self.found(report), [("open", "world-writable-file")])
        report = self.audit("--exclude", "a/cache", "--exclude", "/open", code=0)
        self.assertEqual(report["paths_checked"], 2)

    def test_exclude_pattern_forms(self):
        self.make_dir("a")
        self.make_file("a/open", 0o666)
        self.make_file("open", 0o666)
        nested = [("a/open", "world-writable-file")]
        both = nested + [("open", "world-writable-file")]
        for pattern in ("/open", "./open", "//open", ".//open/"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self.found(self.audit("--exclude", pattern, code=2)), nested)
        # A slash at the end does not tie the pattern to the root.
        self.audit("--exclude", "open/", code=0)
        # An absolute path is relative to the scanned path, so this matches nothing.
        self.assertEqual(self.found(self.audit("--exclude", self.path("open"), code=2)), both)
        # The scanned path itself is never excluded, even by its own name.
        name = os.path.basename(self.root)
        self.assertEqual(self.audit("--exclude", name, code=2)["paths_checked"], 4)

    @unittest.skipUnless(sys.platform == "linux", "no safe directory with a mount inside it")
    def test_one_file_system(self):
        # Creating a mount needs root. On Linux, /dev holds only device nodes and
        # has small virtual filesystems such as /dev/pts mounted inside it. On
        # other systems only the unit test covers the device comparison.
        root = "/dev"
        device = os.lstat(root).st_dev
        expected, other_mounts, pending = 0, 0, [root]
        while pending:
            path = pending.pop()
            status = os.lstat(path)
            if status.st_dev != device:
                other_mounts += 1
                continue
            expected += 1
            if stat.S_ISDIR(status.st_mode) and os.access(path, os.R_OK | os.X_OK):
                pending += [os.path.join(path, name) for name in os.listdir(path)]
        if other_mounts == 0:
            self.skipTest("no mounts inside " + root)
        result = self.run_program("--json", "--one-file-system", root)
        self.assertEqual(json.loads(result.stdout)["paths_checked"], expected)

    def test_nothing_is_modified(self):
        self.make_dir("d", 0o777)
        self.make_file("d/open", 0o666)
        self.make_file("setuid", 0o4755)
        paths = [self.root, self.path("d"), self.path("d/open"), self.path("setuid")]

        def snapshot():
            # ctime changes on any chmod, chown or write.
            return [(s.st_mode, s.st_uid, s.st_gid, s.st_ctime_ns) for s in map(os.lstat, paths)]

        before = snapshot()
        self.audit(code=2)
        self.assertEqual(snapshot(), before)

    def test_usage_errors(self):
        for args in (
            [],
            [self.root, self.root],
            [""],
            ["--nonsense", self.root],
            ["--min-severity", "urgent", self.root],
            ["--exclude", "", self.root],
            ["--exclude", "/", self.root],
            ["--exclude", "./", self.root],
            ["--exclude", "../x", self.root],
            [self.path("missing")],
        ):
            with self.subTest(args=args):
                result = self.run_program(*args)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")
                self.assertNotEqual(result.stderr, b"")

    def test_help(self):
        result = self.run_program("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"Exit codes", result.stdout)

    def test_failed_write_is_an_error(self):
        # The shell starts the program with stdout closed.
        for argument in (self.root, "--help"):
            with self.subTest(argument=argument):
                command = ["sh", "-c", 'exec "$0" "$1" >&-', PROGRAM, argument]
                result = subprocess.run(command, capture_output=True, timeout=60)
                self.assertEqual(result.returncode, 1, result)
                self.assertIn(b"could not write the output", result.stderr)


if __name__ == "__main__":
    PROGRAM = os.path.abspath(sys.argv.pop(1))
    unittest.main()
