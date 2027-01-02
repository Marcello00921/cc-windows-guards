# -*- coding: utf-8 -*-
"""Tests for blast_radius, kill_by_name and guard. Run: python -m unittest

Every check runs against a fake home / project / temp tree, never the real ones.
"""
import base64
import inspect
import itertools
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import blast_radius as br  # noqa: E402
import kill_by_name as kbn  # noqa: E402

WIN = os.name == "nt"


def n(p):
    return str(p).replace("\\", "/")


class Sandbox:
    def __init__(self):
        self.base = pathlib.Path(tempfile.mkdtemp(prefix="cc_guards_"))
        self.home = self.base / "home"
        self.proj = self.home / "proj"
        self.other = self.home / "other"
        self.tmp = self.base / "tmp"
        for d in (self.home / "Desktop", self.proj / ".git", self.proj / "src", self.proj / "keep",
                  self.proj / ".claude" / "worktrees" / "x", self.other / "sub", self.tmp / "big", self.tmp / "small"):
            d.mkdir(parents=True, exist_ok=True)
        (self.proj / ".claude" / "worktrees" / "x" / ".git").write_text("gitdir: elsewhere")
        for k in range(250):
            (self.tmp / "big" / ("f%03d.tmp" % k)).touch()
        for k in range(5):
            (self.tmp / "small" / ("f%d.tmp" % k)).touch()
        self.env = {"USERPROFILE": n(self.home), "HOME": n(self.home), "TEMP": n(self.tmp), "TMP": n(self.tmp),
                    "CLAUDE_PROJECT_DIR": n(self.proj)}

    def close(self):
        shutil.rmtree(self.base, ignore_errors=True)


class BlastRadiusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sb = Sandbox()

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def ev(self, cmd, tool="Bash", cwd=None, **extra_env):
        env = dict(self.sb.env, **extra_env)
        return br.evaluate(cmd, tool, n(cwd or self.sb.proj), env)

    def assertDenied(self, kind, cmd, tool="Bash", cwd=None, **extra_env):
        r = self.ev(cmd, tool, cwd, **extra_env)
        self.assertTrue(r and r["deny"], "should deny: %s -> %r" % (cmd, r))
        self.assertEqual(r["kind"], kind, "%s -> %s" % (cmd, r["text"][:200]))

    def assertAllowed(self, cmd, tool="Bash", cwd=None, **extra_env):
        r = self.ev(cmd, tool, cwd, **extra_env)
        self.assertTrue(r is None or not r["deny"], "should allow: %s -> %s" % (cmd, r and r["text"][:300]))
        return r

    # ── 0.4.1: characters PowerShell reads as quotes, dashes and spaces; every way to start PowerShell ──
    def test_powershell_unicode_punctuation(self):
        out = n(self.sb.other)
        for c in ["Remove-Item \u2013Recurse \u2013Force %s", "Remove-Item %s \u2014r", "ri \u2015Recurse %s",
                  "Remove-Item\u00a0-Recurse\u00a0%s", "Remove-Item\u3000-Recurse\u2009%s", "Remove-Item\x0b-Recurse\x0c%s",
                  "Remove-Item -Recurse \u201c%s\u201d", "Remove-Item -Recurse \u2018%s\u2019",
                  "Write-Host \u201cit's\u201d; Remove-Item \u2013Recurse %s", "# don\u2019t\nRemove-Item \u2013Recurse %s",
                  "[IO.Directory]::Delete(\u201c%s\u201d, $true)", "gci %s \u2013Recurse | Remove-Item \u2013Recurse"]:
            self.assertDenied("zone", c % out, "PowerShell")
        self.assertDenied("empty", "Remove-Item \u2013Recurse \u201c$env:NOPE_X\\\u201d", "PowerShell")
        for c in ["Remove-Item \u2013Recurse \u201c.\\src \u2013 old\u201d", "Remove-Item -Recurse '.\\a\u201db'",
                  'Remove-Item -Recurse ".\\a\u2019b"', "Remove-Item -Recurse .\\a\u2013b",
                  "Write-Output \u201cRemove-Item -Recurse %s\u201d" % out]:
            self.assertAllowed(c, "PowerShell")
        self.assertEqual(br.plain_powershell("x \u2013a .\\a\u2013b \u201c\u2013\u00a0'\u201d `\u201c"),
                         "x -a .\\a\u2013b \"\u2013\u00a0'\" `\u201c")

    def test_every_way_to_start_powershell(self):
        out = "Remove-Item -Recurse %s" % n(self.sb.other)
        b64 = base64.b64encode(out.encode("utf-16-le")).decode()
        for tool in ("Bash", "PowerShell"):
            for c in ['powershell "%s"' % out, "powershell -NoProfile %s" % out, 'powershell -com "%s"' % out,
                      'powershell -nop -ep bypass -w hidden "%s"' % out, 'powershell /c "%s"' % out,
                      'powershell \u2013Command "%s"' % out, "powershell -e " + b64, "pwsh -ec " + b64,
                      "powershell -encod " + b64, "powershell \u2013enc " + b64]:
                self.assertDenied("zone", c, tool)
            for c in ["powershell ./rm.ps1 -Recurse", "powershell -File rm.ps1", "pwsh rm.ps1", "powershell -enc",
                      "powershell -", 'powershell "Remove-Item -Recurse ./src"', "grep -e rm x"]:
                self.assertAllowed(c, tool)
            for c in ['powershell -of Text -Command "%s"', 'powershell -if Text -c "%s"', 'pwsh $OPTS -Command "%s"',
                      'pwsh -cwa "%s"', 'pwsh -Unknown x -Command "%s"', '%s -e x']:
                self.assertDenied("zone", c % (out if "%s -e" not in c else "powershell " + out), tool)
        self.assertDenied("zone", "powershell -NoProfile \\\n  -EncodedCommand \\\n  " + b64)
        self.assertDenied("zone", "powershell -NoProfile `\n  -e " + b64, "PowerShell")

    def test_powershell_comments_and_here_strings(self):
        out = n(self.sb.other)
        for c in ["<# note #> Remove-Item \u2013Recurse %s", "<# it's #>\nRemove-Item \u2013Recurse %s",
                  "$x = @'\nit's\n'@\nRemove-Item -Recurse %s", "$x = @\"\nsay \"hi\n\"@\nRemove-Item \u2013Recurse %s",
                  "$x = @'\n'@; Remove-Item -Recurse %s", "powershell -Command @'\nRemove-Item -Recurse '%s'\n'@"]:
            self.assertDenied("zone", c % out, "PowerShell")
        for c in ["#\nRemove-Item \u2013Recurse %s", "Write-Output @\"\n```\n\"@; Remove-Item -Recurse %s; echo \"x\"",
                  "powershell -Command @\"\nRemove-Item -Recurse \"%s\"\n\"@"]:
            self.assertDenied("zone", c % out, "PowerShell")
        self.assertDenied("zone", "powershell -Command @\"\nRemove-Item -Recurse \"$HOME\"\n\"@", "PowerShell")
        self.assertDenied("unresolved", "powershell -Command @\"\nRemove-Item -Recurse \"$NOPE_X\"\n\"@", "PowerShell")
        self.assertAllowed("$x = @'\nRemove-Item -Recurse %s\nit's\n'@\nWrite-Output $x" % out, "PowerShell")

    # ── the #97660 shape: empty or undefined variable ──
    def test_empty_variable_is_denied(self):
        sb = self.sb
        self.assertDenied("empty", 'rm -rf "$EMPTY_X/"')
        self.assertDenied("empty", 'rm -rf "${EMPTY_X}x"', cwd=sb.tmp)          # would land in an allowed zone
        self.assertDenied("empty", 'Remove-Item -Recurse -Force "$env:EMPTY_X\\"', "PowerShell")
        self.assertDenied("empty", 'bash -c \'rm -rf "$EMPTY_X/"\'', "PowerShell")
        self.assertDenied("empty", 'rm -f "$EMPTY_X"/*')                          # not recursive: still denied
        self.assertDenied("empty", "python -c \"import shutil,sys; shutil.rmtree(sys.argv[1])\" \"$EMPTY_X\"")

    # ── shapes from public incident reports (anthropics/claude-code#93099, #82165, #115947, #118294) ──
    def test_fake_home_that_does_not_stick(self):
        sb = self.sb
        t = n(sb.tmp / "small")
        for cmd in ('(HOME=%s; echo ok); rm -rf "$HOME"', 'HOME=%s ./setup.sh; rm -rf "$HOME"',
                    'false && HOME=%s; rm -rf "$HOME"', 'test -d /nope || HOME=%s; rm -rf "$HOME"',
                    'HOME=%s | cat; rm -rf "$HOME"', "bash -c 'HOME=%s'; rm -rf \"$HOME\""):
            self.assertDenied("zone", cmd % t)
        self.assertAllowed('HOME=%s; rm -rf "$HOME"' % t)
        self.assertAllowed('export HOME=%s && rm -rf "$HOME"' % t)
        self.assertAllowed('cd %s && S=%s; rm -rf "$S"' % (n(sb.tmp), t))

    def test_pwd_follows_cd(self):
        """The hook inherits PWD from the folder it starts in; in the command, every cd rewrites it."""
        o, pwd = n(self.sb.other), {"PWD": n(self.sb.proj), "OLDPWD": n(self.sb.proj)}
        for cmd in ('cd %s && rm -rf "$PWD/x"', 'cd %s && rm -rf "${PWD}/x"', 'cd %s; rm -rf "$PWD"', 'cd %s && rm -rf "$PWD"/*'):
            self.assertDenied("zone", cmd % o, **pwd)
        self.assertDenied("unresolved", 'cd %s; cd %s; rm -rf "$OLDPWD/x"' % (o, n(self.sb.proj)), **pwd)
        self.assertDenied("unresolved", 'cd "$(cat where)" && rm -rf "$PWD/build"', **pwd)
        self.assertAllowed('rm -rf "$PWD/build"', **pwd)
        self.assertAllowed('cd %s && rm -rf "$PWD/build"' % n(self.sb.proj), **pwd)

    def test_detached_and_wrapped_deletes(self):
        o = n(self.sb.other)
        for cmd in ("setsid rm -rf %s &", 'setsid nohup bash -c "rm -rf %s" &', "timeout -k 5 60 bash -c 'rm -rf %s'",
                    "sudo -u bob rm -rf %s", "nice -n 10 rm -rf %s"):
            self.assertDenied("zone", cmd % o)
        self.assertDenied("zone", "Start-Process bash -ArgumentList '-c','rm -rf %s'" % o, "PowerShell")
        self.assertDenied("zone", "Start-Process cmd -ArgumentList '/c rd /s /q %s'" % o.replace("/", "\\"),
                          "PowerShell")
        self.assertAllowed("nohup rm -rf %s &" % n(self.sb.tmp / "small"))

    def test_recursive_delete_over_ssh(self):
        self.assertDenied("remote", 'ssh user@pc "rd /s /q D:/data/old"')
        self.assertDenied("remote", "ssh -p 22 user@pc 'rm -rf ~/data'", "PowerShell")
        self.assertAllowed('ssh user@pc "ls -la && df -h"')
        self.assertAllowed("BLAST_OK=1 ssh user@pc 'rm -rf build'")

    def test_link_that_leaves_the_project(self):
        sb = self.sb
        link = sb.proj / "src" / "link"
        if WIN:
            import _winapi
            _winapi.CreateJunction(str(sb.other), str(link))
        else:
            os.symlink(str(sb.other), str(link))
        try:
            self.assertDenied("zone", "rm -rf src/link/")
            self.assertDenied("zone", "rm -rf src/link/*")
            self.assertDenied("zone", "rm -rf src/link/sub")
            self.assertAllowed("rm -rf src/link")          # removes only the link
            self.assertAllowed("rm -rf src")               # rm does not follow links it finds inside
        finally:
            os.rmdir(link) if WIN else os.unlink(link)

    # ── 0.4.0: how the command line is read ──
    def test_line_reading_shapes_are_denied(self):
        o = n(self.sb.other)
        w = o.replace("/", "\\")
        for kind, cmd, tool in (
                ("zone", 'rm -rf \\\n  "$HOME"', "Bash"),
                ("empty", 'rm -rf "${EMPTY_X%/}/"', "Bash"),
                ("empty", 'rm -rf "${EMPTY_X:0:3}/"', "Bash"),
                ("zone", "find ~ \\( -name '*.log' -o -name '*.tmp' \\) -delete", "Bash"),
                ("zone", "find ~ -exec grep -q x {} \\; -delete", "Bash"),
                ("empty", '# don\'t keep the old build\nrm -rf "$EMPTY_X/"', "Bash"),
                ("zone", 'cmd /c "rd /s/q %s"' % w, "Bash"),
                ("zone", "try { Remove-Item -Recurse -Force %s } catch {}" % w, "PowerShell"),
                ("zone", "Get-ChildItem %s | ForEach-Object { Remove-Item $_.FullName -Recurse -Force }" % w,
                 "PowerShell"),
                ("zone", "$t = Join-Path $HOME 'Documents'; Remove-Item -Recurse -Force $t", "PowerShell")):
            with self.subTest(cmd):
                self.assertDenied(kind, cmd, tool)

    def test_line_reading_keeps_ordinary_cleanup(self):
        """The same shapes on targets that may go. All but `$env:TEMP + ...` passed before 0.4.0 too."""
        src = self.sb.proj / "src"
        for k in range(250):
            (src / ("m%03d.py" % k)).touch()
        try:
            for cmd in ("rm -rf \\\n  build \\\n  dist",
                        'OUT=build/; rm -rf "${OUT%/}/cache"',
                        'F=pkg.tar.gz; rm -rf "${F%%.*}" "${F:0:3}" "${F/.tar.gz/}"',
                        'rm -rf "${OUT:-${ALT:-build}}"',
                        'dirs=(build dist); rm -rf "${dirs[@]}"',
                        'dirs=(\n  build\n  dist\n) && rm -rf "${dirs[@]}"',
                        "find . \\( -name '*.pyc' -o -name '*.pyo' \\) -delete",
                        "find . -type f \\( -name '*.log' -o -name '*.tmp' \\) -exec rm -f {} \\;",
                        "find src -name '*.bak' -exec grep -q x {} \\; -delete",
                        "# don't keep the old build\nrm -rf build",
                        "rm -rf build  # it's only the output",
                        "rm -rf build#1 'a;b' a\\ \\(copy\\)",
                        'cmd /c "rd /s/q build"',
                        "echo 'rm -rf ~; done'",
                        'git commit -m "docs (rm -rf /; find ~ -delete)"'):
                with self.subTest(cmd):
                    self.assertAllowed(cmd)
            for cmd in ("try { Remove-Item -Recurse -Force .\\build -ErrorAction Stop } catch { Write-Host $_ }",
                        "if (Test-Path build) { Remove-Item -Recurse -Force build }",
                        "Get-ChildItem .\\build | ForEach-Object { Remove-Item $_.FullName -Recurse -Force }",
                        "Get-ChildItem . -Recurse -Directory -Filter bin | ForEach-Object "
                        "{ Remove-Item $_.FullName -Recurse -Force }",
                        "gci . -Include bin, obj -Recurse | % { Remove-Item $_.FullName -Recurse -Force }",
                        "gci . -Recurse | Where-Object { $_.Name -eq 'obj' } | % { Remove-Item $_.FullName -Recurse }",
                        "'bin', 'obj' | ForEach-Object { Remove-Item -Recurse -Force \"src/$_\" }",
                        "$t = Join-Path $PWD 'build'; Remove-Item -Recurse -Force $t",
                        "$t = $env:TEMP + '\\small'; Remove-Item -Recurse -Force $t",
                        "Remove-Item -Recurse -Force `\n  build",
                        "<# don't #> Remove-Item -Recurse -Force build  # it's the output"):
                with self.subTest(cmd):
                    self.assertAllowed(cmd, "PowerShell")
        finally:
            for k in range(250):
                (src / ("m%03d.py" % k)).unlink()

    # ── forbidden zones ──
    def test_roots_home_desktop_project_git(self):
        sb = self.sb
        for cmd in ("rm -rf \\", "rm -rf /", "rm -rf ~", "rm -rf " + n(sb.home), "rm -rf " + n(sb.base),
                    "rm -rf ~/Desktop", "rm -rf ~/Desktop/anything", "rm -rf " + n(sb.proj), "rm -rf .",
                    "rm -rf " + n(sb.other), "rm -rf .git", "rm -rf src/../.git", "rm -rf *",
                    "cd ~ && rm -rf Desktop", "rm -f ~/*", "rm -f ~/Desktop/*.txt", "rm -f .git/*.lock",
                    "git clean -fdx", "find ~ -name '*.pyc' -delete", "find ~ -mtime +14 -delete",
                    "rm -rf .claude/worktrees/x", "rm -rf " + n(sb.tmp),
                    "python -c \"import shutil; shutil.rmtree('%s')\"" % n(sb.home),
                    "python -c \"import shutil,sys; shutil.rmtree(sys.argv[1])\" " + n(sb.other)):
            self.assertDenied("zone", cmd)
        self.assertDenied("zone", "git -C %s clean -fd" % n(sb.proj), cwd=sb.tmp)
        self.assertDenied("zone", "Remove-Item -Recurse -Force \\", "PowerShell")
        self.assertDenied("zone", "Get-ChildItem %s -Recurse | Remove-Item -Force" % n(sb.home), "PowerShell")

    @unittest.skipIf(WIN, "POSIX /tmp")
    def test_posix_temp_is_the_configured_one(self):
        # On POSIX the allowed temp folder is TEMP/TMP/TMPDIR when set (here: the sandbox).
        # A bare /tmp is not silently added on top of it, so nothing under /tmp can
        # outrank the project, home and BLAST_RADIUS_ONLY rules.
        t = n(self.sb.tmp)
        self.assertAllowed("rm -rf %s/missing_build_x" % t)
        self.assertDenied("zone", "rm -rf %s" % t)
        self.assertDenied("zone", "rm -rf /tmp")

    @unittest.skipUnless(WIN, "Windows paths")
    def test_windows_spellings(self):
        sb = self.sb
        hw, pw = str(sb.home), str(sb.proj)
        self.assertDenied("zone", "rm -rf /c/")
        self.assertDenied("zone", "rm -rf 'C:\\'")
        self.assertDenied("zone", "Remove-Item C:\\ -Recurse -Force", "PowerShell")
        self.assertDenied("zone", 'cmd //c "rd /s /q %s"' % hw)
        self.assertDenied("zone", "cmd /c rd /s /q %s" % pw, "PowerShell")
        self.assertDenied("zone", "cmd /c del /s /q %s\\*.tmp" % hw, "PowerShell")
        self.assertDenied("zone", "for w in a b; do cmd //c \"rmdir /s /q %s\\\\$w\"; done" % hw.replace("\\", "\\\\"))

    @unittest.skipUnless(WIN, "8.3 short names exist only on Windows")
    def test_short_8dot3_name_hits_the_same_rule(self):
        import ctypes
        long_dir = self.sb.base / "a folder with a long name"
        long_dir.mkdir(exist_ok=True)
        buf = ctypes.create_unicode_buffer(1024)
        ctypes.windll.kernel32.GetShortPathNameW(str(long_dir), buf, 1024)
        short = buf.value
        if not short or "~" not in short:
            self.skipTest("8.3 name generation is off on this volume")
        env = dict(self.sb.env, USERPROFILE=n(long_dir), HOME=n(long_dir))
        r = br.evaluate("rm -rf " + n(short), "Bash", n(self.sb.proj), env)
        self.assertTrue(r and r["deny"] and "HOME" in r["text"], r)

    @unittest.skipUnless(WIN, "Windows short names")
    def test_short_name_does_not_follow_a_link(self):
        import _winapi
        import ctypes
        long_dir = self.sb.base / "another folder with a long name"
        long_dir.mkdir(exist_ok=True)
        buf = ctypes.create_unicode_buffer(1024)
        ctypes.windll.kernel32.GetShortPathNameW(str(long_dir), buf, 1024)
        if "~" not in buf.value:
            self.skipTest("8.3 name generation is off on this volume")
        link = long_dir / "link"
        _winapi.CreateJunction(str(self.sb.other), str(link))
        try:
            real = os.path.realpath(long_dir).replace("\\", "/").lower()
            self.assertEqual(br._long(n(buf.value) + "/link").lower(), real + "/link")
            self.assertEqual(br._long(n(buf.value) + "/not/there").lower(), real + "/not/there")
        finally:
            os.rmdir(link)

    def test_unresolvable_target(self):
        self.assertDenied("unresolved", "S=$(ls -td x* | head -1); rm -rf $S/sub")
        self.assertDenied("unresolved", "ls | xargs rm -rf")
        self.assertDenied("unresolved", "rm -rf $(cat list.txt)")

    def test_size_cap(self):
        t = n(self.sb.tmp)
        self.assertDenied("size", "rm -rf %s/big" % t)
        self.assertDenied("size", "rm -rf %s/big/*" % t)
        self.assertDenied("size", "find %s -name '*.tmp' -delete" % t)
        self.assertDenied("size", "find %s -maxdepth 1 -name big -exec rm -rf {} +" % t)
        self.assertAllowed("BLAST_OK=1 rm -rf %s/big" % t)
        self.assertAllowed("rm -rf %s/big" % t, BLAST_RADIUS_MAX_FILES="1000")

    # ── 0.4.2: running out of time denies; Claude Code lets the command run when a hook times out ──
    def many_folders(self):
        top = self.sb.tmp / "hollow"
        for k in range(120):
            (top / ("d%03d" % k)).mkdir(parents=True, exist_ok=True)
        return n(top)

    def test_slow_wildcard_is_denied(self):
        t, release, real = self.many_folders(), threading.Event(), br.glob.glob

        def slow(pattern, **options):
            release.wait(20)
            return real(pattern, **options)
        try:
            for cmd in ("rm -rf %s/**/*.zzz; rm -rf ~" % t, "rm -rf %s/**/*.zzz" % t,
                        "BLAST_OK=1 rm -rf %s/**/*.zzz" % t):
                with mock.patch.object(br.glob, "glob", slow), mock.patch.object(br, "TIME_BUDGET_S", 0.2):
                    start = time.time()
                    self.assertDenied("time", cmd)
                    self.assertLess(time.time() - start, 5)
            # a loop over a slow wildcard: the variable has no known value, so the delete is denied
            with mock.patch.object(br.glob, "glob", slow), mock.patch.object(br, "TIME_BUDGET_S", 0.2):
                self.assertDenied("unresolved", "for d in %s/*; do rm -rf \"$d\"; done" % t)
        finally:
            release.set()

    def test_slow_count_is_denied_even_when_nothing_matches(self):
        t = self.many_folders()
        commands = ("find %s -name '*.zz9' -delete" % t, "rm -rf %s" % t,
                    "find %s \\( -name '*.zz9' -o -name '*.zz8' \\) -delete" % t)
        for cmd in commands:
            self.assertAllowed(cmd)
        for cmd in commands:
            ticks = itertools.count()
            with mock.patch.object(br, "_now", lambda: next(ticks) * 0.1):
                self.assertDenied("time", cmd)
            self.assertLess(next(ticks) * 0.1, 7, cmd)
            ticks = itertools.count()
            with mock.patch.object(br, "_now", lambda: next(ticks) * 0.1):
                self.assertAllowed("BLAST_OK=1 " + cmd)

    def test_every_step_shares_one_deadline(self):
        ctx = br.Ctx(n(self.sb.proj), self.sb.env, "bash")
        with mock.patch.object(br, "_now", lambda: 100.0):
            self.assertEqual(br._deadline(ctx), 100.0 + br.TIME_BUDGET_S)
        with mock.patch.object(br, "_now", lambda: 1000.0):
            self.assertEqual(br._deadline(ctx), 100.0 + br.TIME_BUDGET_S + br.TIME_SLACK_S)

    def test_cap_above_the_count_ceiling(self):
        with mock.patch.object(br, "COUNT_CEILING", 10):
            self.assertAllowed("rm -rf %s/big" % n(self.sb.tmp), BLAST_RADIUS_MAX_FILES="1000")

    def test_negative_control_clock_only_when_a_file_matches(self):
        # 0.4.1 looked at the clock only in _Count.file
        ticks = itertools.count()
        with mock.patch.object(br, "_now", lambda: next(ticks) * 0.1), \
                mock.patch.object(br._Count, "step", lambda self: None):
            self.assertAllowed("find %s -name '*.zz9' -delete" % self.many_folders())

    # ── allowed ──
    def test_allowed_zone(self):
        sb, t = self.sb, n(self.sb.tmp)
        # Git Bash on Windows maps /tmp to %TEMP%; on POSIX the temp folder is TEMP/TMP/TMPDIR itself.
        tmp_x = "/tmp/missing_x" if WIN else t + "/missing_x"
        for cmd in ("rm -rf missing_build_dir", 'D=src; rm -rf "$D"', 'rm -rf "${EMPTY_X:-src}"',
                    "rm -rf " + tmp_x, "rm -rf .claude/worktrees/x/node_modules",
                    "find %s -name '*.tmp' -path '*small*' -delete" % t,
                    "python -c \"import shutil; shutil.rmtree('src', ignore_errors=True)\"",
                    'D=src && rm -f "$D"/~\\$*.doc', "for d in %s_*; do rm -rf \"$d\"; done" % tmp_x,
                    "T=$(mktemp -d); rm -rf $T/sub", "python - <<'PY'\nimport shutil\nshutil.rmtree(base)\nPY",
                    "rm -f src/*.pyc", "rm -rf src/__pycache__"):
            self.assertAllowed(cmd)
        self.assertAllowed('for d in a b; do rm -rf "$d"; done', cwd=sb.tmp)
        self.assertAllowed("Remove-Item -Recurse -Force $env:TEMP\\missing_x", "PowerShell")
        r = self.assertAllowed("rm -rf %s/small" % t)
        self.assertEqual(r["n"], 5)

    def test_settings_only_allow_protect(self):
        sb = self.sb
        self.assertDenied("zone", "rm -rf src", BLAST_RADIUS_ONLY="out")
        self.assertDenied("zone", "rm -rf out", BLAST_RADIUS_ONLY="out")
        self.assertAllowed("rm -rf out/x", BLAST_RADIUS_ONLY="out")
        self.assertDenied("zone", "rm -rf keep", BLAST_RADIUS_PROTECT=n(sb.proj / "keep"))
        self.assertAllowed("rm -rf %s/sub" % n(sb.other), BLAST_RADIUS_ALLOW=n(sb.other))

    def test_everyday_commands_stay_silent(self):
        common = ["git status --short | head", "git rm -r -q --cached build/", 'grep -rn "rm -rf" . | head',
                  'echo "never rm -rf /"', "rm -f data/x.json", "rm a.txt b.txt", 'rmdir "$B/empty"',
                  "find . -name '*.py' | head", "git clean -n -d", "git clean -nfdx", "del file.txt",
                  "ls -t notes/*.md | head -1", "git log --oneline -5", "git diff --stat | tail -3",
                  "git add a.py && git commit -m x -- a.py", "python -c \"print('rmtree')\"",
                  "find src -type f -mtime +7 | wc -l", "git worktree list", "rm -f /tmp/x.log",
                  "echo rd /s /q C:\\", "git branch --show-current", "npm run build", "gh pr list",
                  "git show HEAD --stat | head", "python -m unittest -v", "make clean"]
        ps = ["Remove-Item src\\x.txt", "Remove-Item -Recurse -WhatIf C:\\", "Get-ChildItem src -Recurse | Measure-Object",
              "Remove-Item $env:TEMP\\x.txt -Force", "Write-Output 'Remove-Item -Recurse'", "Test-Path src\\x"]
        for c in common:
            self.assertIsNone(self.ev(c), c)
        for c in ps:
            self.assertIsNone(self.ev(c, "PowerShell"), c)

    # ── negative controls: break the guard, the suite must notice ──
    # ── the PowerShell tool handing a delete to bash, wsl or .NET ──
    def test_powershell_tool_nested_and_dotnet(self):
        sb = self.sb
        o, ow = n(sb.other), n(sb.other).replace("/", "\\")
        msys = ("/" + o[0].lower() + o[2:]) if o[1:2] == ":" else o
        for c in ['bash -lc "rm -rf %s"' % msys, "bash -lc 'rm -rf %s'" % o, 'bash.exe -lc "rm -rf %s/sub"' % o,
                  '& "C:\\Program Files\\Git\\bin\\bash.exe" -lc "rm -rf %s"' % o,
                  "& 'C:\\Program Files\\Git\\usr\\bin\\bash.exe' -l -c 'rm -rf %s'" % o,
                  'bash --login -c "rm -rf %s"' % o, 'sh -ec "rm -rf %s"' % o,
                  'bash -lc "cd /tmp && rm -rf %s"' % o, "wsl rm -rf %s" % msys, "wsl -d Ubuntu -- rm -rf %s" % msys,
                  "Remove-Item -Recurse -Force %s" % ow, 'Remove-Item -LiteralPath "%s" -Recurse -Force' % ow,
                  "ri -r -fo %s" % ow, "gci %s -Directory | ri -Recurse -Force" % ow,
                  '[System.IO.Directory]::Delete("%s", $true)' % ow, "[IO.Directory]::Delete('%s', $true)" % ow]:
            self.assertDenied("zone", c, "PowerShell")
        self.assertDenied("empty", "bash -lc 'rm -rf \"$EMPTY_X/\"'", "PowerShell")
        self.assertDenied("unresolved", "[System.IO.Directory]::Delete($dir, $true)", "PowerShell")
        pw = n(sb.proj).replace("/", "\\")
        for c in ['bash -lc "git status"', 'bash -lc "rm -rf %s/src/build"' % n(sb.proj),
                  "Remove-Item -Recurse -Force %s\\src\\build" % pw, "Remove-Item %s\\src\\a.txt" % pw,
                  '[System.IO.Directory]::Delete("%s\\src\\gone", $true)' % pw,
                  '[System.IO.Directory]::Delete("%s\\src\\empty")' % pw]:
            self.assertAllowed(c, "PowerShell")
        p = n(sb.proj)
        if WIN and p[1:2] == ":":                   # WSL sees C:\ as /mnt/c
            self.assertAllowed("wsl rm -rf /mnt/%s%s/src/build" % (p[0].lower(), p[2:]), "PowerShell")

    def test_negative_control_nested_bash_flag(self):
        # with only the literal `-c` recognized (the 0.1.0 behavior), `bash -lc` must slip through again
        import re as _re
        with mock.patch.object(br, "RX_SHELL_C", _re.compile(r"^-c$")):
            r = self.ev('bash -lc "rm -rf %s"' % n(self.sb.other), "PowerShell")
        self.assertFalse(r and r["deny"], "with the bundled-flag parsing removed the case must pass")

    def test_negative_control_empty_variable_check(self):
        with mock.patch.object(br, "_empty_var", lambda name: [""]):
            r = self.ev('rm -rf "${EMPTY_X}x"', cwd=self.sb.tmp)
        self.assertFalse(r and r["deny"] and r["kind"] == "empty",
                         "with the empty-variable check removed the case must stop being denied as 'empty'")

    def test_negative_control_zone_check(self):
        with mock.patch.object(br, "_zone", lambda a, ctx: (True, "mutant")):
            r = self.ev("rm -rf " + n(self.sb.other))
        self.assertFalse(r and r["deny"], "with the zone check removed the case must pass")


class KillByNameTest(unittest.TestCase):
    def ev(self, cmd):
        return {"tool_name": "Bash", "tool_input": {"command": cmd}}

    def test_denied(self):
        for c in ['cd "C:/x"; taskkill //F //IM python.exe >/dev/null 2>&1; cat a.txt', "taskkill /f /im node.exe",
                  "taskkill.exe -IM python.exe -F", "Stop-Process -Name python -Force",
                  "Get-Process python | Stop-Process", "pkill -f server.py", "sleep 1; killall python3",
                  "kill -9 $(pgrep -f server)", "wmic process where name='python.exe' delete",
                  'powershell -NoProfile -Command "kill -Name python"',
                  'powershell -NoProfile -Command "Get-Process -Name Claude | Stop-Process -Force"']:
            self.assertTrue(kbn.match(self.ev(c)), c)
            self.assertEqual(kbn.decide(self.ev(c))["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_allowed(self):
        for c in ["taskkill //PID 4312 //T //F", "kill 4312", "kill -9 4312", "Stop-Process -Id 4312 -Force",
                  "Get-Process -Id 4312 | Stop-Process", "python -c \"import os; os.kill(4312, 9)\""]:
            self.assertFalse(kbn.match(self.ev(c)), c)
            self.assertIsNone(kbn.decide(self.ev(c)))

    # ── commands that arrive through the PowerShell tool ──
    PS_DENIED = ["spps -n python", "Stop-Process -ProcessName node -Force", "Stop-Process -Na python",
                 "Get-Process -Name node | Stop-Process -Force", "gps node | spps",
                 'Get-Process | Where-Object { $_.Name -eq "python" } | Stop-Process -Force',
                 'Get-Process | ? ProcessName -like "py*" | Stop-Process', "(Get-Process python).Kill()",
                 "Get-Process -Name python | ForEach-Object { $_.Kill() }", "kill -Name python", "kill -n python",
                 "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Invoke-CimMethod -MethodName Terminate",
                 "Get-WmiObject Win32_Process -Filter \"name='node.exe'\" | ForEach-Object { $_.Terminate() }",
                 'bash -lc "pkill -f python"', "taskkill /F /IM python.exe"]
    PS_ALLOWED = ["Stop-Process -Id 1234", "kill -Id 1234", "kill 1234", "Get-Process python",
                  "Get-Process -Name python | Select-Object Id, StartTime", "Get-Process -Id 1234 | Stop-Process",
                  "Get-Process | Where-Object { $_.Id -eq 1234 } | Stop-Process",
                  "$p = Start-Process python -PassThru; Stop-Process -Id $p.Id",
                  "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Select ProcessId, CommandLine",
                  "Stop-Process -Id 1234 -PassThru", 'bash -lc "git status"']

    def test_powershell_tool_denied(self):
        for c in self.PS_DENIED:
            e = {"tool_name": "PowerShell", "tool_input": {"command": c}}
            self.assertTrue(kbn.match(e), c)

    def test_powershell_tool_allowed(self):
        for c in self.PS_ALLOWED:
            e = {"tool_name": "PowerShell", "tool_input": {"command": c}}
            self.assertFalse(kbn.match(e), "%s -> %s" % (c, kbn.match(e)))

    def test_bash_kill_n_is_a_signal_not_a_name(self):
        # in bash, `kill -n 9 <pid>` sends signal 9; only the PowerShell tool reads `kill -n` as -Name
        self.assertFalse(kbn.match(self.ev("kill -n 9 4312")))
        self.assertTrue(kbn.match({"tool_name": "PowerShell", "tool_input": {"command": "kill -n node"}}))

    def test_pids_looked_up_by_name_are_denied(self):
        for c in ["ps aux | grep -E \"npm|node\" | awk '{print $2}' | xargs -r kill -9",
                  "kill -9 $(ps aux | grep node | grep -v grep | awk '{print $2}')", "pidof node | xargs kill",
                  "for p in $(pgrep -f node); do kill -9 $p; done", 'taskkill //F //FI "IMAGENAME eq node.exe"',
                  "tasklist | grep node.exe | awk '{print $2}' | xargs -I{} taskkill //F //PID {}"]:
            self.assertTrue(kbn.match(self.ev(c)), c)
        for c in ["Stop-Process -Id (Get-Process node).Id -Force", "Stop-Process -InputObject (Get-Process node)",
                  "foreach ($p in Get-Process node) { Stop-Process -Id $p.Id }",
                  "Get-Process node | ForEach-Object { Stop-Process -Id $_.Id }"]:
            self.assertTrue(kbn.match({"tool_name": "PowerShell", "tool_input": {"command": c}}), c)

    def test_mentioning_a_kill_is_not_running_it(self):
        for c in ['grep -rn "pkill" scripts/', 'rg "taskkill /IM node.exe" docs', 'echo "never run pkill node"',
                  'git commit -m "guard: deny pkill and killall"', 'gh issue create --body "it ran killall node"',
                  'findstr /s /c:"taskkill /IM" *.ps1', "kill $(pgrep -P $$)", "lsof -ti :3000 | xargs kill -9",
                  "git commit -m \"$(cat <<'EOF'\nfix: stop the agent from running pkill node\nEOF\n)\""]:
            self.assertFalse(kbn.match(self.ev(c)), "%s -> %s" % (c, kbn.match(self.ev(c))))
        for c in ['echo "pkill node" | bash', 'echo "$(pkill node)"', 'bash -lc "killall node"',
                  'ssh box "pkill -f next"', "grep -q x log && pkill node", "echo done; killall node"]:
            self.assertTrue(kbn.match(self.ev(c)), c)

    def test_text_filters_and_program_lookups_are_not_kills(self):
        for c in ["history | grep killall", "ls | grep pkill", "which pkill", "man pkill",
                  "command -v pkill", "type pkill"]:
            self.assertIsNone(kbn.decide(self.ev(c)), c)
        for c in ["Get-Command pkill", "Get-Help pkill"]:
            e = {"tool_name": "PowerShell", "tool_input": {"command": c}}
            self.assertIsNone(kbn.decide(e), c)

    def test_text_filters_and_program_lookups_do_not_hide_kills(self):
        for c in ["which pkill && pkill node", "man pkill; killall node",
                  "history | grep pkill | sh", 'ls | grep "$(pkill node)"',
                  "ps aux | grep node | awk '{print $2}' | xargs kill",
                  "kill $(ps aux | grep node | awk '{print $2}')",
                  'man -P "pkill node" ls', "ls | grep pkill | env sh",
                  "which pkill | env sh", "man pkill | sh",
                  "ls | grep pkill | killall node",
                  'ls | grep -E "$(killall node)"']:
            self.assertEqual(kbn.decide(self.ev(c))["hookSpecificOutput"]["permissionDecision"],
                             "deny", c)
        for c in ["Get-Command pkill; pkill node", 'Get-Help "$(pkill node)"']:
            e = {"tool_name": "PowerShell", "tool_input": {"command": c}}
            self.assertEqual(kbn.decide(e)["hookSpecificOutput"]["permissionDecision"], "deny", c)

    def test_quotes_in_comments_and_escapes_do_not_hide_a_kill(self):
        for t, c in [("Bash", "echo a # don't\npkill node\necho 'x'"), ("Bash", "echo it\\'s; killall node; echo \\'"),
                     ("PowerShell", 'Write-Host "x\\"; Stop-Process -Name node; "done"')]:
            self.assertTrue(kbn.match({"tool_name": t, "tool_input": {"command": c}}), c)

    def test_powershell_long_dash_and_unicode_space(self):
        for c in ["Stop-Process \u2013Name node", "kill \u2014n node", "Stop-Process\u00a0-Name\u00a0node",
                  "Get-Process \u2013Name node | Stop-Process", "Write-Host \u201ca | b\u201d; Stop-Process -Name node",
                  "<# x #> Stop-Process \u2013Name node", "$x = @'\nit's\n'@\nStop-Process \u2013Name node",
                  "powershell -c 'Stop-Process \u2013Name node'", "#\nStop-Process \u2013Name node",
                  "Write-Output @\"\n```\n\"@; Stop-Process -Name node; echo \"x\"",
                  "powershell -c @\"\nStop-Process -Name \"node\"\n\"@"]:
            self.assertTrue(kbn.match({"tool_name": "PowerShell", "tool_input": {"command": c}}), ascii(c))
        self.assertTrue(kbn.match(self.ev("powershell -Command 'Stop-Process \u2013Name node'")))
        for c in ["Stop-Process \u2013Id 12", "Get-Process \u2013Id 12 | Stop-Process",
                  "Write-Output \u201cnever run Stop-Process -Name node\u201d"]:
            self.assertFalse(kbn.match({"tool_name": "PowerShell", "tool_input": {"command": c}}), ascii(c))

    def test_both_modules_read_powershell_the_same_way(self):
        # each module also works alone, so the two functions are copies
        for name in ("plain_powershell", "read_event"):
            self.assertEqual(inspect.getsource(getattr(kbn, name)), inspect.getsource(getattr(br, name)))

    def test_negative_control_pipeline_rule(self):
        # without the Get-Process ... | Stop-Process rule, the filtered pipeline must slip through
        e = {"tool_name": "PowerShell", "tool_input": {"command": "Get-Process -Name node | Stop-Process -Force"}}
        with mock.patch.object(kbn, "_GPS_KILL", mock.Mock(search=lambda s: None)):
            self.assertFalse(kbn.match(e))
        self.assertTrue(kbn.match(e))


class RealHookTest(unittest.TestCase):
    """The real path: JSON on stdin, JSON on stdout, rc 0."""

    def hook_bytes(self, script, stdin, encoding, **extra_env):
        env = {k: v for k, v in os.environ.items() if k != "PYTHONUTF8"}
        env.update(extra_env, PYTHONIOENCODING=encoding)  # the same reading on any system
        return subprocess.run([sys.executable, str(ROOT / script)], input=stdin, capture_output=True, timeout=60,
                              env=env).stdout

    def test_non_ascii_events_are_judged(self):
        # Claude Code sends UTF-8. Python on Windows reads stdin as cp1252 with "surrogateescape" by default, so some
        # bytes (in A-acute, a closing curly quote, many Chinese characters) become lone surrogates. 0.4.0 quoted
        # them in its reply, could not write it as UTF-8 and exited in silence: the delete ran.
        windows, strict, japan = "cp1252:surrogateescape", "cp1252", "cp932:surrogateescape"
        delete = ("guard.py", "blast_radius.py")
        for scripts, encodings, cwd, command in (
                (delete, (windows, strict, japan), "C:/x", 'rm -rf "C:/Users/\u00c1ngel"'),
                (delete, (windows,), "C:/x", 'echo "\u201cok\u201d"; rm -rf "$EMPTY_X/"'),
                (delete[:1], (windows,), "C:/Users/\u00c1ngel/app", "rm -rf ../other"),  # only the reply has it
                (("kill_by_name.py",), (strict,), "C:/x/\u00c1", "killall node")):
            event = {"tool_name": "Bash", "cwd": cwd, "tool_input": {"command": command}}
            for script in scripts:
                for encoding in encodings:
                    out = self.hook_bytes(script, json.dumps(event, ensure_ascii=False).encode("utf-8"), encoding)
                    self.assertIn(b'"deny"', out, "%s %s %s" % (script, encoding, ascii(event)))

    def test_bom_and_broken_bytes_are_judged(self):
        event = b'{"tool_name": "Bash", "cwd": "C:/x", "tool_input": {"command": "rm -rf \\"$EMPTY_X/\\" # %s"}}'
        for stdin in (b"\xef\xbb\xbf" + event % b"a", event % b"\xff\xc3"):
            self.assertIn(b'"deny"', self.hook_bytes("guard.py", stdin, "cp1252:surrogateescape"), stdin[:20])

    def test_non_ascii_folder_is_counted(self):
        # read as cp1252, "d\u00e9cor" became a name that does not exist: 0 files, so the cap never applied
        sb = Sandbox()
        try:
            folder = sb.proj / "d\u00e9cor"
            folder.mkdir()
            for k in range(3):
                (folder / str(k)).touch()
            event = {"tool_name": "Bash", "cwd": n(sb.proj), "tool_input": {"command": "rm -rf d\u00e9cor"}}
            out = self.hook_bytes("guard.py", json.dumps(event, ensure_ascii=False).encode("utf-8"),
                                  "cp1252:surrogateescape", BLAST_RADIUS_MAX_FILES="2", **sb.env)
            self.assertIn(b"would delete 3 files", out)
        finally:
            sb.close()

    def run_hook(self, script, stdin, env=None):
        return subprocess.run([sys.executable, str(ROOT / script)], input=stdin, capture_output=True, text=True,
                              encoding="utf-8", timeout=60, env=env)

    def test_guard_denies_empty_variable(self):
        sb = Sandbox()
        try:
            env = dict(os.environ)
            env.pop("EMPTY_X", None)
            env.update(sb.env)
            e = {"tool_name": "Bash", "tool_input": {"command": 'rm -rf "$EMPTY_X/"'}, "cwd": n(sb.proj)}
            r = self.run_hook("guard.py", json.dumps(e), env)
            out = json.loads(r.stdout)["hookSpecificOutput"]
            self.assertEqual(r.returncode, 0)
            self.assertEqual(out["permissionDecision"], "deny")
            self.assertIn("97660", out["permissionDecisionReason"])
        finally:
            sb.close()

    def test_guard_denies_kill_by_name(self):
        e = {"tool_name": "PowerShell", "tool_input": {"command": "Stop-Process -Name node -Force"}}
        r = self.run_hook("guard.py", json.dumps(e))
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_guard_powershell_tool_real_path(self):
        sb = Sandbox()
        try:
            env = dict(os.environ)
            env.update(sb.env)
            # the sandbox lives in the real temp folder (an allowed zone for the child's full environment),
            # so the real-path case targets the fake HOME, which is denied everywhere
            for c in ('bash -lc "rm -rf %s"' % n(sb.home), "Get-Process -Name node | Stop-Process -Force",
                      "Remove-Item -Recurse -Force %s" % n(sb.home).replace("/", "\\")):
                e = {"tool_name": "PowerShell", "tool_input": {"command": c}, "cwd": n(sb.proj)}
                r = self.run_hook("guard.py", json.dumps(e), env)
                self.assertEqual(r.returncode, 0, c)
                self.assertEqual(json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"], "deny", c)
            e = {"tool_name": "PowerShell", "tool_input": {"command": "Stop-Process -Id 4312"}, "cwd": n(sb.proj)}
            r = self.run_hook("guard.py", json.dumps(e), env)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, ""))
        finally:
            sb.close()

    def test_guard_silent_on_harmless_and_on_bad_input(self):
        r = self.run_hook("guard.py", json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}}))
        self.assertEqual((r.returncode, r.stdout.strip()), (0, ""))
        for script in ("guard.py", "blast_radius.py", "kill_by_name.py"):
            r = self.run_hook(script, "not json")
            self.assertEqual((r.returncode, r.stdout.strip()), (0, ""), script)


if __name__ == "__main__":
    unittest.main()
