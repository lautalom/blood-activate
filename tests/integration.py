"""Runs the probe as real processes: python3 tests/integration.py PATH_TO_PROBE [unittest options]

Nothing of the user's is touched. On Linux every XDG folder is a temporary one. On macOS and Windows
the application id is new for each run, and on Windows so is the scheme.
"""

import hashlib
import json
import os
import pathlib
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

PROBE = ""
LINUX = sys.platform.startswith("linux")
MAC = sys.platform == "darwin"
WINDOWS = sys.platform == "win32"
SECRET = "one-time-token-4711"


def mac_paths(app):
    tag = hashlib.sha256(app.encode("utf-8")).hexdigest()[:24]
    folder = os.path.expanduser("~/Library/Caches/bact")
    return folder + "/" + tag + ".sock", folder + "/" + tag + ".lock"


def remove_file(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


class Primary:
    """A running `probe run`, with its output lines collected by a thread."""

    def __init__(self, case, args=(), schemes="zulip", mode="run"):
        cmd = [PROBE, mode, case.app, schemes, "40", *args]
        self.p = subprocess.Popen(cmd, env=case.env, cwd=case.tmp,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.lines = []
        self.news = threading.Condition()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        case.addCleanup(self.kill)

    def _read(self):
        for line in self.p.stdout:
            with self.news:
                self.lines.append(json.loads(line))
                self.news.notify_all()

    def wait(self, line, count=1):
        with self.news:
            if not self.news.wait_for(lambda: self.lines.count(line) >= count, 10):
                raise AssertionError(f"no {line!r} in {self.lines!r}")

    def kill(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        self.reader.join()
        self.p.stdout.close()
        self.p.stderr.close()


class Case(unittest.TestCase):
    def setUp(self):
        self.app = "bact-test-" + uuid.uuid4().hex[:12]
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bact"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.env = dict(os.environ)
        if LINUX:
            for name in ("RUNTIME_DIR", "CONFIG_HOME", "DATA_HOME", "CONFIG_DIRS", "DATA_DIRS"):
                path = os.path.join(self.tmp, name.lower())
                os.mkdir(path, 0o700)
                self.env["XDG_" + name] = path
            self.env["XDG_CURRENT_DESKTOP"] = "Testing"
            self.env.pop("APPIMAGE", None)
            self.sock = os.path.join(self.env["XDG_RUNTIME_DIR"], self.app + ".sock")
            self.lock = os.path.join(self.env["XDG_RUNTIME_DIR"], self.app + ".lock")
        if MAC:
            self.sock, self.lock = mac_paths(self.app)
            self.addCleanup(remove_file, self.sock)
            self.addCleanup(remove_file, self.lock)

    def probe(self, *args, ok=True):
        r = subprocess.run([PROBE, *args], env=self.env, cwd=self.tmp, capture_output=True, timeout=30)
        # Not text=True, which would turn CR LF into LF.
        r.stdout, r.stderr = r.stdout.decode(), r.stderr.decode()
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def launch(self, *args, ok=True):
        return self.probe("run", self.app, "zulip", "0", *args, ok=ok)

    def primary(self, *args, **kw):
        a = Primary(self, args, **kw)
        a.wait(["primary"])
        return a


class Instance(Case):
    def test_second_instance_forwards_its_link(self):
        a = self.primary()
        b = self.launch("zulip://login?otp=" + SECRET)
        self.assertEqual(json.loads(b.stdout), ["forwarded"])
        self.assertEqual(b.stderr, "")
        a.wait(["opened", "zulip://login?otp=" + SECRET])
        if not WINDOWS:
            a.wait(["drained"])

    def test_arguments_and_folder_arrive_intact(self):
        a = self.primary()
        self.launch("--x", "", "two words", "\u00e9\U0001f600", "https://example.org/?a", "zulip:x")
        a.wait(["opened", "zulip:x"])
        a.wait(["launched", self.tmp, "--x", "", "two words", "\u00e9\U0001f600", "https://example.org/?a"])

    def test_link_that_starts_the_app(self):
        a = self.primary("zulip://cold", "--flag")
        a.wait(["opened", "zulip://cold"])
        self.assertFalse([x for x in a.lines if x[0] == "launched"])

    def test_largest_launch(self):
        a = self.primary()
        # Windows caps a whole command line at 32,767 characters.
        args = ["x" * 8192] * 2 if WINDOWS else ["x" * 8192] * 64
        self.launch(*args)
        a.wait(["launched", self.tmp, *args])

    def test_too_large_or_with_control_bytes(self):
        a = self.primary()
        for arg in ("zulip://" + SECRET + "x" * 8192, "zulip://" + SECRET + "\n"):
            r = self.launch(arg, ok=False)
            self.assertEqual(r.returncode, 1)
            self.assertNotIn(SECRET, r.stdout + r.stderr)
        self.launch("--after")
        a.wait(["launched", self.tmp, "--after"])
        self.assertFalse([x for x in a.lines if x[0] == "opened"])

    def test_killed_primary_is_replaced(self):
        a = self.primary()
        a.p.kill()
        a.p.wait()
        if not WINDOWS:
            self.assertTrue(stat.S_ISSOCK(os.stat(self.sock).st_mode), "the socket should be left over")
        c = self.primary()
        self.launch("zulip://again")
        c.wait(["opened", "zulip://again"])

    def test_release_leaves_nothing(self):
        a = self.primary()
        self.launch("--quit")
        a.wait(["released"])
        self.assertEqual(a.p.wait(10), 0)
        if not WINDOWS:
            self.assertFalse(os.path.exists(self.sock) or os.path.exists(self.lock))
        self.primary()

    def test_many_at_once_give_one_primary(self):
        for _ in range(5):
            self.app = "bact-test-" + uuid.uuid4().hex[:12]
            if MAC:
                s, l = mac_paths(self.app)
                self.addCleanup(remove_file, s)
                self.addCleanup(remove_file, l)
            all_ = [Primary(self, ["--n", str(i)]) for i in range(8)]
            for x in all_:
                with x.news:
                    self.assertTrue(x.news.wait_for(lambda: x.lines, 10))
            first = [x for x in all_ if x.lines[0] == ["primary"]]
            self.assertEqual(len(first), 1)
            for i, x in enumerate(all_):
                if x is not first[0]:
                    self.assertEqual(x.p.wait(10), 0)
                    first[0].wait(["launched", self.tmp, "--n", str(i)])
            first[0].kill()

    @unittest.skipIf(WINDOWS, "needs SIGSTOP")
    def test_stuck_primary_times_out(self):
        a = self.primary()
        a.p.send_signal(signal.SIGSTOP)
        start = time.monotonic()
        r = self.launch("zulip://" + SECRET, ok=False)
        a.p.send_signal(signal.SIGCONT)
        self.assertIn("Timeout", r.stderr)
        self.assertNotIn(SECRET, r.stderr)
        self.assertLess(time.monotonic() - start, 6)

    @unittest.skipIf(WINDOWS, "Unix sockets")
    def test_socket_is_private(self):
        self.primary()
        for path in (self.sock, self.lock):
            st = os.stat(path)
            self.assertEqual((stat.S_IMODE(st.st_mode), st.st_uid), (0o600, os.geteuid()))

    def test_max_length_app_id(self):
        self.app = "bact-" + "a" * 59
        self.assertEqual(len(self.app), 64)
        if LINUX:
            rt = os.path.realpath(tempfile.mkdtemp(prefix="br", dir="/tmp"))
            os.chmod(rt, 0o700)
            self.addCleanup(shutil.rmtree, rt)
            self.env["XDG_RUNTIME_DIR"] = rt
            self.sock = os.path.join(rt, self.app + ".sock")
            self.lock = os.path.join(rt, self.app + ".lock")
        if MAC:
            self.sock, self.lock = mac_paths(self.app)
            self.addCleanup(remove_file, self.sock)
            self.addCleanup(remove_file, self.lock)
        a = self.primary()
        b = self.launch("zulip://long-id")
        self.assertEqual(json.loads(b.stdout), ["forwarded"])
        a.wait(["opened", "zulip://long-id"])

    def test_full_queue_returns_full(self):
        a = Primary(self, schemes="zulip", mode="hold")
        a.wait(["primary"])
        for i in range(64):
            r = self.launch("--n", str(i))
            self.assertEqual(json.loads(r.stdout), ["forwarded"])
        r = self.launch("zulip://" + SECRET, ok=False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("Full", r.stderr)
        self.assertNotIn(SECRET, r.stdout + r.stderr)
        a.kill()

    @unittest.skipIf(WINDOWS, "Unix sockets")
    def test_bad_messages_are_refused(self):
        a = self.primary()

        def part(kind, body, n=None):
            return kind + struct.pack("<I", len(body) if n is None else n) + body

        cwd, end = part(b"C", b"/"), part(b"E", b"")
        bad = [
            b"BAC2" + cwd + end,
            b"BAC1" + end,
            b"BAC1" + part(b"A", b"zulip://no") + end,
            b"BAC1" + cwd + cwd + end,
            b"BAC1" + part(b"C", b"/\x00x") + end,
            b"BAC1" + part(b"C", b"/\x7fx") + end,
            b"BAC1" + part(b"C", b"/" * 8193) + end,
            b"BAC1" + cwd + part(b"A", b"zulip://no\0") + end,
            b"BAC1" + cwd + part(b"A", b"zulip://no\r\nx") + end,
            b"BAC1" + cwd + part(b"A", b"zulip://no\x7f") + end,
            b"BAC1" + cwd + part(b"A", b"", 8193),
            b"BAC1" + cwd + part(b"A", b"", 0xFFFFFFFF),
            b"BAC1" + cwd + part(b"A", b"zulip://no") * 65 + end,
            b"BAC1" + cwd + part(b"E", b"x"),
            b"BAC1" + cwd + part(b"Z", b"") + end,
        ]
        for message in bad:
            with self.subTest(message[:40]), socket.socket(socket.AF_UNIX) as s:
                s.settimeout(5)
                s.connect(self.sock)
                self.assertEqual(s.recv(1), b"H")
                try:
                    s.sendall(message)
                    self.assertEqual(s.recv(1), b"\2")
                except (BrokenPipeError, ConnectionResetError):
                    pass
        # Cut off in the middle, and one that says nothing: the next launch still gets through.
        for message in (b"BAC1" + cwd + part(b"A", b"zulip://no"), b""):
            s = socket.socket(socket.AF_UNIX)
            self.addCleanup(s.close)
            s.connect(self.sock)
            s.sendall(message)
        self.launch("--after")
        a.wait(["launched", self.tmp, "--after"])
        self.assertFalse([x for x in a.lines if x[0] == "opened"])

    @unittest.skipUnless(LINUX, "XDG_RUNTIME_DIR")
    def test_open_runtime_folder_is_refused(self):
        os.chmod(self.env["XDG_RUNTIME_DIR"], 0o755)
        self.assertIn("Unavailable", self.launch(ok=False).stderr)

    @unittest.skipUnless(LINUX, "XDG_RUNTIME_DIR")
    def test_file_in_place_of_the_socket_is_kept(self):
        pathlib.Path(self.sock).write_text("mine")
        self.assertIn("AccessDenied", self.launch(ok=False).stderr)
        self.assertEqual(pathlib.Path(self.sock).read_text(), "mine")


@unittest.skipUnless(LINUX, "mimeapps.list")
class LinuxScheme(Case):
    def setUp(self):
        super().setUp()
        self.config = pathlib.Path(self.env["XDG_CONFIG_HOME"])
        self.apps = pathlib.Path(self.env["XDG_DATA_HOME"], "applications")
        self.list = self.config / "mimeapps.list"
        self.state = os.path.join(self.tmp, "state")
        self.ours = self.app + "-zulip-handler.desktop"
        self.apps.mkdir()
        self.install("official.desktop")

    def install(self, name):
        (self.apps / name).write_text("[Desktop Entry]\nType=Application\nName=x\nExec=true %u\n"
                                      "MimeType=x-scheme-handler/zulip;\n")

    def register(self):
        r = self.probe("register", "zulip", self.app)
        pathlib.Path(self.state).write_bytes(r.stdout.encode())
        return r.stdout

    def current(self):
        return json.loads(self.probe("current", "zulip").stdout)[1]

    def test_register_and_restore_to_the_byte(self):
        originals = [
            b"[Default Applications]\ntext/html=firefox.desktop\nx-scheme-handler/zulip=official.desktop\n",
            b"# mine\r\n[Default Applications]\r\n x-scheme-handler/zulip = official.desktop ;\r\n\r\n",
            b"[Added Associations]\nx-scheme-handler/zulip=official.desktop;",
            b"[Default Applications]\ntext/html=firefox.desktop",
            b"",
        ]
        for original in originals:
            with self.subTest(original):
                self.list.write_bytes(original)
                os.chmod(self.list, 0o640)
                self.register()
                self.assertEqual(self.current(), self.ours)
                self.assertNotEqual(self.list.read_bytes(), original)
                self.probe("unregister", "zulip", self.state)
                self.assertEqual(self.list.read_bytes(), original)
                self.assertEqual(stat.S_IMODE(self.list.stat().st_mode), 0o640)
                self.assertEqual([p.name for p in self.apps.iterdir()], ["official.desktop"])
                self.assertEqual([p.name for p in self.config.iterdir()], ["mimeapps.list"])

    def test_previous_handler_is_reported(self):
        self.list.write_text("[Default Applications]\nx-scheme-handler/zulip=gone.desktop;official.desktop\n")
        self.assertEqual(self.current(), "official.desktop")
        self.assertIn("\nhandler=official.desktop\n", self.register())

    def test_file_that_was_not_there_is_removed(self):
        self.register()
        self.probe("unregister", "zulip", self.state)
        self.assertFalse(self.list.exists())
        self.assertEqual(self.current(), "")

    def test_other_tools_agree(self):
        if not shutil.which("xdg-mime") and not shutil.which("gio"):
            self.skipTest("neither xdg-mime nor gio")
        self.list.write_text("[Default Applications]\nx-scheme-handler/zulip=official.desktop\n")
        self.register()
        env = dict(self.env, LC_ALL="C")
        if shutil.which("xdg-mime"):
            out = subprocess.run(["xdg-mime", "query", "default", "x-scheme-handler/zulip"], env=env,
                                 capture_output=True, text=True).stdout
            self.assertEqual(out.strip(), self.ours)
        if shutil.which("gio"):
            out = subprocess.run(["gio", "mime", "x-scheme-handler/zulip"], env=env, capture_output=True,
                                 text=True).stdout
            self.assertIn(self.ours, out.splitlines()[0])
        if shutil.which("desktop-file-validate"):
            subprocess.run(["desktop-file-validate", self.apps / self.ours], check=True)

    @unittest.skipUnless(shutil.which("gio"), "needs gio")
    def test_link_opened_by_gio_reaches_the_primary(self):
        # The handler is started as `probe LINK`, so a copy with a script's name stands in for an app.
        app = pathlib.Path(self.tmp, "my $app `x`")
        app.write_text(f'#!/bin/sh\nexec "{PROBE}" run {self.app} zulip 0 "$@"\n')
        app.chmod(0o755)
        self.env["APPIMAGE"] = str(app)
        self.register()
        a = self.primary()
        link = "zulip://login?otp=a%20b&c=$HOME;`id`"
        subprocess.run(["gio", "open", link], env=self.env, check=True, capture_output=True)
        a.wait(["opened", link])

    def test_program_path_that_no_desktop_file_can_name(self):
        app = pathlib.Path(self.tmp, "100%")
        shutil.copy("/bin/true", app)
        self.env["APPIMAGE"] = str(app)
        self.assertIn("Unsupported", self.probe("register", "zulip", self.app, ok=False).stderr)
        self.assertFalse(self.list.exists())

    def test_failed_register_does_not_accept_scheme(self):
        app = pathlib.Path(self.tmp, "100%")
        shutil.copy("/bin/true", app)
        self.env["APPIMAGE"] = str(app)
        r = self.probe("reg-check", "zulip", self.app)
        lines = [json.loads(line) for line in r.stdout.splitlines()]
        self.assertEqual(lines, [["err", "ActivationError.Unsupported"], ["none"]])

    def test_second_registration_keeps_the_first_state(self):
        self.register()
        r = self.probe("register", "zulip", self.app, ok=False)
        self.assertIn("AlreadyRegistered", r.stderr)
        self.probe("unregister", "zulip", self.state)
        self.assertFalse(self.list.exists())

    def test_handler_put_in_front_can_be_replaced_again(self):
        self.register()
        text = f"[Default Applications]\nx-scheme-handler/zulip=official.desktop;{self.ours};\n"
        self.list.write_text(text)
        self.register()
        self.assertEqual(self.current(), self.ours)
        self.probe("unregister", "zulip", self.state)
        self.assertEqual(self.list.read_text(), text)
        self.assertEqual(self.current(), "official.desktop")

    def test_handler_that_took_over_is_kept(self):
        self.register()
        text = "[Default Applications]\nx-scheme-handler/zulip=official.desktop\n"
        self.list.write_text(text)
        self.assertIn("NotOwner", self.probe("unregister", "zulip", self.state, ok=False).stderr)
        self.assertEqual(self.list.read_text(), text)

    def test_list_of_the_running_desktop(self):
        special = self.config / "testing-mimeapps.list"
        special.write_text("[Default Applications]\nx-scheme-handler/zulip=official.desktop\n")
        self.list.write_text("[Default Applications]\n")
        before = special.read_bytes(), self.list.read_bytes()
        self.register()
        self.assertEqual(self.current(), self.ours)
        self.probe("unregister", "zulip", self.state)
        self.assertEqual((special.read_bytes(), self.list.read_bytes()), before)

    def test_link_to_the_list_stays_a_link(self):
        real = pathlib.Path(self.tmp, "dotfiles")
        real.write_text("[Default Applications]\n")
        self.list.symlink_to(real)
        self.register()
        self.assertTrue(self.list.is_symlink())
        self.assertIn(self.ours, real.read_text())
        self.probe("unregister", "zulip", self.state)
        self.assertEqual(real.read_text(), "[Default Applications]\n")

    def test_state_with_paths_is_refused(self):
        self.register()
        good = pathlib.Path(self.state).read_text()
        victim = self.config / "victim"
        victim.write_text("x")
        for text in (good.replace("undo.file=", "undo.file=../"), good.replace("installed=", "installed=../"),
                     good.replace("undo.file=mimeapps.list", "undo.file=victim")):
            pathlib.Path(self.state).write_text(text)
            self.assertIn("InvalidState", self.probe("unregister", "zulip", self.state, ok=False).stderr)
        self.assertEqual(self.current(), self.ours)
        self.assertTrue(victim.exists())

    def test_full_schemes_refuses_register_without_touching_files(self):
        r = self.probe("reg-full", "zulip", self.app)
        lines = [json.loads(line) for line in r.stdout.splitlines()]
        self.assertEqual(lines, [["err", "ActivationError.Full"]])
        self.assertFalse(self.list.exists())
        self.assertFalse((self.apps / self.ours).exists())

    def test_weird_desktop_names_are_ignored(self):
        self.env["XDG_CURRENT_DESKTOP"] = "bad desk:../evil:Testing"
        special = self.config / "testing-mimeapps.list"
        original = b"[Default Applications]\nx-scheme-handler/zulip=official.desktop\n"
        special.write_bytes(original)
        self.register()
        self.assertEqual(self.current(), self.ours)
        self.probe("unregister", "zulip", self.state)
        self.assertEqual(special.read_bytes(), original)


@unittest.skipUnless(WINDOWS, "registry")
class WindowsScheme(Case):
    def setUp(self):
        super().setUp()
        import winreg
        self.reg = winreg
        self.scheme = "bact" + uuid.uuid4().hex[:12]
        self.top = "Software\\Classes\\" + self.scheme
        self.state = os.path.join(self.tmp, "state")
        self.addCleanup(self.remove, self.top)

    def remove(self, path):
        try:
            with self.reg.OpenKey(self.reg.HKEY_CURRENT_USER, path) as k:
                names = [self.reg.EnumKey(k, i) for i in range(self.reg.QueryInfoKey(k)[0])]
        except FileNotFoundError:
            return
        for name in names:
            self.remove(path + "\\" + name)
        self.reg.DeleteKey(self.reg.HKEY_CURRENT_USER, path)

    def tree(self, path=None):
        path = path or self.top
        try:
            with self.reg.OpenKey(self.reg.HKEY_CURRENT_USER, path) as k:
                keys, values, _ = self.reg.QueryInfoKey(k)
                return (sorted(self.reg.EnumValue(k, i) for i in range(values)),
                        {n: self.tree(path + "\\" + n) for n in [self.reg.EnumKey(k, i) for i in range(keys)]})
        except FileNotFoundError:
            return None

    def write(self, key, name, kind, data):
        with self.reg.CreateKey(self.reg.HKEY_CURRENT_USER, self.top + key) as k:
            self.reg.SetValueEx(k, name, 0, kind, data)

    def register(self):
        r = self.probe("register", self.scheme, self.app)
        pathlib.Path(self.state).write_bytes(r.stdout.encode("utf-8"))

    def current(self):
        return json.loads(self.probe("current", self.scheme).stdout)[1]

    def test_new_scheme(self):
        self.register()
        self.assertEqual(self.current().lower(), f'"{PROBE}" "%1"'.lower())
        r = self.probe("register", self.scheme, self.app, ok=False)
        self.assertIn("AlreadyRegistered", r.stderr)
        self.probe("unregister", self.scheme, self.state)
        self.assertIsNone(self.tree())

    def test_restore(self):
        self.write("", "", self.reg.REG_SZ, "URL:Official")
        self.write("", "URL Protocol", self.reg.REG_SZ, "")
        self.write("\\DefaultIcon", "", self.reg.REG_SZ, "x.ico")
        self.write("\\shell\\open\\command", "", self.reg.REG_EXPAND_SZ, '"%SystemRoot%\\notepad.exe" "%1"')
        self.write("\\shell\\open\\command", "DelegateExecute", self.reg.REG_SZ, "{0}")
        before = self.tree()
        self.register()
        self.assertNotEqual(self.tree(), before)
        self.probe("unregister", self.scheme, self.state)
        self.assertEqual(self.tree(), before)

    def test_handler_that_took_over_is_kept(self):
        self.register()
        self.write("\\shell\\open\\command", "", self.reg.REG_SZ, "other.exe")
        before = self.tree()
        self.assertIn("NotOwner", self.probe("unregister", self.scheme, self.state, ok=False).stderr)
        self.assertEqual(self.tree(), before)


if __name__ == "__main__":
    PROBE = os.path.abspath(sys.argv.pop(1))
    unittest.main()
