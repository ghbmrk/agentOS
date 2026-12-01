"""CI-pin-liveness (#6424): tools/pins.py, the one reader for pinned external downloads.

REQ: CI-pin-liveness-1 (one format, fail closed), CI-pin-liveness-2 (the hash is the only authority),
CI-pin-liveness-3 (liveness names each dead source), CI-pin-liveness-4 (every pin and download
site is covered or exempt; nothing is owed since #6515), CI-pin-liveness-fu (#6524: fetch sites are found structurally and counted per file, `live` opens only a zip that matched),
CI-pin-liveness-fu2 (#6549: this reader and its test are gate files; attribute and dynamic Python reach
and unchecked package-manager fetches are sites), CI-pin-liveness-sites (#6515: `fetch` is the one fetch
layer, retrying transport and 5xx failures on a bound and never a hash mismatch, with a cache keyed by
sha256 that is checked again on every use).
"""
import http.server
import threading
import hashlib
import io
import os
import pathlib
import re
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import pins  # noqa: E402
import premerge  # noqa: E402

A = b"alpha bytes"
B = b"beta bytes"
HA = hashlib.sha256(A).hexdigest()
HB = hashlib.sha256(B).hexdigest()
U1 = "https://example.org/a/alpha.bin"
U2 = "https://mirror.example.net/alpha.bin"


def zipped(member, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(member, data)
    return buf.getvalue()


class Parse(unittest.TestCase):
    def test_a_well_formed_file(self):
        text = "# c\n\n%s  alpha.bin  %s\n%s  alpha.bin  %s\n%s  b.bin %s\n" % (HA, U1, HA, U2, HB, U1)
        got = [(p.line, p.name, p.source) for p in pins.parse("f.pins", text)]
        self.assertEqual(got, [(3, "alpha.bin", U1), (4, "alpha.bin", U2), (5, "b.bin", U1)])

    def test_every_other_line_fails_naming_its_line(self):
        bad = [
            "%s  alpha.bin" % HA,                                   # two fields
            "%s  alpha.bin  %s  extra" % (HA, U1),                  # four
            "%s  alpha.bin  %s" % (HA.upper(), U1),                 # uppercase hex
            "%s  alpha.bin  %s" % (HA[:63], U1),                    # short hash
            "%s  alpha.bin  http://example.org/a" % HA,             # not https
            "%s  alpha.bin  https://u:p@example.org/a" % HA,        # userinfo
            "%s  alpha.bin  https://example.org" % HA,              # no path
            "%s  alpha.bin  ftp://example.org/a" % HA,
            "%s\talpha.bin\t%s" % (HA, U1),                         # tabs
            "%s  -x  %s" % (HA, U1),                                # name starts with a dash
            "%s  lib.so  nothere.whl:lib.so" % HA,                  # member of no earlier pin
            " %s  alpha.bin  %s x" % (HA, U1),
            "sha256:%s  alpha.bin  %s" % (HA, U1),
        ]
        for line in bad:
            with self.subTest(line=line):
                with self.assertRaisesRegex(pins.PinError, r"^f\.pins:2: "):
                    pins.parse("f.pins", "# head\n" + line + "\n")

    def test_a_name_pins_once_except_consecutive_alternatives_of_one_hash(self):
        for text in ["%s  a  %s\n%s  b  %s\n%s  a  %s\n" % (HA, U1, HB, U1, HA, U2),   # not consecutive
                     "%s  a  %s\n\n%s  a  %s\n" % (HA, U1, HA, U2),                     # blank between
                     "%s  a  %s\n%s  a  %s\n" % (HA, U1, HB, U2),                       # another hash
                     "%s  w  %s\n%s  a  w:x\n%s  a  w:y\n" % (HA, U1, HB, HB)]:         # member twice
            with self.subTest(text=text):
                self.assertRaisesRegex(pins.PinError, r"pinned again", pins.parse, "f.pins", text)
        self.assertEqual(len(pins.parse("f", "%s  a  %s\n# c\n%s  a  %s\n" % (HA, U1, HA, U2))), 2)

    def test_a_member_names_an_earlier_downloaded_pin(self):
        ok = pins.parse("f", "%s  w.whl  %s\n%s  lib.so  w.whl:x/lib.so\n" % (HA, U1, HB))
        self.assertEqual(ok[1].source, "w.whl:x/lib.so")
        for text in ["%s  lib.so  w.whl:x\n%s  w.whl  %s\n" % (HB, HA, U1),              # later
                     "%s  w  %s\n%s  m  w:x\n%s  n  m:y\n" % (HA, U1, HB, HB)]:           # member of member
            with self.subTest(text=text):
                self.assertRaisesRegex(pins.PinError, "not a member of an earlier downloaded pin",
                                       pins.parse, "f", text)


class Fetch(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.file = os.path.join(self.dir.name, "x.pins")
        self.dest = os.path.join(self.dir.name, "out.bin")

    def write(self, text):
        pathlib.Path(self.file).write_text(text)

    def serve(self, table):
        """A download stand-in: URL -> bytes, or absent for a failed download."""
        tried = []

        def fake(url, dest, bound="last"):
            tried.append(url)
            if url not in table:
                return False
            pathlib.Path(dest).write_bytes(table[url])
            return True
        return fake, tried

    def leftovers(self):
        return sorted(n for n in os.listdir(self.dir.name) if n.startswith(".pin-"))

    def test_the_first_source_that_serves_the_pinned_bytes_wins(self):
        self.write("%s  alpha.bin  %s\n%s  alpha.bin  %s\n" % (HA, U1, HA, U2))
        fake, tried = self.serve({U2: A})
        with mock.patch.object(pins, "download", fake):
            pins.fetch(self.file, "alpha.bin", self.dest)
        self.assertEqual(pathlib.Path(self.dest).read_bytes(), A)
        self.assertEqual(tried, [U1, U2])
        self.assertEqual(self.leftovers(), [])

    def test_bytes_that_miss_the_pin_end_the_fetch_and_write_nothing(self):
        self.write("%s  alpha.bin  %s\n%s  alpha.bin  %s\n" % (HA, U1, HA, U2))
        fake, tried = self.serve({U1: B, U2: A})
        with mock.patch.object(pins, "download", fake):
            with self.assertRaisesRegex(pins.PinError, "x.pins:1: alpha.bin from %s hashes to %s, pinned %s"
                                        % (re.escape(U1), HB, HA)):
                pins.fetch(self.file, "alpha.bin", self.dest)
        self.assertEqual(tried, [U1])  # a second source never outvotes a wrong first one
        self.assertFalse(os.path.exists(self.dest))
        self.assertEqual(self.leftovers(), [])

    def test_no_source_serving_fails_naming_the_pin(self):
        self.write("%s  alpha.bin  %s\n" % (HA, U1))
        pathlib.Path(self.dest).write_bytes(b"old")
        fake, _ = self.serve({})
        with mock.patch.object(pins, "download", fake):
            self.assertRaisesRegex(pins.PinError, "x.pins:1: alpha.bin did not download from any of its 1",
                                   pins.fetch, self.file, "alpha.bin", self.dest)
        self.assertEqual(pathlib.Path(self.dest).read_bytes(), b"old")
        self.assertEqual(self.leftovers(), [])

    def test_unknown_names_and_members_are_refused(self):
        self.write("%s  w.whl  %s\n%s  lib.so  w.whl:lib.so\n" % (HA, U1, HB))
        fake, tried = self.serve({U1: A})
        with mock.patch.object(pins, "download", fake):
            self.assertRaisesRegex(pins.PinError, "no pin named nope", pins.fetch, self.file, "nope", self.dest)
            self.assertRaisesRegex(pins.PinError, "x.pins:2: lib.so is a member", pins.fetch, self.file,
                                   "lib.so", self.dest)
        self.assertEqual(tried, [])

    def test_verify(self):
        self.write("%s  alpha.bin  %s\n" % (HA, U1))
        pathlib.Path(self.dest).write_bytes(A)
        pins.verify(self.file, "alpha.bin", self.dest)
        pathlib.Path(self.dest).write_bytes(B)
        self.assertRaisesRegex(pins.PinError, "x.pins:1: .* hashes to %s, pinned %s" % (HB, HA),
                               pins.verify, self.file, "alpha.bin", self.dest)

    def test_the_command_line(self):
        self.write("%s  alpha.bin  %s\n" % (HA, U1))
        pathlib.Path(self.dest).write_bytes(B)
        run = lambda *a: subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "pins.py"), *a],
                                        capture_output=True, text=True)
        r = run("get", self.file, "alpha.bin")
        self.assertEqual((r.returncode, r.stdout), (0, HA + "\n"))
        r = run("verify", self.file, "alpha.bin", self.dest)
        self.assertEqual(r.returncode, 1)
        self.assertIn("::error::%s:1: " % self.file, r.stderr)
        self.assertEqual(run("get", self.file).returncode, 2)
        self.assertEqual(run("bogus", "a", "b").returncode, 2)

    def test_curl_reads_no_config_and_stays_on_https(self):
        for flag in (["-q"], ["--proto", "=https"], ["--proto-redir", "=https"], ["-fsSL"]):
            with self.subTest(flag=flag):
                i = pins.CURL.index(flag[0])
                self.assertEqual(pins.CURL[i:i + len(flag)], flag)
        self.assertIn(pins.CURL[0], pins.FETCHERS)
        self.assertEqual(pins.CURL[1], "-q")  # -q is only honoured first


class FetchLayer(unittest.TestCase):
    """CI-pin-liveness-sites (#6515): the retry and the cache of the one fetch layer."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.file = os.path.join(self.dir.name, "x.pins")
        self.dest = os.path.join(self.dir.name, "out.bin")
        self.cache = os.path.join(self.dir.name, "cache")
        self.slept, self.now = [], [0.0]
        for name, fake in (("sleep", self.sleep), ("clock", lambda: self.now[0])):
            p = mock.patch.object(pins, name, fake)
            p.start()
            self.addCleanup(p.stop)

    def sleep(self, s):
        self.slept.append(s)
        self.now[0] += s

    def answer(self, script, module=pins):
        """attempt stand-in: url -> [(curl exit, HTTP status, bytes written or None)] in turn, the last repeating."""
        tried = []

        def fake(url, dest):
            tried.append(url)
            rc, code, data = script[url][min(tried.count(url), len(script[url])) - 1]
            if data is not None:
                pathlib.Path(dest).write_bytes(data)
            return rc, code
        p = mock.patch.object(module, "attempt", fake)
        p.start()
        self.addCleanup(p.stop)
        return tried

    def test_a_fetch_that_fails_twice_then_serves_passes(self):
        pathlib.Path(self.file).write_text("%s  alpha.bin  %s\n" % (HA, U1))
        tried = self.answer({U1: [(22, 618, None), (56, 200, b"part"), (0, 200, A)]})  # #6977's 618, then a reset
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            pins.fetch(self.file, "alpha.bin", self.dest)
        self.assertEqual((tried, self.slept), ([U1] * 3, [1, 2]))
        self.assertEqual(pathlib.Path(self.dest).read_bytes(), A)

    def test_a_hash_mismatch_fails_at_once_with_no_retry(self):
        pathlib.Path(self.file).write_text("%s  alpha.bin  %s\n%s  alpha.bin  %s\n" % (HA, U1, HA, U2))
        tried = self.answer({U1: [(0, 200, B), (0, 200, A)], U2: [(0, 200, A)]})
        self.assertRaisesRegex(pins.PinError, "hashes to %s, pinned %s" % (HB, HA),
                               pins.fetch, self.file, "alpha.bin", self.dest)
        self.assertEqual((tried, self.slept), ([U1], []))
        self.assertFalse(os.path.exists(self.dest))

    def test_a_mutant_that_retries_on_a_mismatch_fails_the_test_above(self):
        # The fetch layer's one rule that must never bend: rebuild pins.py with a mismatch retried (or
        # passed on to the next source) and the mismatch case above no longer fails.
        src = (ROOT / "tools/pins.py").read_text()
        cut = '                raise PinError("%s: %s from %s hashes to %s, pinned %s" % (p.where(), name, p.source, got, p.sha))\n'
        self.assertEqual(src.count(cut), 1)
        for name, new in {"retry the source": "                return fetch(path, name, dest)\n",
                          "ask the next source": "                continue\n"}.items():
            with self.subTest(name):
                mutant = type(pins)("pins_mutant")
                mutant.__file__ = str(ROOT / "tools/pins.py")
                exec(compile(src.replace(cut, new), "pins_mutant", "exec"), mutant.__dict__)
                mutant.sleep, mutant.clock = self.sleep, lambda: self.now[0]
                pathlib.Path(self.file).write_text("%s  alpha.bin  %s\n%s  alpha.bin  %s\n" % (HA, U1, HA, U2))
                self.answer({U1: [(0, 200, B), (0, 200, A)], U2: [(0, 200, A)]}, mutant)
                with mock.patch("sys.stdout", new_callable=io.StringIO):
                    mutant.fetch(self.file, "alpha.bin", self.dest)  # the mutant passes what the pin refused
                self.assertEqual(pathlib.Path(self.dest).read_bytes(), A)
                os.unlink(self.dest)

    def test_only_transport_and_come_back_statuses_are_retried(self):
        for rc, code, retried in [(7, 0, True), (28, 0, True), (56, 200, True), (22, 500, True), (22, 503, True),
                                  (22, 618, True), (22, 408, True), (22, 429, True), (22, 404, False),
                                  (22, 403, False), (22, 410, False),
                                  # Lens on #7025: only the transport allowlist retries; any other exit fails at once.
                                  (60, 0, False), (3, 0, False), (23, 200, False), (47, 301, False), (1, 0, False),
                                  (2, 0, False), (26, 0, False), (77, 0, False), (99, 0, False), (-9, 0, False)]:
            with self.subTest(rc=rc, code=code):
                self.assertEqual(pins.transient(rc, code), retried)

    def test_a_source_with_another_behind_it_falls_through_and_the_last_keeps_the_full_schedule(self):
        pathlib.Path(self.file).write_text("%s  alpha.bin  %s\n%s  alpha.bin  %s\n" % (HA, U1, HA, U2))
        tried = self.answer({U1: [(22, 503, None)], U2: [(22, 503, None)] * 8 + [(0, 200, A)]})
        with mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", new_callable=io.StringIO):
            pins.fetch(self.file, "alpha.bin", self.dest)
        self.assertEqual(tried, [U1] * 3 + [U2] * 9)  # #5470's 3 tries, then #5321's 9
        self.assertEqual(self.slept, [1, 2] + [1, 2, 4, 8, 16, 32, 64, 128])

    def test_a_404_moves_on_at_once_and_no_retry_starts_past_the_window(self):
        pathlib.Path(self.file).write_text("%s  alpha.bin  %s\n%s  alpha.bin  %s\n" % (HA, U1, HA, U2))
        tried = self.answer({U1: [(22, 404, None)], U2: [(28, 0, None)]})
        stall = pins.attempt

        def slow(url, dest):  # each try of the last source takes 300 s: the third would start past 600 s
            self.now[0] += 300 if url == U2 else 0
            return stall(url, dest)
        with mock.patch.object(pins, "attempt", slow), mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertRaisesRegex(pins.PinError, "did not download from any of its 2 sources",
                                   pins.fetch, self.file, "alpha.bin", self.dest)
        self.assertEqual(tried, [U1, U2, U2])
        self.assertEqual(self.slept, [1])
        self.assertIn("%s: curl exit 22, HTTP 404" % U1, err.getvalue())

    def test_a_cached_verified_file_is_used_with_no_network(self):
        pathlib.Path(self.file).write_text("%s  alpha.bin  %s\n" % (HA, U1))
        tried = self.answer({U1: [(0, 200, A)]})
        with mock.patch.dict(os.environ, {"PINS_CACHE": self.cache}), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            pins.fetch(self.file, "alpha.bin", self.dest)  # first fetch fills the cache
            self.assertEqual(pathlib.Path(self.cache, HA).read_bytes(), A)
            os.unlink(self.dest)
            pins.fetch(self.file, "alpha.bin", self.dest)
        self.assertEqual(tried, [U1])
        self.assertEqual(pathlib.Path(self.dest).read_bytes(), A)
        self.assertIn("alpha.bin: sha256 %s from the cache" % HA, out.getvalue())

    def test_a_cached_file_off_its_pin_is_dropped_and_fetched_afresh(self):
        pathlib.Path(self.file).write_text("%s  alpha.bin  %s\n" % (HA, U1))
        os.makedirs(self.cache)
        pathlib.Path(self.cache, HA).write_bytes(B)
        tried = self.answer({U1: [(0, 200, A)]})
        with mock.patch.dict(os.environ, {"PINS_CACHE": self.cache}), mock.patch("sys.stdout", new_callable=io.StringIO), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            pins.fetch(self.file, "alpha.bin", self.dest)
        self.assertEqual(tried, [U1])
        self.assertEqual(pathlib.Path(self.dest).read_bytes(), A)
        self.assertEqual(pathlib.Path(self.cache, HA).read_bytes(), A)
        self.assertIn("::warning::", err.getvalue())
        # A cache entry is never an authority: bytes from a source that miss the pin are not cached.
        os.unlink(pathlib.Path(self.cache, HA))
        self.answer({U1: [(0, 200, B)]})
        with mock.patch.dict(os.environ, {"PINS_CACHE": self.cache}):
            self.assertRaises(pins.PinError, pins.fetch, self.file, "alpha.bin", self.dest)
        self.assertEqual(os.listdir(self.cache), [])

    def test_a_cache_that_cannot_be_written_never_fails_the_fetch(self):
        pathlib.Path(self.file).write_text("%s  alpha.bin  %s\n" % (HA, U1))
        pathlib.Path(self.cache).write_bytes(b"a file, not a directory")
        self.answer({U1: [(0, 200, A)]})
        with mock.patch.dict(os.environ, {"PINS_CACHE": self.cache}), mock.patch("sys.stdout", new_callable=io.StringIO), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            pins.fetch(self.file, "alpha.bin", self.dest)
        self.assertEqual(pathlib.Path(self.dest).read_bytes(), A)
        self.assertIn("alpha.bin not cached", err.getvalue())

    def test_curl_retries_nothing_itself(self):
        self.assertFalse([x for x in pins.CURL if x.startswith("--retry")])
        self.assertEqual(pins.CURL[-2:], ["-w", "%{http_code}"])


class FetchOverHTTP(unittest.TestCase):
    """The layer through real curl against local servers (CI-hostcheck-fetch-retry #5321, -mirror-bound #5470,
    -mirror-wording #5525, ported from tests/test_hostcheck.py when the kernel moved onto pins.py)."""

    def fetch(self, answers, mirror=(404,), body=b"ok", pin=None, curlrc=None):
        servers = []
        for want in (mirror, answers):
            served = []

            class H(http.server.BaseHTTPRequestHandler):
                def do_GET(self, want=want, served=served):
                    code = want[min(len(served), len(want) - 1)]
                    served.append(code)
                    self.send_response(code)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *a):
                    pass

            srv = http.server.HTTPServer(("127.0.0.1", 0), H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            servers.append((srv, served))
        (m, m_served), (s, s_served) = servers
        try:
            with tempfile.TemporaryDirectory() as d:
                f = os.path.join(d, "k.pins")
                sha = pin or hashlib.sha256(body).hexdigest()
                # The pins name two https hosts; the stand-ins serve http on loopback, so each try's URL
                # is mapped to its stand-in and curl's protocol pin widened to http for this test alone.
                pathlib.Path(f).write_text("%s  k.deb  https://mirror.test/k.deb\n%s  k.deb  https://snapshot.test/k.deb\n"
                                           % (sha, sha))
                port = {"mirror.test": m.server_port, "snapshot.test": s.server_port}
                curl = [x.replace("=https", "=http") for x in pins.CURL]
                env = {"PATH": os.environ["PATH"]}
                if curlrc is not None:
                    pathlib.Path(d, ".curlrc").write_text(curlrc)
                    env.update(CURL_HOME=d, XDG_CONFIG_HOME=d, HOME=d)
                real = pins.attempt
                err = io.StringIO()
                with mock.patch.object(pins, "CURL", curl), mock.patch.object(pins, "sleep", lambda s: None), \
                        mock.patch.object(pins, "attempt", lambda u, dest: real("http://127.0.0.1:%d/k.deb" % port[u.split("/")[2]], dest)), \
                        mock.patch.dict(os.environ, env, clear=True), mock.patch("sys.stderr", err), \
                        mock.patch("sys.stdout", new_callable=io.StringIO):
                    try:
                        pins.fetch(f, "k.deb", os.path.join(d, "k.deb"))
                        rc = 0
                    except pins.PinError as e:
                        rc, err = 1, io.StringIO(err.getvalue() + str(e))
        finally:
            for srv, _ in servers:
                srv.shutdown()
                srv.server_close()
        return rc, s_served, err.getvalue(), m_served

    def test_an_outage_is_retried_and_a_404_is_not(self):
        rc, served, err, _ = self.fetch([503, 504, 618, 200])
        self.assertEqual((rc, served), (0, [503, 504, 618, 200]), err)
        rc, served, err, _ = self.fetch([404, 200])  # a moved pin is the PR's fault: no retry
        self.assertEqual((rc, served), (1, [404]), err)
        self.assertIn("HTTP 404", err)
        self.assertIn("did not download from any of its 2 sources", err)

    def test_the_mirror_first_falls_through_bounded_and_the_pin_decides(self):
        rc, served, err, mirror = self.fetch([200], mirror=[200])
        self.assertEqual((rc, mirror, served), (0, [200], []), err)
        rc, served, err, mirror = self.fetch([200], mirror=[503, 200])  # the mirror's own retry
        self.assertEqual((rc, mirror, served), (0, [503, 200], []), err)
        rc, served, err, mirror = self.fetch([200], mirror=[503])  # 3 tries, then the snapshot
        self.assertEqual((rc, mirror, served), (0, [503] * 3, [200]), err)
        rc, served, err, mirror = self.fetch([503, 504, 502, 200], mirror=[500])  # the last keeps the full schedule
        self.assertEqual((rc, mirror, served), (0, [500] * 3, [503, 504, 502, 200]), err)
        # Bytes off the pin fail, from whichever host, and no other source is tried.
        rc, served, err, mirror = self.fetch([200], mirror=[200], pin="0" * 64)
        self.assertEqual((rc, mirror, served), (1, [200], []), err)
        self.assertIn("hashes to", err)
        rc, served, err, mirror = self.fetch([200], mirror=[404], pin="0" * 64)
        self.assertEqual((rc, mirror, served), (1, [404], [200]), err)

    def test_a_certificate_that_does_not_verify_is_tried_once(self):
        # Lens on #7025: curl exit 60 is not transport, so the full schedule never runs on it.
        with tempfile.TemporaryDirectory() as d:
            key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
            made = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                                   "-out", crt, "-days", "1", "-subj", "/CN=127.0.0.1"], capture_output=True)
            self.assertEqual(made.returncode, 0, made.stderr)
            hits = []

            class H(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    hits.append(1)
                    self.send_response(200)
                    self.end_headers()

                def log_message(self, *a):
                    pass

            srv = http.server.HTTPServer(("127.0.0.1", 0), H)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, key)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                tries = []
                real = pins.attempt
                with mock.patch.object(pins, "sleep", lambda s: None), \
                        mock.patch.object(pins, "attempt", lambda u, dest: tries.append(real(u, dest)) or tries[-1]), \
                        mock.patch.dict(os.environ, {"PATH": os.environ["PATH"], "HOME": d}, clear=True), \
                        mock.patch("sys.stderr", io.StringIO()):
                    ok = pins.download("https://127.0.0.1:%d/k.deb" % srv.server_port, os.path.join(d, "out"))
            finally:
                srv.shutdown()
                srv.server_close()
        self.assertFalse(ok)
        self.assertEqual(tries, [(60, 0)])
        self.assertEqual(hits, [])

    def test_curl_reads_no_curlrc(self):
        # #5525: a .curlrc asking to retry every error would retry a 404 mirror; -q first ignores it.
        rc, served, err, mirror = self.fetch([200], mirror=[404, 200], curlrc="retry-all-errors\nretry = 5\n")
        self.assertEqual((rc, mirror, served), (0, [404], [200]), err)
        # The same .curlrc does reach a curl without -q, so the case above tests -q, not the file.
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, ".curlrc").write_text("bogus-option-from-curlrc\n")
            env = {"PATH": os.environ["PATH"], "CURL_HOME": d, "XDG_CONFIG_HOME": d, "HOME": d}
            read = subprocess.run(["curl", "-sS", "--version"], env=env, capture_output=True, text=True)
            skipped = subprocess.run(["curl", "-q", "-sS", "--version"], env=env, capture_output=True, text=True)
        self.assertIn("bogus-option-from-curlrc", read.stderr)
        self.assertEqual(skipped.returncode, 0, skipped.stderr)


class Live(unittest.TestCase):
    def check(self, text, table):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        f = os.path.join(d.name, "l.pins")
        pathlib.Path(f).write_text(text)

        def fake(url, dest):
            if url not in table:
                return False
            pathlib.Path(dest).write_bytes(table[url])
            return True
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            return [p.replace(f, "l.pins") for p in pins.live([f], fake)]

    def test_all_live(self):
        z = zipped("x/lib.so", B)
        text = "%s  w.whl  %s\n%s  lib.so  w.whl:x/lib.so\n%s  a  %s\n%s  a  %s\n" % (
            hashlib.sha256(z).hexdigest(), U1, HB, HA, "https://e.org/a", HA, U2)
        self.assertEqual(self.check(text, {U1: z, "https://e.org/a": A, U2: A}), [])

    def test_each_dead_or_changed_source_is_named(self):
        z = zipped("x/lib.so", B)
        hz = hashlib.sha256(z).hexdigest()
        text = "%s  w.whl  %s\n%s  lib.so  w.whl:x/lib.so\n%s  gone.so  w.whl:x/gone.so\n%s  a  %s\n%s  a  %s\n" % (
            hz, U1, HA, HA, HA, "https://e.org/a", HA, U2)
        got = self.check(text, {U1: z, "https://e.org/a": B})
        self.assertEqual(got, [
            "l.pins:2: lib.so from w.whl:x/lib.so now hashes to %s, pinned %s" % (HB, HA),
            "l.pins:3: gone.so: \"There is no item named 'x/gone.so' in the archive\"",
            "l.pins:4: a from https://e.org/a now hashes to %s, pinned %s" % (HB, HA),
            "l.pins:5: a no longer downloads from %s" % U2,
        ])

    def test_a_dead_zip_names_its_members(self):
        text = "%s  w.whl  %s\n%s  lib.so  w.whl:x/lib.so\n" % (HA, U1, HB)
        self.assertEqual(self.check(text, {}), ["l.pins:1: w.whl no longer downloads from %s" % U1,
                                                "l.pins:2: lib.so: its zip w.whl did not download with its "
                                                "pinned bytes"])
        self.assertEqual(self.check("%s  w.whl  %s\n%s  lib.so  w.whl:x/lib.so\n" % (HA, U1, HB), {U1: A}),
                         ["l.pins:2: lib.so: File is not a zip file"])

    def test_a_zip_that_misses_its_pin_is_never_opened(self):
        z = zipped("x/lib.so", B)
        text = "%s  w.whl  %s\n%s  lib.so  w.whl:x/lib.so\n" % (HA, U1, HB)
        with mock.patch.object(pins.zipfile, "ZipFile", side_effect=AssertionError("opened")):
            got = self.check(text, {U1: z})
        self.assertEqual(got, ["l.pins:1: w.whl from %s now hashes to %s, pinned %s" % (U1, hashlib.sha256(z).hexdigest(), HA),
                               "l.pins:2: lib.so: its zip w.whl did not download with its pinned bytes"])

    def test_a_member_past_the_bound_is_refused_whatever_its_header_says(self):
        z = zipped("x/lib.so", B * 4)
        hz = hashlib.sha256(z).hexdigest()
        text = "%s  w.whl  %s\n%s  lib.so  w.whl:x/lib.so\n" % (hz, U1, hashlib.sha256(B * 4).hexdigest())
        self.assertEqual(self.check(text, {U1: z}), [])
        with mock.patch.object(pins, "MEMBER_MAX", len(B) * 4 - 1):
            self.assertEqual(self.check(text, {U1: z}), ["l.pins:2: lib.so: x/lib.so is over %d bytes" % (len(B) * 4 - 1)])
        # A deflated member that expands past the bound (a zip bomb) stops at the bound.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as w:
            w.writestr("x/lib.so", b"\0" * (3 << 20))
        bomb = buf.getvalue()
        self.assertLess(len(bomb), 1 << 16)
        with mock.patch.object(pins, "MEMBER_MAX", 1 << 20):
            got = self.check("%s  w.whl  %s\n%s  lib.so  w.whl:x/lib.so\n" % (hashlib.sha256(bomb).hexdigest(), U1, HB),
                             {U1: bomb})
        self.assertEqual(got, ["l.pins:2: lib.so: x/lib.so is over %d bytes" % (1 << 20)])

    def test_an_unreadable_pin_file_is_a_problem(self):
        got = self.check("not a pin\n", {})
        self.assertEqual(len(got), 1)
        self.assertRegex(got[0], r"^l\.pins: unreadable: l\.pins:1: ")


class Repository(unittest.TestCase):
    """CI-pin-liveness-4: the repository's pins and download sites."""

    def test_every_tracked_pin_file_parses(self):
        tracked = pins.tracked()
        for f in ("tools/fetch.pins", "broker/cmd/agentos-vision/models.pins", "broker/drone/sitl/ardupilot.pin"):
            self.assertIn(f, tracked)
        for f in tracked:
            with self.subTest(f=f):
                self.assertTrue(pins.load(ROOT / f), f)  # so live checks every one

    def test_every_direct_fetch_is_exempt_site_for_site(self):
        kinds = pins.scanned()
        for f in (".github/workflows/formal.yml", ".github/actions/scope/action.yml", "image/build.sh",
                  "tools/board.py", "image/mkosi/mkosi.extra/usr/lib/agentos/health"):
            self.assertIn(f, kinds)  # workflows, actions, scripts with and without an extension, Python
        self.assertNotIn("tools/pins.py", kinds)
        # CI-pin-build-isolation (#6706): a tracked requirements file is read for option lines.
        for f in ("tests/requirements.txt", "tests/requirements-browser.txt"):
            self.assertEqual(kinds.get(f), "requirements", f)
        self.assertNotIn("broker/clerk/header/requests.txt", kinds)
        found = {f: n for f, n in ((f, pins.fetch_sites(ROOT / f, k)) for f, k in kinds.items()) if n}
        listed = {f: v[0] for f, v in pins.FETCH_EXEMPT.items()}
        self.assertEqual(found, listed, "fetch through tools/pins.py, or exempt the file in FETCH_EXEMPT with its count and why; a hashed "
                         "pip install also needs --only-binary=:all: or --no-build-isolation, a requirements file "
                         "only plain `name==version --hash=sha256:...` lines, and no PIP_* variable may be set")
        self.assertNotIn(".github/workflows/formal.yml", found)

    def test_the_tlc_pin_is_the_one_vectors_py_checks(self):
        src = (ROOT / "broker/kernel/formal/vectors.py").read_text()
        want = re.search(r'^JAR_SHA256 = "([0-9a-f]{64})"$', src, re.M).group(1)
        self.assertEqual(pins.sources(ROOT / "tools/fetch.pins", "tla2tools.jar")[0].sha, want)
        self.assertIn("tools/pins.py fetch tools/fetch.pins tla2tools.jar",
                      (ROOT / ".github/workflows/formal.yml").read_text())

    def test_the_liveness_workflow_runs_daily_over_every_pin(self):
        w = (ROOT / ".github/workflows/pin-liveness.yml").read_text()
        self.assertRegex(w, r'\n  schedule:\n    - cron: "\d+ \d+ \* \* \*"\n')
        self.assertIn("\n        run: python3 -I tools/pins.py live\n", w)
        self.assertNotIn("pull_request", w)
        self.assertIn("\npermissions:\n  contents: read\njobs:\n", w)
        self.assertEqual(w.count("permissions:"), 1)
        for f in ("tools/fetch.pins", "tools/pins.py", ".github/workflows/pin-liveness.yml"):
            self.assertNotIn("weekly", (ROOT / f).read_text(), f)  # the schedule above is daily
        self.assertIn(" downloads every\n# source daily ", (ROOT / "tools/fetch.pins").read_text())


class Sites(unittest.TestCase):
    """CI-pin-liveness-fu item 2: fetch sites are found by structure, not by a line pattern."""

    def test_each_shell_bypass_is_a_site(self):
        for text in ["curl -o f https://e.org/f", "/usr/bin/curl -o f u", "curl\\\n  -o f u", "x=curl; $x -o f u",
                     "X=\"/usr/bin/wget\"\n\"$X\" u", "$(command -v curl) u", "a|xargs -n1 curl", "sudo aria2c u",
                     "python3 -c 'import urllib.request as r; r.urlopen(u)'",
                     "gh release download v1 -R o/r", "gh release \\\n  download v1", "echo ok; `curl u`",
                     "# a comment ending in a backslash \\\ncurl -o f u", "curl \\\n# c\n -o f u",
                     'cu""rl -o f u', "cu''rl u", "c\\url -o f u", "exec 3<>/dev/tcp/e.org/80", "cu\\\nrl u"]:
            with self.subTest(text=text):
                self.assertGreater(pins.text_sites(text), 0)

    def test_plain_text_is_not_a_site(self):
        for text in ["libcurl-dev --with-curl curl.h curly", "pins.py fetch f n d",
                     "import urllib.parse", "git release-download"]:
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 0)

    def test_sites_are_counted_so_a_new_one_in_an_owed_file_shows(self):
        self.assertEqual(pins.text_sites("curl a\nwget b\n# curl c\ncurl d; curl e\n"), 5)
        # A comment line is read: it may sit inside a quoted string or heredoc, where shell expands it.
        self.assertEqual(pins.text_sites('x="\n# $(curl -o f u)"\n'), 1)

    def test_every_yaml_scalar_is_read_with_escapes_decoded(self):
        wf = ("on: push\njobs:\n  j:\n    steps:\n      - run: |\n          echo hi\n"
              "          # curl in a comment\n      - run: \"\\x63url u\"\n"
              "      - uses: a/b@0\n        with:\n          script: wget u\n        env:\n          C: curl\n")
        self.assertEqual(pins.yaml_sites(wf), 4)  # the run block's `# curl` line is read too
        self.assertEqual(pins.yaml_sites("a: &x curl u\nb: *x\n"), 2)  # an alias is read where it is used
        self.assertEqual(pins.yaml_sites("a: curl u\na: echo\n"), 1)    # a duplicate key hides nothing
        bomb = "a: &a [curl u]\n" + "".join("%s: &%s [*%s, *%s]\n" % (c, c, p, p) for p, c in zip("abcdefghijklmnopqrst", "bcdefghijklmnopqrstu"))
        self.assertEqual(pins.yaml_sites(bomb), (1 << 21) - 1)  # every use counted, from a memo: linear time

    def test_python_imports_strings_and_runs(self):
        cases = {
            "import urllib.request\n": 1, "from urllib import request\n": 1, "from urllib.request import urlopen\n": 1,
            "import requests, os\n": 1, "import http.client as h\n": 1, "import urllib.parse\nimport urllib.error\n": 0,
            "from . import requests\n": 0,
            'c = "curl"\nsubprocess.run([c, u])\n': 1, 'subprocess.run(["/usr/bin/wget", u])\n': 1,
            'os.system("x=1; curl -o f " + u)\n': 1, 'subprocess.check_call("gh release download v1", shell=True)\n': 1,
            'def f():\n    """Wraps curl."""\n': 0, 'print("curl u")\n': 1,
            'import subprocess as sp\nsp.run("curl -o f u", shell=True)\n': 1,
            'from subprocess import check_output as co\nco("wget u", shell=True)\n': 1,
            'cmd = "curl -o f u"\nsubprocess.run(cmd, shell=True)\n': 1, 'x = f"curl {u}"\n': 1,
            '__import__("urllib.request")\n': 1,
            "from http import client\nclient.HTTPSConnection(h)\n": 1, 'subprocess.run([b"curl", u])\n': 1,
            'subprocess.run(b"wget u", shell=True)\n': 1, '"""curl u | sh"""\nimport os\nos.system(__doc__)\n': 1,
        }
        for text, n in cases.items():
            with self.subTest(text=text):
                self.assertEqual(pins.py_sites(text), n)
        self.assertRaises(SyntaxError, pins.py_sites, "def (:\n")

    def test_a_file_is_read_by_its_kind(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        f = pathlib.Path(d.name) / "s"
        f.write_text("#!/bin/sh\ncurl u\n")
        self.assertEqual(pins.fetch_sites(f, "text"), 1)
        f.write_text("import requests\n")
        self.assertEqual(pins.fetch_sites(f, "python"), 1)


class FollowUp2(unittest.TestCase):
    """CI-pin-liveness-fu2 (#6549)."""

    def test_the_reader_and_its_test_are_gate_files(self):
        # FETCH_EXEMPT can grow, and this test holds every other file to no direct fetch: each changes only with a
        # Security accept (`premerge.py --needs-mark` prints `mark` for the files mark_paths returns).
        for f in ("tools/pins.py", "tests/test_pins.py"):
            self.assertEqual(premerge.mark_paths([f]), [f], f)
        for f in ("tools/pins.pyc", "tests/test_pins_x.py", "tools/fetch.pins"):
            self.assertEqual(premerge.mark_paths([f]), [], f)

    def test_python_reach_by_attribute_or_dynamic_import(self):
        cases = {
            "import urllib\nurllib.request.urlopen(u)\n": 1, "import urllib.parse\nurllib.request.urlopen(u)\n": 1,
            '__import__("urllib").request.urlopen(u)\n': 1,  # a runtime import as a chain base (L3 3 on #6630)
            'import importlib\nimportlib.import_module("urllib").request.urlopen(u)\n': 1,
            '__import__("urllib.parse").request.urlopen(u)\n': 1,  # __import__ returns the top package
            "import urllib as x\nx.request.urlopen(u)\nx.request.Request(v)\n": 1,  # once per file per module
            "import http\nhttp.client.HTTPSConnection(h)\nimport urllib\nurllib.request.urlopen(u)\n": 2,
            "import urllib.request\nurllib.request.urlopen(u)\nurllib.request.Request(u)\n": 1,  # the import only
            "from urllib import request as rq\nrq.urlopen(u)\n": 1,
            "import urllib\nurllib.parse.quote(u)\n": 0, "requests = []\nrequests.append(1)\n": 0,
            'out = {"requests": []}\n': 0, "self.urllib.request.x\n": 0,
            'importlib.import_module("requests")\n': 1, 'import_module("urllib3.util")\n': 1,
            '__import__("http.client")\n': 1, 'importlib.import_module("json")\n': 0,
            # An import nested deeper than its use still binds it (L3 1 on #6593).
            "if True:\n    try:\n        import urllib\n    except ImportError:\n        pass\nr = urllib.request\nr.urlopen(x)\n": 1,
            "try:\n    if True:\n        import urllib\nexcept ImportError:\n    urllib = None\nu = urllib.request\n": 1,
            "from importlib import import_module as im\nim('requests')\n": 1, "import xmlrpc.client\n": 1,
            # Every binding of a name is resolved, not the last (Potency R3 on #6593).
            "import urllib as u\ndef f():\n    import os as u\nu.request.urlopen(1)\n": 1,
        }
        for text, n in cases.items():
            with self.subTest(text=text):
                self.assertEqual(pins.py_sites(text), n)

    def test_package_manager_fetches_their_own_check_misses(self):
        for text in ["pip install foo==1", "python3 -m pip install x", '"$V/bin/pip" -q install x', "pip3.12 download x",
                     "cd d && pip install -r r.txt", "npm install x", "npm i", "yarn add x", "pnpm dlx x", "npx foo",
                     "sudo npx foo", "GOSUMDB=off go install x@v1", "GONOSUMDB=x go get y", "GOFLAGS=-insecure go get x",
                     "export GOPRIVATE=x", "GOINSECURE=x go mod download",
                     "pip install foo==1  # TODO: --require-hashes once #6588 lands", "time npx foo",
                     "timeout 60 npx foo", "nohup npx foo", "xargs npx foo", "nice -n 5 npx foo", "yarn install",
                     "pnpm install", "npm install evil --frozen-lockfile", "npm i x --immutable",
                     "yarn add evil --frozen-lockfile", "pnpm add evil --frozen-lockfile", "yarn",
                     # No flag is credited to yarn or pnpm: yarn 1 ignores --immutable (L3 2, Potency 2 on #6593).
                     "yarn install --immutable", "yarn install --frozen-lockfile", "pnpm i --frozen-lockfile",
                     # Comment and flag tests read raw words, not basenames (L3 1, Potency 1 on #6593).
                     "TMPDIR=/tmp/#c pip install foo", "HOME=/tmp/#x pip install foo",
                     "pip install --index-url https://h/--require-hashes foo",
                     "sudo -u bob npx foo", "timeout -s KILL 60 npx foo", "xargs -I % npx foo %",
                     # Fail closed (step back on #6593): a `#` word never hides a name, and no credit is read
                     # from a line whose quotes or backslashes move a word, command or comment boundary.
                     'X="a #b" pip install foo', "X='a #b' pip install foo", 'X="a #b" npx foo',
                     "pip --cache-dir '#d' install foo", "npm --prefix '#p' install evil", "# pip install foo",
                     'env "A=;"tar npx foo', 'pip install foo "x --require-hashes"',
                     "pip install foo\\ --require-hashes", "pip install --require-hashes foo 'x",
                     # Deny by default (Security and L3 on #6630): every manager word the broad split finds counts
                     # unless a whole word is a known-safe form; an option can take no credit word as its value.
                     "pip install --log --require-hashes foo", "pip install --no-binary --require-hashes foo",
                     "npm in foo", "npm isntall foo", "npm it", "npm update", "npm up evil", "npm init vite",
                     "npm create vite", "{npm,install,foo}", "{pip,install,foo}", "{npx,cowsay}", "npx${IFS}cowsay",
                     "npm${IFS}install foo", "python3 -mpip install foo", "pip wheel foo", "pip3 wheel -w d evil",
                     "P=pip; $P install evil", "N=npx; $N evil", "{pip,} install evil", "tar -I npx -xf a.tar",
                     "echo ok  # npx foo", "npm ci evil", "npm ci $X", "pip install --require-hashes foo",
                     "tar x $n/bin/npx", "pip install -r --require-hashes",
                     # L3 and Security on #6630 at b77d7006: no credit for a `-r` URL (its hashes are the
                     # server's), a tar that may run a program, or a glob; names glued to options and variants count.
                     "pip install --require-hashes -r https://evil.example/r.txt",
                     "pip install --require-hashes --requirement=https://evil.example/r.txt",
                     "pip install --require-hashes -r r.txt -r https://x/y", "/usr/bin/pi[p] install evil",
                     "/usr/local/bin/pi? install evil", "/usr/bin/pip* install evil", "tar cIf yarn o.tar f",
                     "tar -cf o.tar -Iyarn f", "env -Syarn", "env -Snpx", "yarnpkg add x", "pip-3.12 install x",
                     "pip-3 install x", "node /usr/lib/node_modules/npm/bin/npm-cli.js install foo", "node yarn.js",
                     "tar xIf npx a.tar", 'tar --to-command=x -xf a "$n/bin/npx"',
                     "pi[p] install --require-hashes -r r.txt",
                     # L3 on #6630 at 970041e7: `name@version` and corepack count; neither earns credit.
                     "yarn@1.22.22 add x", "npm@10 ci", "corepack enable", "pip@x install --require-hashes -r r.txt",
                     # Security on #6630 at 970041e7: make's `@`, `+` and `-` recipe prefixes hide no name or
                     # fetcher, and a manager path handed to another command earns no credit.
                     "\t@yarn install", "\t@npm install evil", "\t@pip install foo", "\t+yarn add evil",
                     "\t@-yarn add x", "\t@curl -o x https://h/x", "\t+wget x", 'cp() { "$@"; }\ncp yarn add evil',
                     'cp() { "$@"; }\ntar x "$n/bin/npx"', 'function tar { :; }\ntar x "$n/bin/npx"',
                     'alias tar=x\ntar x "$n/bin/npx"', '. ./lib.sh\ntar x "$n/bin/npx"',
                     'source lib.sh\ntar x "$n/bin/npx"', "tar x npx", "echo npm", "\t@pi[p] install x", "tar -cf o.tar -Ipi[p] f",
                     # Step back on #6630 at 896bcf5a (L3 and Security): no file-tool credit, since a path given to
                     # a file tool can be printed into a shell, renamed and run, or run by a redefined tool.
                     "echo /usr/bin/pip install evil | bash", "echo /n/npx evil | sh",
                     "echo /usr/bin/npm i evil > s.sh; sh s.sh", "cp /usr/bin/npx ./x && ./x evil",
                     "mv /n/pip /n/q; /n/q install evil", "tar xOf a.tar /n/npx | sh",
                     'eval cp\\(\\)\\ \\{\\ \\"\\$@\\"\\;\\ \\}\ncp /usr/bin/yarn add evil',
                     "cp ./node_modules/.bin/yarn add evil",  # b.sh, run after a.sh's `cp() { "$@"; }` and `export -f cp`
                     "PATH=./shim:$PATH\ncp ./node_modules/.bin/yarn add evil", "tar 'x' \"$n/bin/npx\""]:
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 1)
        # L3 on #6630 at aae15ad0: a static expansion hides no name (parameter defaults and other operands,
        # brace lists and sequences, nested too, and empty substitutions), for fetchers as for managers.
        for text in ["${X:-npm} install evil", '"${X:-npm}" install evil', "${X-npm} install evil", "{n,}pm i evil",
                     "n{p,}m i evil", "{np,x}m i evil", "p{i,}p install evil", "${C:-curl} https://e",
                     "cu{r,}l -o x https://e", "n$()pm i", "n``pm i", '"${X:-npm i}" evil', "${X:=pip} install x",
                     "${X:+wget} x", "${X/#/npm} i", "${A:-${B:-yarn}} add x", "{n..n}pm i",
                     # Thread qb76so on eebc2d80: an unset variable, a substitution that prints nothing, an empty
                     # `$''` or `$""` and an ANSI-C escape each glue a name, and bash runs it.
                     "n${X}pm i x", "n$X\"\"pm i x", "n$(true)pm i x", "n`true`pm i x", "n$''pm i x", 'n$""pm i x',
                     "$'\\x6e'pm i x", "$'\\156\\160\\155' i x", "c${X}url https://e", "$'\\x63url' https://e"]:
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 1)
        self.assertEqual(pins.yaml_sites("steps:\n  - run: ${X:-npm} install evil\n"), 1)
        # L3 fix-list on #6630 at caf4aa66: a subscripted unset variable and an Actions expression that renders
        # empty each glue the words around them.
        for text in ["n${X[0]}pm i evil", "n${X[@]}pm i evil", "n${X[*]}pm i evil", "n$'\\0'pm i evil",
                     "n$'\\x00'pm i evil", "n${X~}pm i evil", "n${X~~}pm i evil", "n${X@U}pm i evil", "n${X,,}pm i evil",
                     "n${X^^}pm i evil"]:
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 1)
        for text in ["n${{ '' }}pm i evil", "n${{ toJSON('') }}pm i evil", "n${{ github.x }}pm i evil"]:
            with self.subTest(text=text):
                self.assertEqual(pins.yaml_sites('steps:\n  - run: "%s"\n' % text), 1)
        self.assertEqual(pins.yaml_sites("steps:\n  - run: echo ${{ github.sha }}\n"), 0)
        # Security fix-list on #6630 at caf4aa66: past the cap a line is refused, never counted, and a repeated
        # reading is kept once, so `{a,a}` repeats stay linear.
        with self.assertRaisesRegex(pins.PinError, "more than 256 readings"):
            pins.text_sites("x{a,b}" * 9)
        start = time.monotonic()
        self.assertEqual(pins.text_sites("{a,a}" * 200 + " ${X:-${Y:-${Z:-q}}}" * 3), 0)
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(pins.text_sites("n$(:)pm i"), 1)
        # L3 pre-probe on #6630 at eebc2d80: an Actions expression renders its literals before shell runs.
        for run in ["${{ 'n' }}pm install evil", "${{ format('{0}pm', 'n') }} i", "${{ 'n' }}${{ 'p' }}m i",
                    "${{ x && 'n' || 'q' }}pm i", "${{ fromJSON('\"\\u006epm\"') }} i", "c${{ 'u' }}rl https://e"]:
            with self.subTest(run=run):
                self.assertGreaterEqual(pins.yaml_sites("steps:\n  - run: " + run + "\n"), 1)
        for run in ["${{ github.event_name == 'npm' }}", "${{ hashFiles('npm.lock') }}", "${{ matrix.os }}pm",
                    "${{ startsWith(github.ref, 'pip') && 'x' }}"]:
            with self.subTest(run=run):
                self.assertEqual(pins.gh_sites("run: " + run), 0)
        self.assertEqual(pins.text_sites("n$(curl x)pm i"), 2)  # the substitution's own fetcher, and the glued npm
        for text in ["${X:-default} run", "echo {a,b}", "${X%.sh}", "{ echo; }", "echo $HOME ${X} $(date)",
                     "echo $'a\\tb'"]:
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 0)
        # Security 2(b) on #6630: a job's BASH_ENV script can redefine `cp` for every bash run step.
        self.assertEqual(pins.yaml_sites("jobs:\n  j:\n    env:\n      BASH_ENV: ./ci/fns.sh\n    steps:\n"
                                         "      - run: cp ./node_modules/.bin/yarn add evil\n"), 1)
        for text in ['tar x "$n/bin/npx" "$n/bin/npm"', "tar x $n/bin/npx; mv $n/bin/npx q; q evil",
                     'tar -xJf "$w/n.tar.xz" --strip-components=1 -C usr/local "$n/bin/npm" "$n/bin/npx"']:
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 2)
        for text in ["corepack yarn@1 add x", "corepack pnpm@8 i"]:  # corepack and the manager it runs
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 2)
        # CI-pin-build-isolation (#6706): a hashed install that may build an sdist in an isolated env fetches
        # its build backend unhashed, so it earns no credit (tests/test_zz_pip_build_isolation.py).
        for text in ["pip install --require-hashes -r r.txt", "python -m pip install --no-deps --require-hashes \\\n  -r r.txt",
                     'pip install --require-hashes -r "$R"', 'pip install --only-binary :all: --require-hashes -r "$R"']:
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 1)
        for text in ["pip install --no-build-isolation --require-hashes -r requirements.txt",
                     "python -m pip install --no-deps --only-binary=:all: --require-hashes \\\n  -r requirements.txt",
                     "npm ci --ignore-scripts", "go install x@v1.2.3", "go mod download",
                     "pip list", "GOSUMDB=sum.golang.org go get x", "set -o pipefail", "pipx run x", "cat npm.log",
                     'pip install --only-binary :all: --require-hashes -r "requirements.txt"', "pip show x",
                     "python -m pip install --no-deps --only-binary=:all: --require-hashes -r tests/requirements.txt"]:
            with self.subTest(text=text):
                self.assertEqual(pins.text_sites(text), 0)
        self.assertEqual(pins.py_sites('subprocess.run("pip install x", shell=True)\n'), 1)


if __name__ == "__main__":
    unittest.main()


class GitPins(unittest.TestCase):
    """CI-pin-liveness-sites (#6515): a source tree pinned by git commit, the class build scripts clone."""
    C = "e577777c308f6c87e5da3056239231a8fc147cb2"

    def test_a_git_pin_parses_with_or_without_a_tag(self):
        got = pins.parse("f", "%s  ot  git+https://github.com/o/r\n%s  ap  git+https://g.org/A/b.git@refs/tags/Copter-4.7.2\n"
                         % (self.C, self.C))
        self.assertEqual([(p.sha, p.source) for p in got],
                         [(self.C, "git+https://github.com/o/r"), (self.C, "git+https://g.org/A/b.git@refs/tags/Copter-4.7.2")])

    def test_a_malformed_git_pin_fails(self):
        for line in ["%s  r  git+https://g.org/o/r" % HA,                  # a sha256, not a commit
                     "%s  r  git+https://g.org/o/r" % self.C.upper(),
                     "%s  r  git+http://g.org/o/r" % self.C,
                     "%s  r  git+https://u@g.org/o/r" % self.C,
                     "%s  r  git+https://g.org/o/r@main" % self.C,         # a branch moves; only a tag is named
                     "%s  r  git+https://g.org/o/r@refs/heads/main" % self.C,
                     "%s  r  git+https://g.org" % self.C,
                     "%s  r  https://g.org/o/r" % self.C]:                 # a URL pin needs a sha256
            with self.subTest(line=line):
                self.assertRaises(pins.PinError, pins.parse, "f", line + "\n")

    def test_fetch_and_verify_refuse_a_git_pin(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "x.pins")
            pathlib.Path(f).write_text("%s  r  git+https://g.org/o/r\n" % self.C)
            pathlib.Path(d, "out").write_bytes(A)
            with mock.patch.object(pins, "download", side_effect=AssertionError("downloaded")):
                self.assertRaisesRegex(pins.PinError, "is a git commit", pins.fetch, f, "r", os.path.join(d, "o"))
            self.assertRaisesRegex(pins.PinError, "is a git commit", pins.verify, f, "r", os.path.join(d, "out"))
            run = lambda *a: subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "pins.py"), *a],
                                            capture_output=True, text=True)
            self.assertEqual(run("get", f, "r").stdout, self.C + "\n")
            self.assertEqual(run("source", f, "r").stdout, "git+https://g.org/o/r\n")

    def test_names_prints_each_name_once_in_order(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "x.pins")
            pathlib.Path(f).write_text("%s  b  %s\n%s  b  %s\n%s  a  %s\n" % (HA, U1, HA, U2, HB, U1))
            r = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "pins.py"), "names", f],
                               capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout), (0, "b\na\n"))

    def test_live_hands_a_git_pin_to_git_and_names_its_failure(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "x.pins")
            pathlib.Path(f).write_text("%s  r  git+https://g.org/o/r\n%s  a  %s\n" % (self.C, HA, U1))
            seen = []

            def fetcher(url, dest):
                pathlib.Path(dest).write_bytes(A)
                return True
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                ok = pins.live([f], fetcher, lambda s, c: seen.append((s, c)))
                bad = pins.live([f], fetcher, lambda s, c: "does not serve commit %s" % c)
            self.assertEqual(seen, [("git+https://g.org/o/r", self.C)])
            self.assertEqual(ok, [])
            self.assertEqual(bad, ["%s:1: r: git+https://g.org/o/r does not serve commit %s" % (f, self.C)])

    def test_git_check_against_a_real_repository(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"GIT_CONFIG_NOSYSTEM": "1", "HOME": d, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid",
                   "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.invalid"}
            git = lambda *a: subprocess.run(["git", "-C", d + "/r", *a], env={**os.environ, **env}, check=True,
                                            capture_output=True, text=True).stdout.strip()
            subprocess.run(["git", "init", "-q", d + "/r"], check=True, env={**os.environ, **env})
            git("commit", "-q", "--allow-empty", "-m", "one")
            one = git("rev-parse", "HEAD")
            git("tag", "-a", "-m", "v1", "v1")
            git("commit", "-q", "--allow-empty", "-m", "two")
            two = git("rev-parse", "HEAD")
            # https://g.test/o/r is this local repository, for the git that git_check runs.
            cfg = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "url.%s/r.insteadOf" % d,
                   "GIT_CONFIG_VALUE_0": "https://g.test/o/r"}
            with mock.patch.dict(os.environ, {**env, **cfg}):
                self.assertIsNone(pins.git_check("git+https://g.test/o/r", two))
                self.assertIsNone(pins.git_check("git+https://g.test/o/r@refs/tags/v1", one))  # peeled
                self.assertEqual(pins.git_check("git+https://g.test/o/r@refs/tags/v1", two),
                                 "refs/tags/v1 names %s, pinned %s" % (one, two))
                self.assertEqual(pins.git_check("git+https://g.test/o/r@refs/tags/v2", two),
                                 "refs/tags/v2 names None, pinned %s" % two)
                self.assertRegex(pins.git_check("git+https://g.test/o/r", "1" * 40), "^does not serve commit 1{40}: ")
