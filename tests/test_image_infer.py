"""INFER-image (#3655; briefs/INFER-SVC.md E2): the image ships llama-server built from the pinned
llama.cpp source and the pinned Apache-2.0 embedding model, both checked by SHA-256 at build, with
their licence texts, the agentos-infer user, and agentosd's -infer-* flags naming the installed
model and its pin, while -infer itself stays off until a retrieve row consumes the service (D-230).
The booted image runs the real test on the installed files (image/ci_boot.sh, INFER).

Kept apart from tests/test_image.py, which several open PRs edit (D-111)."""
# REQ: PLN-7, RES-2, RES-3
import pathlib
import re
import struct
import shutil
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _nogit_bg import git_env, setUpModule, tearDownModule  # noqa: E402,F401

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMG = ROOT / "image"
MK = IMG / "mkosi"
UNIT = MK / "mkosi.extra/usr/lib/systemd/system/agentosd.service"
SYSUSERS = MK / "mkosi.extra/usr/lib/sysusers.d/agentos-setup.conf"
PINS = ROOT / "broker/cmd/agentos-infer/llama.pins"
MODEL = "/usr/lib/agentos/infer/Qwen3-Embedding-0.6B-Q8_0.gguf"
SERVER = "/usr/lib/agentos/infer/llama-server"
HEX = re.compile(r"^[0-9a-f]{64}$")


def git_dir_changes(s, iso):
    """The lines from after the script's GIT_DIR export through the cmake configure that name GIT_DIR
    or run env, so an unset, reassignment, env -u or an environment-clearing env -i in that span is
    found (#5622, #5643, IMG-2)."""
    start = s.index(iso) + len(iso)
    end = s.index("\nUI_H=")
    return [ln for ln in s[start:end].splitlines() if re.search(r"\bGIT_DIR\b|(?<![\w$-])env\b", ln)]


def pins():
    """llama.pins read through tools/pins.py (#6515), under the names the scripts once used."""
    sys.path.insert(0, str(ROOT / "tools"))
    import pins as reader
    one = lambda name: reader.sources(PINS, name)[0]
    src, commit, embed = one("llama.cpp.tar.gz"), one("llama.cpp"), one("Qwen3-Embedding-0.6B-Q8_0.gguf")
    return {"llama_src_url": src.source, "llama_src_sha256": src.sha, "llama_src_commit": commit.sha,
            "llama_src_git": commit.source, "embed_url": embed.source, "embed_sha256": embed.sha}


def exec_words():
    lines, cont = [], False
    for line in UNIT.read_text().splitlines():
        if line.startswith("ExecStart=") or cont:
            lines.append(line[len("ExecStart="):] if not cont else line)
            cont = line.endswith("\\")
    return " ".join(l.rstrip("\\") for l in lines).split()


def gguf(kvs, version=3):
    """A GGUF header with the given (key, type, payload bytes) pairs and no tensors."""
    def s(b):
        return struct.pack("<Q", len(b)) + b
    body = b"".join(s(k) + struct.pack("<I", t) + p for k, t, p in kvs)
    return b"GGUF" + struct.pack("<IQQ", version, 0, len(kvs)) + body


def text(v):
    return struct.pack("<Q", len(v)) + v


def licence(data):
    with tempfile.NamedTemporaryFile(suffix=".gguf") as f:
        f.write(data)
        f.flush()
        return subprocess.run([sys.executable, "-I", str(IMG / "gguf_licence.py"), f.name],
                              capture_output=True, text=True)


def script_line(text, prefix):
    """The one line of a shell script that starts with prefix (after indentation)."""
    found = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(prefix)]
    assert len(found) == 1, (prefix, found)
    return found[0]


def infer_real_step(name):
    """The run: body of the named infer-real step, as the runner gets it."""
    lines = (ROOT / ".github/workflows/infer-real.yml").read_text().splitlines()
    i = lines.index("      - name: " + name)
    assert lines[i + 1] == "        run: |", lines[i + 1]
    body = []
    for line in lines[i + 2:]:
        if line.strip() and not line.startswith("          "):
            break
        body.append(line[10:])
    return "\n".join(body) + "\n"


class TestInferImage(unittest.TestCase):
    def test_both_pins_are_sha256_values_the_build_checks(self):
        p = pins()
        self.assertRegex(p["llama_src_sha256"], HEX, "take the pin from the infer-real run's download")
        self.assertRegex(p["embed_sha256"], HEX)
        self.assertRegex(p["llama_src_commit"], r"^[0-9a-f]{40}$")
        self.assertTrue(p["llama_src_url"].startswith("https://github.com/ggml-org/llama.cpp/"))
        self.assertTrue(p["embed_url"].startswith("https://huggingface.co/"))
        # The model is pinned at a revision (a commit id), never a moving branch.
        self.assertRegex(p["embed_url"], r"/resolve/[0-9a-f]{40}/")
        # The commit's git pin names the source URL's repository and tag (#6515).
        tag = p["llama_src_url"].rsplit("/", 1)[1][:-len(".tar.gz")]
        self.assertEqual(p["llama_src_git"], "git+https://github.com/ggml-org/llama.cpp@refs/tags/" + tag)
        server = (IMG / "llamaserver.sh").read_text()
        self.assertIn('python3 -I "$REPO/tools/pins.py" verify "$PINS" llama.cpp.tar.gz "$WORK/src.tar.gz"\n', server)
        self.assertIn('[ "$COMMIT" = "$COMMIT_PIN" ] || {', server)
        self.assertIn("COMMIT_PIN=$(pin get llama.cpp)", server)
        infer = (IMG / "infer.sh").read_text()
        self.assertIn('python3 -I "$REPO/tools/pins.py" verify "$PINS" "$MODEL" "$WORK/model.gguf"\n', infer)
        self.assertIn("MODEL=Qwen3-Embedding-0.6B-Q8_0.gguf\n", infer)
        # The prebuilt release asset is gone: the server tested is the one built from the pin.
        self.assertNotIn("llama_url", p)

    def test_infer_real_rebuilds_the_source_archive_from_the_pinned_commit(self):
        # INFER-A13: the archive's pax header travels inside the download, so CI must rebuild the archive
        # from the pinned commit over git and compare hashes. Run the step itself against a local
        # upstream that git reaches in place of github.com.
        step = infer_real_step("The release tag and the pinned source are the pinned commit")
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            up = t / "up/owner/llama.cpp"
            env = git_env({"PATH": "/usr/bin:/bin", "HOME": str(t), "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_COUNT": "1",
                   "GIT_CONFIG_KEY_0": "url.file://%s/up/.insteadOf" % t,
                   "GIT_CONFIG_VALUE_0": "https://github.com/", "RUNNER_TEMP": str(t / "rt"),
                   "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                   "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})

            def git(*a):
                return subprocess.run(["git", "-C", str(up), *a], env=env, check=True,
                                      capture_output=True, text=True).stdout.strip()

            def archive(rev, tag):
                tar = subprocess.run(["git", "-C", str(up), "archive", "--format=tar",
                                      "--prefix=llama.cpp-%s/" % tag, rev], env=env, check=True,
                                     capture_output=True).stdout
                gz = subprocess.run(["gzip", "-cn"], input=tar, check=True, capture_output=True).stdout
                return subprocess.run(["sha256sum"], input=gz, check=True,
                                      capture_output=True).stdout.split()[0].decode()

            up.mkdir(parents=True)
            git("init", "-q")
            (up / "src.c").write_text("int main(void) { return 0; }\n")
            git("add", "-A")
            git("commit", "-qm", "one")
            one = git("rev-parse", "HEAD")
            git("tag", "b1")
            git("tag", "-a", "-m", "annotated", "b2")
            (up / "src.c").write_text("int main(void) { return 1; }\n")
            git("commit", "-qam", "two")
            two = git("rev-parse", "HEAD")
            git("tag", "b3")

            def run(url, sha, commit):
                work = t / "work"
                pins = work / "broker/cmd/agentos-infer/llama.pins"
                pins.parent.mkdir(parents=True, exist_ok=True)
                git_src = url.split("/archive/")[0] + "@refs/tags/" + url.rsplit("/", 1)[1].split(".tar.gz")[0]
                pins.write_text("%s  llama.cpp.tar.gz  %s\n%s  llama.cpp  git+%s\n" % (sha, url, commit, git_src))
                (work / "tools").mkdir(exist_ok=True)
                shutil.copy(ROOT / "tools/pins.py", work / "tools/pins.py")
                subprocess.run(["rm", "-rf", str(t / "rt")], check=True)
                (t / "rt").mkdir()
                r = subprocess.run(["bash", "-eo", "pipefail", "-c", step], cwd=work, env=env,
                                   capture_output=True, text=True)
                return r.returncode, r.stdout + r.stderr

            tag_url = "https://github.com/owner/llama.cpp/archive/refs/tags/%s.tar.gz"
            for tag in ("b1", "b2"):  # lightweight and annotated tags
                rc, out = run(tag_url % tag, archive(one, tag), one)
                self.assertEqual(rc, 0, out)
                self.assertIn("rebuilt as an archive: sha256 %s" % archive(one, tag), out)
            # A substituted archive: right commit and tag pinned, other bytes' hash.
            rc, out = run(tag_url % "b1", archive(two, "b1"), one)
            self.assertEqual(rc, 1, out)
            self.assertIn("tree archives to %s" % archive(one, "b1"), out)
            # The tag is read from the URL: a tag naming another commit fails.
            rc, out = run(tag_url % "b3", archive(one, "b3"), one)
            self.assertEqual(rc, 1, out)
            self.assertIn("the tag b3 names %s" % two, out)
            # The pinned commit must match the tree too, not only the tag.
            rc, out = run(tag_url % "b3", archive(one, "b3"), two)
            self.assertEqual(rc, 1, out)
            for bad in ("https://example.com/owner/llama.cpp/archive/refs/tags/b1.tar.gz",
                        "https://github.com/owner/llama.cpp/archive/refs/heads/b1.tar.gz"):
                rc, out = run(bad, archive(one, "b1"), one)
                self.assertEqual(rc, 1, bad)
                self.assertIn("not a GitHub tag archive", out)
        # Nothing names the release by hand: the tag comes from the source URL.
        self.assertNotRegex(step, r"b\d{4,}")

    def test_the_server_is_static_cpu_only_and_fetches_nothing(self):
        s = (IMG / "llamaserver.sh").read_text()
        for f in ("-DGGML_NATIVE=OFF", "-DCMAKE_EXE_LINKER_FLAGS=\"-static -Wl,-Map=", "-DBUILD_SHARED_LIBS=OFF",
                  "-DGGML_BACKEND_DL=OFF", "-DLLAMA_CURL=OFF", "-DLLAMA_OPENSSL=OFF", "-DGGML_AVX2=ON",
                  # #4454: no web UI, so no build-time download from Hugging Face.
                  "-DLLAMA_BUILD_UI=OFF", "-DLLAMA_USE_PREBUILT_UI=OFF"):
            self.assertIn(f, s)
        self.assertIn("""! grep -q '^#define LLAMA_UI_HAS_ASSETS' "$UI_H" ||""", s)
        self.assertNotRegex(s, r"-DLLAMA_(BUILD|USE_PREBUILT)_UI=ON")
        for gpu in ("CUDA", "VULKAN", "METAL", "HIP", "SYCL", "OPENCL"):
            self.assertNotIn("-DGGML_%s=ON" % gpu, s)
        self.assertIn('! jail readelf -l "${BIN#"$base"}" | grep -q INTERP ||', s)
        self.assertIn('! jail readelf -d "${BIN#"$base"}" 2>/dev/null | grep -q NEEDED ||', s)
        # infer-real runs the real test on this same build (INFER-A13).
        wf = (ROOT / ".github/workflows/infer-real.yml").read_text()
        self.assertIn('sh image/llamaserver.sh "$RUNNER_TEMP/llama/server"', wf)
        self.assertIn('AGENTOS_LLAMA_SERVER=$d/server/llama-server', wf)
        self.assertIn("image/llamaserver.sh", wf.split("workflow_dispatch")[0])

    def test_the_server_is_linked_in_the_base_and_records_its_inputs(self):
        # #5885 SEL-1: the compiler, libstdc++.a, libc.a and cmake are the guest base's, run by chroot
        # with a clean environment, never the build host's; the link writes a map, and each input it
        # loads from the base is recorded with guest-shipped.sh into the main tree's list.
        s = (IMG / "llamaserver.sh").read_text()
        self.assertIn("base=${GUEST_BASE:?", s)
        self.assertIn("linked=${LINKED_SHIPPED:?", s)
        jail = s[s.index("\njail() {"):s.index("\n}\n", s.index("\njail() {"))]
        self.assertIn('chroot "$base" /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C HOME=/nonexistent', jail)
        self.assertIn("-Wl,-Map=$lib/llama-server.map", script_line(s, "-DCMAKE_C_FLAGS="))
        code = [ln.strip() for ln in s.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        # Every compiler, cmake, tar, readelf and strip call runs in the jail.
        for ln in code:
            for tool in ("cmake", "readelf", "strip", "tar", "make", "c++", "g++", "gcc"):
                if re.match(r"(! )?%s\b" % re.escape(tool), ln):
                    self.fail("%s runs on the build host: %s" % (tool, ln))
        for call in ("jail tar -xzf", "jail cmake -S", "jail sh -c 'cmake --build", "jail readelf -l",
                     "jail readelf -d", "jail strip -o"):
            self.assertEqual(sum(re.match(r"(! |mkdir \S+ && )?%s" % re.escape(call), ln) is not None for ln in code), 1, call)
        # The base carries the toolchain, and its version line names it.
        base = (IMG / "guest-base.sh").read_text()
        inc = re.search(r"--include=(\S+)", base).group(1).split(",")
        q = script_line(base, 'dpkg-query --admindir="$root/var/lib/dpkg" -W libpcre2-8-0').split()
        for pkg in ("g++", "cmake", "gcc", "make", "libc6-dev"):
            self.assertIn(pkg, inc)
            self.assertIn(pkg, q)

    def map_run(self, loads, linkdirs=("tools/server",), owner=0):
        """Run the script's link-map section on a fixture base: a map with LOADS, one CMakeFiles
        directory per LINKDIRS, and a stand-in guest-shipped.sh that logs its arguments and exits OWNER."""
        s = (IMG / "llamaserver.sh").read_text()
        part = s[s.index("\nMAP=$WORK/llama-server.map"):s.index("\ninstall -m 0755")]
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            lib = "/tmp/agentos-llama"
            work = t / "base" / lib.lstrip("/")
            (work / "build").mkdir(parents=True)
            for d in linkdirs:
                (work / "build" / d / "CMakeFiles/llama-server.dir").mkdir(parents=True)
            if loads is not None:
                (work / "llama-server.map").write_text("Archive member included\n\n" + "".join(
                    "LOAD %s\n" % f for f in loads) + "\nMemory map\n")
            here = t / "here"
            here.mkdir()
            (here / "guest-shipped.sh").write_text('echo "$GUEST_SHIPPED $*" > %s/log\nexit %d\n' % (t, owner))
            r = subprocess.run(["sh", "-eu", "-c", part], capture_output=True, text=True,
                               env={"PATH": "/usr/bin:/bin", "WORK": str(work), "lib": lib, "base": str(t / "base"),
                                    "HERE": str(here), "linked": "/rec/linked.shipped"})
            log = (t / "log").read_text().split() if (t / "log").exists() else None
            return r, log

    def test_the_link_map_records_every_input_from_the_base(self):
        # #5885 SEL-1: on fixture maps, the inputs under the build directory (relative to CMake's link
        # directory, or absolute under $lib) are skipped, every other one is recorded by its path in
        # the base, and the build stops on a map that loads nothing or lacks libstdc++.a or libc.a.
        std = "/usr/lib/gcc/x86_64-linux-gnu/14/libstdc++.a"
        libc = "/usr/lib/gcc/x86_64-linux-gnu/14/../../../x86_64-linux-gnu/libc.a"
        own = ["CMakeFiles/llama-server.dir/server.cpp.o", "../../common/libcommon.a", "linker stubs",
               "/tmp/agentos-llama/tmp/ccX.o", "/tmp/agentos-llama/build/bin/../ggml/src/libggml.a"]
        r, log = self.map_run(own + [std, libc, "../../../../crtx.o"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(log[0], "/rec/linked.shipped")
        self.assertEqual(log[2:], sorted([std, "/usr/lib/x86_64-linux-gnu/libc.a", "/tmp/crtx.o"]))
        cases = ((own, "loads nothing from outside"), (own + [libc], "loads no libstdc++.a"),
                 (own + [std], "loads no libc.a"), (None, "wrote no map"))
        for loads, msg in cases:
            with self.subTest(msg):
                r, log = self.map_run(loads)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(msg, r.stderr)
                self.assertIsNone(log)
        for dirs in ((), ("tools/server", "tools/other")):
            with self.subTest(linkdirs=dirs):
                r, log = self.map_run(own + [std, libc], linkdirs=dirs)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("not one link directory", r.stderr)
        # An input no package owns stops the build (guest-shipped.sh fails, the script stops with it).
        r, log = self.map_run(own + [std, libc], owner=1)
        self.assertNotEqual(r.returncode, 0)

    def test_infer_real_builds_the_server_in_the_base(self):
        # #5885 SEL-4: the real test runs on the build the image ships, from the same base.
        step = infer_real_step("Build llama-server from the pinned source")
        base = step.index("sudo sh image/guest-base.sh ")
        server = step.index("sh image/llamaserver.sh ")
        self.assertLess(base, server)
        line = script_line(step, "sudo env ")
        self.assertIn('GUEST_BASE="$RUNNER_TEMP/guest-base"', line)
        self.assertIn('LINKED_SHIPPED="$RUNNER_TEMP/linked.shipped"', line)
        self.assertIn('"$RUNNER_TEMP/guest-base"', script_line(step, "sudo sh image/guest-base.sh "))
        wf = (ROOT / ".github/workflows/infer-real.yml").read_text().split("workflow_dispatch")[0]
        for path in ("image/guest-base.sh", "image/guest-shipped.sh"):
            self.assertIn("- " + path, wf)

    def test_the_build_info_comes_from_the_pins_never_from_git(self):
        # #5022: llama.cpp's cmake asks git for the commit and commit count from the source directory;
        # from a WORK inside a git checkout it found that checkout and compiled its commit in, so a
        # local rebuild differed from CI's. The tag and commit come from llama.pins instead, and git
        # finds no repository during the build.
        s = (IMG / "llamaserver.sh").read_text()
        self.assertIn('-DLLAMA_BUILD_NUMBER="$TAG" -DLLAMA_BUILD_COMMIT="$COMMIT_PIN"', s)
        cmake = s[s.index("\njail cmake -S "):s.index("\nUI_H=")]
        self.assertEqual(cmake.count("-DLLAMA_BUILD_NUMBER="), 1)
        tag = script_line(s, "TAG=")
        check = script_line(s, '[ -n "$TAG" ]')
        for url, rc, want in ((pins()["llama_src_url"], 0, "11900"),
                              ("https://github.com/ggml-org/llama.cpp/archive/refs/heads/master.tar.gz", 1, ""),
                              ("https://github.com/ggml-org/llama.cpp/archive/refs/tags/b12x.tar.gz", 1, ""),
                              ("https://example.com/ggml-org/llama.cpp/archive/refs/tags/b1.tar.gz", 1, ""),
                              # #5622: the end anchor and the refs/tags/ path each have a fixture.
                              ("https://github.com/ggml-org/llama.cpp/archive/refs/tags/b11900.tar.gz?x", 1, ""),
                              ("https://github.com/ggml-org/llama.cpp/archive/refs/heads/b11900.tar.gz", 1, ""),
                              # #5643: the start anchor has a fixture, and an empty value shows as ''.
                              ("xhttps://github.com/ggml-org/llama.cpp/archive/refs/tags/b1.tar.gz", 1, ""),
                              ("", 1, "")):
            with self.subTest(url=url):
                r = subprocess.run(["sh", "-eu", "-c", '%s\n%s\necho "$TAG"' % (tag, check)],
                                   env={"URL": url, "PINS": "/fixture/llama.pins", "PATH": "/usr/bin:/bin"},
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, rc, r.stderr)
                self.assertEqual(r.stdout.strip(), want)
                if rc:
                    # #5622: the refusal names the pins file, the form it wants and the rejected value.
                    self.assertIn("llama.cpp.tar.gz in /fixture/llama.pins is not a https://github.com/ggml-org/"
                                  "llama.cpp/archive/refs/tags/bNNNN.tar.gz URL: '%s'" % url, r.stderr)
        # The script's own GIT_DIR line stops the discovery cmake relies on, here inside a real repo.
        iso = script_line(s, "export GIT_DIR=")
        self.assertLess(s.index(iso), s.index("\njail cmake -S "))
        # #5885: the jail clears the environment, so it passes GIT_DIR through by name; it is defined
        # before the export, so the span below holds no env call.
        self.assertIn('GIT_DIR="$GIT_DIR" sh -c', script_line(s, 'GIT_DIR="$GIT_DIR"'))
        self.assertLess(s.index("\njail() {"), s.index(iso))
        self.assertGreater(s.index(iso), s.index("git get-tar-commit-id"))
        # #5622, #5643: nothing between that line and the end of the cmake configure unsets or resets
        # GIT_DIR or runs cmake under env (env -i would clear GIT_DIR).
        self.assertEqual(git_dir_changes(s, iso), [])
        for mutant in ("unset GIT_DIR\n", "GIT_DIR=$WORK/.git\n", "export GIT_DIR=$REPO/.git\n",
                       "env -u GIT_DIR ", 'env -i PATH="$PATH" \\\n', "/usr/bin/env -i "):
            with self.subTest(mutant=mutant):
                at = s.index("\njail cmake -S ") + 1
                self.assertNotEqual(git_dir_changes(s[:at] + mutant + s[at:], iso), [], mutant)
        with tempfile.TemporaryDirectory() as t:
            sub = pathlib.Path(t) / "work" / "src"
            sub.mkdir(parents=True)
            env = git_env({"PATH": "/usr/bin:/bin", "HOME": t, "GIT_CONFIG_NOSYSTEM": "1"})
            subprocess.run(["git", "-C", t, "init", "-q"], env=env, check=True)
            subprocess.run(["git", "-C", t, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            "commit", "-q", "--allow-empty", "-m", "x"], env=env, check=True)
            for cmd in ("git rev-parse --short HEAD", "git rev-list --count HEAD"):
                with self.subTest(cmd=cmd):
                    ok = subprocess.run(["sh", "-c", cmd], cwd=sub, env=env, capture_output=True)
                    self.assertEqual(ok.returncode, 0, "control: the fixture repo is found without the line")
                    r = subprocess.run(["sh", "-eu", "-c", "WORK=%s\n%s\n%s" % (sub.parent, iso, cmd)],
                                       cwd=sub, env=env, capture_output=True, text=True)
                    self.assertNotEqual(r.returncode, 0, r.stdout)

    def test_the_web_ui_check_runs_on_fixture_headers(self):
        # #5022: the two check lines, as the script has them, against each ui.h the build can generate.
        s = (IMG / "llamaserver.sh").read_text()
        lines = "\n".join((script_line(s, '[ -f "$UI_H" ]'),
                           script_line(s, "! grep -q '^#define LLAMA_UI_HAS_ASSETS'"), "echo checked"))
        cases = ((None, 1, "was not generated"),
                 ("#pragma once\n#define LLAMA_UI_HAS_ASSETS 1\n", 1, "embeds a web UI"),
                 ("#pragma once\n/* #undef LLAMA_UI_HAS_ASSETS */\n", 0, "checked"))
        for body, rc, msg in cases:
            with self.subTest(body=body), tempfile.TemporaryDirectory() as t:
                ui = pathlib.Path(t) / "ui.h"
                if body is not None:
                    ui.write_text(body)
                r = subprocess.run(["sh", "-eu", "-c", lines], env={"UI_H": str(ui), "PATH": "/usr/bin:/bin"},
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, rc, r.stderr)
                self.assertIn(msg, r.stdout + r.stderr)

    def test_the_build_installs_the_service_runtime_model_and_licences(self):
        b = (IMG / "build.sh").read_text()
        self.assertIn('sh "$HERE/infer.sh" "$STAGE" "$OUT/infer"', b)
        s = (IMG / "infer.sh").read_text()
        self.assertIn("go build -tags infer_llamacpp", s)
        self.assertIn('"$STAGE/usr/lib/agentos/agentos-infer"', s)
        self.assertIn('install -D -m 0755 "$WORK/server/llama-server" "$STAGE%s"' % SERVER, s)
        self.assertIn('install -D -m 0644 "$WORK/model.gguf" "$STAGE/usr/lib/agentos/infer/$MODEL"', s)
        self.assertEqual("/usr/lib/agentos/infer/" + re.search(r"^MODEL=(\S+)$", s, re.M).group(1), MODEL)
        self.assertIn('"$STAGE/usr/share/licenses/llama.cpp/LICENSE"', s)
        self.assertIn('install -D -m 0644 "$REPO/LICENSE" "$STAGE/usr/share/licenses/Qwen3-Embedding-0.6B/LICENSE"', s)
        lic = (ROOT / "LICENSE").read_text()
        self.assertIn("Apache License\n                           Version 2.0, January 2004", lic)
        self.assertIn("END OF TERMS AND CONDITIONS", lic)
        notice = (ROOT / "NOTICE").read_text()
        for n in ("llama.cpp release b11900", "Qwen3-Embedding-0.6B", "/usr/share/licenses/llama.cpp/LICENSE",
                  "/usr/share/licenses/Qwen3-Embedding-0.6B/LICENSE"):
            self.assertIn(n, notice)

    def test_the_service_finds_its_runtime_where_the_image_puts_it(self):
        main = (ROOT / "broker/cmd/agentos-infer/main.go").read_text()
        self.assertIn('flag.StringVar(&runtime, "runtime", "%s",' % SERVER, main)

    def test_the_build_refuses_a_model_not_under_apache_2(self):
        s = (IMG / "infer.sh").read_text()
        self.assertIn('LIC=$(python3 -I "$HERE/gguf_licence.py" "$WORK/model.gguf")', s)
        self.assertIn('[ "$LIC" = apache-2.0 ] || {', s)

    def test_the_licence_is_read_from_the_files_own_header(self):
        arch = (b"general.architecture", 8, text(b"qwen3"))
        vocab = (b"tokenizer.ggml.tokens", 9, struct.pack("<IQ", 8, 2) + text(b"a") + text(b"b"))
        scores = (b"tokenizer.ggml.scores", 9, struct.pack("<IQ", 6, 3) + struct.pack("<3f", 0, 1, 2))
        dim = (b"qwen3.embedding_length", 4, struct.pack("<I", 1024))
        for lic in ("apache-2.0", "mit"):
            r = licence(gguf([arch, vocab, scores, dim, (b"general.license", 8, text(lic.encode()))]))
            self.assertEqual((r.returncode, r.stdout.strip()), (0, lic))
        for name, data in (("no licence key", gguf([arch, dim])),
                           ("not GGUF", b"GGML" + gguf([arch])[4:]),
                           ("version 1", gguf([arch], version=1)),
                           ("licence not a string", gguf([(b"general.license", 4, struct.pack("<I", 2))])),
                           ("truncated", gguf([(b"general.license", 8, text(b"apache-2.0"))])[:-3]),
                           ("string past the bound", gguf([(b"general.license", 8, struct.pack("<Q", 1 << 40))])),
                           ("unknown type", gguf([(b"x", 99, b""), (b"general.license", 8, text(b"apache-2.0"))]))):
            r = licence(data)
            self.assertEqual(r.returncode, 1, name)
            self.assertEqual(r.stdout, "", name)

    def test_the_unit_names_the_pinned_model_and_leaves_infer_off(self):
        w = exec_words()
        arg = {w[i]: w[i + 1] for i in range(len(w) - 1) if w[i].startswith("-infer-")}
        self.assertEqual(arg.get("-infer-uid"), "@uid:agentos-infer")
        self.assertEqual(arg.get("-infer-model"), MODEL)
        self.assertEqual(arg.get("-infer-model-sha256"), pins()["embed_sha256"])
        # Off until a retrieve row consumes it (D-230): no spelling of -infer is passed. Turning it on
        # makes llama-server's static libstdc++ reachable (#5885, Potency 6902429342).
        for x in w:
            self.assertFalse(re.match(r"^--?infer(=|$)", x),
                             "%s: -infer is on; redo the reachability in assurance/vulncheck.json's image record "
                             "for DEBIAN-CVE-2026-125709 (llama-server's static libstdc++) before it ships" % x)
        users = [l.split()[1] for l in SYSUSERS.read_text().splitlines() if l.startswith("u ")]
        self.assertIn("agentos-infer", users)

    def test_the_booted_image_runs_the_real_test_on_the_installed_files(self):
        boot = (IMG / "ci_boot.sh").read_text()
        self.assertIn("AGENTOS_LLAMA_SERVER=%s AGENTOS_LLAMA_EMBED_MODEL=%s" % (SERVER, MODEL), boot)
        self.assertIn('PIN=$(python3 -I "$HERE/../tools/pins.py" get "$HERE/../broker/cmd/agentos-infer/llama.pins" '
                      "Qwen3-Embedding-0.6B-Q8_0.gguf)", boot)
        self.assertIn("setpriv --reuid=agentos-infer --regid=agentos-infer --clear-groups --no-new-privs /run/agentos-ci-infer/infer.test", boot)
        self.assertIn('has "$W/console-infer.log" "PASS: TestRealRuntimeEmbed"', boot)
        wf = (ROOT / ".github/workflows/image.yml").read_text()
        self.assertIn("go test -c -tags infer_real,infer_llamacpp", wf)
        self.assertIn('INFER="$RUNNER_TEMP/infer" image/ci_boot.sh', wf)


if __name__ == "__main__":
    unittest.main()
