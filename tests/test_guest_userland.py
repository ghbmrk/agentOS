# The guests' shell, tools and libraries come from one pinned Debian root, never the build host
# (IMG-reproduce-pcre2, #5570): builds a and b on different runner images put different
# libpcre2-8.so.0 bytes in both guests, because build-rootfs.sh copied the runner's own copy with
# ldd. image/guest-base.sh installs the root from the image's apt sources; image/guest-userland.sh
# copies from it with the root's own loader and fails on anything that resolves outside it.
# REQ: UPD-1a
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
USERLAND = ROOT / "image/guest-userland.sh"
SHIPPED_SH = ROOT / "image/guest-shipped.sh"
BASE_SH = ROOT / "image/guest-base.sh"
GUESTS = ("openclaw", "codex")
MULTIARCH = "usr/lib/x86_64-linux-gnu"
HOST_LD = pathlib.Path("/lib64/ld-linux-x86-64.so.2")


# A platform package built for one libc ends in -gnu or -musl (an ABI suffix such as -gnueabihf
# included); its lockfile entry must carry that libc, or npm installs it on the other one.
LIBC_SUFFIX = r"-(gnu|musl)[a-z0-9]*$"


def missing_libc(lock):
    bad = []
    for name, entry in lock["packages"].items():
        m = re.search(LIBC_SUFFIX, name)
        if m and entry.get("libc") != [{"gnu": "glibc", "musl": "musl"}[m.group(1)]]:
            bad.append(name)
    return sorted(bad)


DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def root_mismatch(pkg, lock):
    """Dependency fields where package.json and the lockfile's root entry differ (#6061 item 1)."""
    root = lock["packages"][""]
    return [f for f in DEP_FIELDS if pkg.get(f, {}) != root.get(f, {})]


def override_names(overrides):
    """Every package an `overrides` map names, nested ones included; "." is the parent itself."""
    for key, value in overrides.items():
        if key == ".":
            continue
        yield re.sub(r"(?<=.)@.*$", "", key)
        if isinstance(value, dict):
            yield from override_names(value)


def stale_overrides(pkg, lock):
    """Override names no lockfile entry installs, so the override does nothing (#6061 item 3)."""
    installed = {k.rsplit("node_modules/", 1)[1] for k in lock["packages"] if "node_modules/" in k}
    return sorted(set(override_names(pkg.get("overrides", {}))) - installed)


def host_libs(prog):
    """PROG's libraries as the host loader resolves them (only to stage a fake base)."""
    out = subprocess.run(["ldd", prog], capture_output=True, text=True, check=True).stdout
    return [l.split("=>")[1].split()[0] for l in out.splitlines() if "=>" in l]


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64" and HOST_LD.exists()
                     and shutil.which("ldd"), "needs an x86-64 glibc host to stage a base root")
class UserlandCopyTest(unittest.TestCase):
    """guest-userland.sh against a staged base root: a merged-/usr tree holding dash and bash."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="agentos-guest-userland-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.base = self.tmp / "base"
        lib = self.base / MULTIARCH
        lib.mkdir(parents=True)
        (self.base / "usr/bin").mkdir()
        (self.base / "bin").symlink_to("usr/bin")
        for prog in ("dash", "bash"):
            src = shutil.which(prog)
            if not src:
                self.skipTest("no %s on this host" % prog)
            shutil.copy(src, self.base / "usr/bin" / prog)
            for l in host_libs(src):
                shutil.copy(l, lib / pathlib.Path(l).name)
        (self.base / "usr/bin/sh").symlink_to("dash")
        shutil.copy(HOST_LD, lib / HOST_LD.name)
        self.out = self.tmp / "out"

    def stage_dpkg(self, unowned=(), sums=None):
        """A dpkg database in the base: each program under usr/bin is its own package, every other
        file belongs to staged-libs, except the base paths in UNOWNED; each package's md5sums hold its
        files' bytes, or SUMS's MD5 for a base path it names. staged-libs is Multi-Arch: same, so its
        md5sums carry the architecture, as libc6's do."""
        db = self.base / "var/lib/dpkg"
        shutil.rmtree(db, True)
        (db / "info").mkdir(parents=True)
        owners = {}
        for f in sorted(p for p in self.base.rglob("*") if p.is_file() and not p.is_symlink()):
            rel = "/" + str(f.relative_to(self.base))
            if rel.startswith("/var/lib/dpkg/") or rel in unowned:
                continue
            pkg = f.name if rel.startswith("/usr/bin/") else "staged-libs"
            owners.setdefault(pkg, []).append(rel)
        stanzas = []
        for pkg, files in owners.items():
            (db / "info" / (pkg + ".list")).write_text("\n".join(files) + "\n")
            md5 = "".join("%s  %s\n" % ((sums or {}).get(f) or hashlib.md5((self.base / f.lstrip("/")).read_bytes()).hexdigest(),
                                        f.lstrip("/")) for f in files)
            (db / "info" / (pkg + (":amd64" if pkg == "staged-libs" else "") + ".md5sums")).write_text(md5)
            stanzas.append("Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n"
                           "Maintainer: agentOS test <test@example.invalid>\nDescription: staged\n" % pkg)
        (db / "status").write_text("\n".join(stanzas))
        (self.base / "usr/lib/os-release").write_text('ID=debian\nVERSION_ID="13"\n')

    def run_userland(self, *paths, unowned=(), sums=None, cwd=None):
        self.stage_dpkg(unowned, sums)
        self.shipped = self.tmp / "shipped"
        return subprocess.run(["sh", str(USERLAND), str(self.base), str(self.out), *paths], capture_output=True,
                              text=True, cwd=cwd, env={**os.environ, "GUEST_SHIPPED": str(self.shipped)})

    def recorded(self):
        return set(self.shipped.read_text().split()) if self.shipped.exists() else set()

    def test_records_the_package_of_each_copied_file(self):
        # #5572: the image vulnerability check scans exactly the packages whose files a guest
        # carries; a program already in the root (Node, a pinned download) is no package's.
        (self.out / "usr/local/bin").mkdir(parents=True)
        shutil.copy(self.base / "usr/bin/bash", self.out / "usr/local/bin/tool")
        r = self.run_userland("/bin/sh", "/usr/local/bin/tool")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.recorded(), {"dash", "staged-libs"})
        st = self.tmp / "status"
        r = subprocess.run(["sh", str(SHIPPED_SH), "--status", str(self.base), str(st)], capture_output=True,
                           text=True, env={**os.environ, "GUEST_SHIPPED": str(self.shipped)})
        self.assertEqual(r.returncode, 0, r.stderr)
        status = (st / "agentos.dpkg-status").read_text()
        self.assertEqual(sorted(re.findall(r"(?m)^Package: (\S+)$", status)), ["dash", "staged-libs"])
        self.assertIn("Status: install ok installed", status)
        self.assertEqual((st / "agentos.os-release").read_text(), (self.base / "usr/lib/os-release").read_text())

    def test_each_copy_is_held_to_its_package_bytes_and_recorded(self):
        # #6482 (Potency 7068815856 point 4): a copied file's bytes are its package's, by dpkg's md5sums,
        # and "MD5 PACKAGE" goes to the status directory for image/static_elf.py; other bytes fail.
        r = self.run_userland("/bin/sh")
        self.assertEqual(r.returncode, 0, r.stderr)
        st = self.tmp / "status"
        r = subprocess.run(["sh", str(SHIPPED_SH), "--status", str(self.base), str(st)], capture_output=True,
                           text=True, env={**os.environ, "GUEST_SHIPPED": str(self.shipped)})
        self.assertEqual(r.returncode, 0, r.stderr)
        got = set(tuple(l.split()) for l in (st / "agentos.md5sums").read_text().splitlines())
        md5 = lambda p: hashlib.md5(p.read_bytes()).hexdigest()
        self.assertIn((md5(self.out / "bin/sh"), "dash"), got)
        self.assertIn((md5(self.out / "lib64/ld-linux-x86-64.so.2"), "staged-libs"), got)
        self.assertEqual({p for _, p in got}, {"dash", "staged-libs"})
        self.assertFalse(pathlib.Path(str(self.shipped) + ".md5sums").exists())
        shutil.rmtree(self.out)
        r = self.run_userland("/bin/sh", sums={"/usr/bin/dash": "0" * 32})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/usr/bin/dash (/usr/bin/dash): its bytes are not the ones dpkg installed", r.stderr)
        self.assertFalse((self.out / "bin/sh").exists())

    def test_a_copied_file_no_package_owns_fails(self):
        # Fail closed: a file with no owner would ship with no package scanned for it.
        r = self.run_userland("/bin/sh", unowned=("/usr/bin/dash",))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/usr/bin/dash (/usr/bin/dash): no Debian package", r.stderr)
        self.assertFalse((self.out / "bin/sh").exists())

    def test_recording_needs_a_named_file_and_the_status_needs_a_record(self):
        env = {k: v for k, v in os.environ.items() if k != "GUEST_SHIPPED"}
        self.stage_dpkg()
        r = subprocess.run(["sh", str(USERLAND), str(self.base), str(self.out), "/bin/sh"], capture_output=True,
                           text=True, env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("GUEST_SHIPPED", r.stderr)
        empty = self.tmp / "empty"
        empty.write_text("")
        r = subprocess.run(["sh", str(SHIPPED_SH), "--status", str(self.base), str(self.tmp / "st")],
                           capture_output=True, text=True, env={**env, "GUEST_SHIPPED": str(empty)})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no package recorded", r.stderr)

    def test_copies_programs_and_their_libraries_from_the_base(self):
        r = self.run_userland("/bin/sh", "/bin/bash")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.out / "bin/sh").read_bytes(), (self.base / "usr/bin/dash").read_bytes())
        self.assertEqual((self.out / "lib64/ld-linux-x86-64.so.2").read_bytes(),
                         (self.base / MULTIARCH / HOST_LD.name).read_bytes())
        libs = sorted(p.name for p in (self.out / MULTIARCH).iterdir())
        self.assertIn("libc.so.6", libs)
        for name in libs:
            self.assertFalse((self.out / MULTIARCH / name).is_symlink(), name)
            self.assertEqual((self.out / MULTIARCH / name).read_bytes(), (self.base / MULTIARCH / name).read_bytes(), name)
        # Nothing else: no host path, no file the base did not hold.
        files = sorted(str(p.relative_to(self.out)) for p in self.out.rglob("*") if p.is_file())
        self.assertEqual(files, sorted(["bin/sh", "bin/bash", "lib64/ld-linux-x86-64.so.2"]
                                       + [MULTIARCH + "/" + n for n in libs]))
        # The copied shell runs on the copied loader and libraries alone.
        run = subprocess.run([str(self.out / "lib64/ld-linux-x86-64.so.2"), "--inhibit-cache", "--library-path",
                              str(self.out / MULTIARCH), str(self.out / "bin/bash"), "-c", "echo ok"],
                             capture_output=True, text=True)
        self.assertEqual(run.stdout, "ok\n", run.stderr)

    def test_a_library_missing_from_the_base_fails_though_the_host_has_it(self):
        # The #5570 path: the runner's own copy must never fill a gap in the base.
        victim = next(n for n in (pathlib.Path(l).name for l in host_libs(shutil.which("bash"))) if n != "libc.so.6")
        (self.base / MULTIARCH / victim).unlink()
        r = self.run_userland("/bin/bash")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(victim, r.stderr)

    def test_a_link_that_leaves_the_base_fails(self):
        # Debian ships absolute links; resolved on the host they would read the host's file.
        (self.base / "usr/bin/sh").unlink()
        (self.base / "usr/bin/sh").symlink_to(shutil.which("dash"))
        r = self.run_userland("/bin/sh")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("outside", r.stderr)
        self.assertFalse((self.out / "bin/sh").exists())

    def test_a_missing_program_fails(self):
        # The old loop skipped a missing tool; the guest would then lack it silently.
        r = self.run_userland("/bin/sh", "/bin/nonesuch")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/bin/nonesuch", r.stderr)

    def test_a_program_already_in_the_root_keeps_its_bytes(self):
        # Node is a pinned download: only its libraries come from the base.
        (self.out / "usr/local/bin").mkdir(parents=True)
        own = self.out / "usr/local/bin/tool"
        shutil.copy(self.base / "usr/bin/bash", own)
        with open(own, "ab") as f:
            f.write(b"pinned-download-marker")
        r = self.run_userland("/usr/local/bin/tool")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(own.read_bytes().endswith(b"pinned-download-marker"))
        self.assertTrue((self.out / MULTIARCH / "libc.so.6").exists())

    def test_a_relative_path_fails(self):
        r = self.run_userland("bin/sh")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not an absolute path", r.stderr)

    def build(self, guest_path, *flags, lib=None):
        """A small program at GUEST_PATH in the base, linked with FLAGS, and (with LIB) needing
        libpin.so at the base path LIB. The linker sets PT_INTERP and RUNPATH as patchelf would."""
        src = self.tmp / "src"
        src.mkdir(exist_ok=True)
        (src / "pin.c").write_text("int pin(void) { return 7; }\n")
        (src / "main.c").write_text("int pin(void);\nint main(void) { return %s; }\n" % ("pin()" if lib else "0"))
        args = []
        if lib:
            (self.base / lib).mkdir(parents=True)
            subprocess.run(["cc", "-shared", "-fPIC", "-o", str(self.base / lib / "libpin.so"), str(src / "pin.c")],
                           check=True)
            args = ["-L", str(self.base / lib), "-lpin"]
        subprocess.run(["cc", "-o", str(self.base / guest_path.lstrip("/")), str(src / "main.c"), *args, *flags],
                       check=True)

    def test_a_program_asking_for_another_loader_fails(self):
        # A 32-bit or musl program would land in the guest with no loader and fail only there.
        self.build("/usr/bin/foreign", "-Wl,--dynamic-linker=/lib/ld-musl-x86_64.so.1")
        r = self.run_userland("/bin/foreign")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/bin/foreign asks for loader /lib/ld-musl-x86_64.so.1", r.stderr)
        # The same program with the base's loader copies: the loader alone is refused.
        shutil.rmtree(self.out)
        self.build("/usr/bin/foreign")
        self.assertEqual(self.run_userland("/bin/foreign").returncode, 0)

    def test_a_library_inside_the_base_but_outside_its_library_directory_fails(self):
        # A RUNPATH into the base: put() sees no host path, so only the library-directory check stops it.
        self.build("/usr/bin/pinned", "-Wl,--enable-new-dtags", "-Wl,-rpath," + str(self.base / "opt/pin"),
                   lib="opt/pin")
        r = self.run_userland("/bin/pinned")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/bin/pinned: libpin.so not found in %s/%s (got " % (self.base.resolve(), MULTIARCH), r.stderr)
        self.assertFalse((self.out / MULTIARCH / "libpin.so").exists())


    def test_a_library_named_by_a_relative_path_fails(self):
        # A NEEDED name with a slash is opened from the build's working directory, and the loader
        # lists it with no "=>" and no path: the library-directory check refuses it, naming it.
        src = self.tmp / "src"
        (src / "sub").mkdir(parents=True)
        (src / "pin.c").write_text("int pin(void) { return 7; }\n")
        (src / "main.c").write_text("int pin(void);\nint main(void) { return pin(); }\n")
        subprocess.run(["cc", "-shared", "-fPIC", "-Wl,-soname,sub/libpin.so", "-o", str(src / "sub/libpin.so"),
                        str(src / "pin.c")], check=True)
        subprocess.run(["cc", "-o", str(self.base / "usr/bin/rel"), str(src / "main.c"), str(src / "sub/libpin.so")],
                       check=True, cwd=src)
        r = self.run_userland("/bin/rel", cwd=src)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/bin/rel: sub/libpin.so not found in %s/%s (got )" % (self.base.resolve(), MULTIARCH), r.stderr)
        self.assertFalse((self.out / MULTIARCH / "libpin.so").exists())

class WiringTest(unittest.TestCase):
    """Every guest build reads the one base; nothing copies from the host."""

    def test_guest_builds_copy_only_from_guest_base(self):
        for g in GUESTS:
            with self.subTest(g):
                text = (ROOT / "guest" / g / "build-rootfs.sh").read_text()
                code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
                self.assertNotRegex(code, r"\bldd\b")
                self.assertNotIn("cp -L", code)
                self.assertRegex(code, r'sh "\$here/\.\./\.\./image/guest-userland\.sh" "(\$\{GUEST_BASE:\?|\$base")')
                if '"$base"' in code:
                    self.assertIn("base=${GUEST_BASE:?", code)

    def test_base_reads_the_image_s_own_apt_sources(self):
        text = BASE_SH.read_text()
        self.assertIn("/mkosi/mkosi.pkgmngr/etc/apt/sources.list.d/mkosi.sources", text)
        self.assertIn("mmdebstrap --mode=root --variant=essential --include=libstdc++6,gcc,g++,cmake,libc6-dev,libcap-dev,make,pkgconf,xz-utils,patch trixie", text)
        self.assertIn("libpcre2-8-0", text)

    def test_codex_bwrap_is_compiled_in_the_base_not_on_the_host(self):
        # #5571: the only compiler call is the one run by chroot in GUEST_BASE, and no workflow
        # installs a host libcap-dev for it any more.
        text = (ROOT / "guest/codex/build-rootfs.sh").read_text()
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        calls = re.findall(r"(?<![\w./-])(?:cc|gcc|clang|c99|ld)(?= )", code)
        self.assertEqual(calls, ["gcc"])
        jail = code.index('chroot "$base" /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C')
        self.assertLess(jail, code.index("gcc "))
        self.assertEqual(code[jail:code.index("gcc ")].count("'"), 1)  # gcc runs in chroot's sh -c
        for wf in ("ci.yml", "image.yml"):
            with self.subTest(wf):
                self.assertNotIn("libcap-dev", (ROOT / ".github/workflows" / wf).read_text())

    def test_image_build_makes_the_base_before_both_guests_and_drops_it_after(self):
        b = (ROOT / "image/build.sh").read_text()
        base = b.index('sh "$HERE/guest-base.sh" "$OUT/guest-base" "$OUT/guest/agentos-guest.manifest"')
        export = b.index('export GUEST_BASE="$OUT/guest-base"')
        guests = [b.index('sh "$REPO/guest/%s/build-rootfs.sh"' % g) for g in GUESTS]
        drop = b.index('rm -rf --one-file-system "$GUEST_BASE"')
        mkosi = b.index('echo "staged $STAGE')  # build.sh only stages; mkosi runs after it (#4690)
        self.assertLess(base, export)
        self.assertLess(export, min(guests))
        self.assertLess(max(guests), drop)
        self.assertLess(drop, mkosi)
        # #5572: each guest build records its packages in one file, and their status is written
        # where the release record and tools/vulncheck.py read it, before the base is dropped.
        shipped = b.index('export GUEST_SHIPPED="$OUT/guest-base.shipped"')
        status = b.index('sh "$HERE/guest-shipped.sh" --status "$GUEST_BASE" "$OUT/guest"')
        self.assertLess(shipped, min(guests))
        self.assertLess(max(guests), status)
        self.assertLess(status, drop)

    def test_codex_records_what_its_bwrap_links(self):
        # #5572: the static bwrap carries libc6-dev's, libcap-dev's and gcc's archive code; the linker
        # lists every input (-t) and each one outside the build's /tmp is recorded as shipped.
        code = (ROOT / "guest/codex/build-rootfs.sh").read_text()
        self.assertIn("-l:libcap.a -o bwrap -Wl,-t >link.trace'", code)
        self.assertIn('sh "$here/../../image/guest-shipped.sh" "$base" $linked', code)
        self.assertLess(code.index("link.trace'"), code.index("guest-shipped.sh\" \"$base\" $linked"))

    def test_reproduce_compares_the_guest_packages(self):
        wf = (ROOT / ".github/workflows/image.yml").read_text()
        build, job = wf[:wf.index("  reproduce:")], wf[wf.index("  reproduce:"):]
        self.assertIn('cp -R "$RUNNER_TEMP"/out/guest "$RUNNER_TEMP/rec/"', build)
        self.assertRegex(build, r"install -y -q --no-install-recommends [^\n]*\\\n(?:[^\n]*\\\n)*[^\n]*\bmmdebstrap\b")
        line = "python3 image/compare_manifests.py rec/release-a/guest rec/release-b/guest || ok=0"
        self.assertIn(line, job)
        self.assertLess(job.index("ok=1"), job.index(line))
        self.assertLess(job.index(line), job.index("[ $ok = 1 ]"))

    def test_ci_guest_builds_name_a_base(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        unit = 'sudo sh image/guest-base.sh "$RUNNER_TEMP/guest-base" "$RUNNER_TEMP/guest-base.manifest"'
        rootfs = 'sudo GUEST_BASE="$RUNNER_TEMP/guest-base" GUEST_SHIPPED="$RUNNER_TEMP/guest-shipped" AGENTOS_CODEX_DOWNLOAD=1 \\\n'
        self.assertLess(ci.index(unit), ci.index(rootfs))
        self.assertIn("sudo sh image/guest-base.sh /tmp/guest-base /tmp/guest-base.manifest", ci)
        self.assertIn("GUEST_BASE=/tmp/guest-base GUEST_SHIPPED=/tmp/guest-shipped sh guest/openclaw/build-rootfs.sh /tmp/ocroot", ci)
        self.assertIn("GUEST_BASE=/tmp/guest-base \\\n            CODEX_TARBALL=\"$RUNNER_TEMP/codex.tgz\" BWRAP_TARBALL=\"$RUNNER_TEMP/bubblewrap.tar.xz\" \\\n"
                      "            GUEST_SHIPPED=/tmp/guest-shipped-codex sh guest/codex/build-rootfs.sh /tmp/cxroot", ci)
        self.assertLess(ci.index("sudo sh image/guest-base.sh"), ci.index("sh guest/openclaw/build-rootfs.sh"))

    def test_every_libc_build_in_the_guest_lockfile_names_its_libc(self):
        # #2914 / #2909: npm 10 dropped `libc` from the -gnu/-musl platform packages, so the glibc
        # guest's `npm ci` also installed the musl binaries; a lock-only re-resolve keeps such
        # entries as they are, so the field itself is checked.
        lock = json.loads((ROOT / "guest/openclaw/package-lock.json").read_text())
        self.assertEqual(missing_libc(lock), [])
        self.assertTrue(any(re.search(LIBC_SUFFIX, k) for k in lock["packages"]), "no -gnu/-musl entry left to check")
        bad = {"packages": {"node_modules/@x/y-linux-x64-musl": {"os": ["linux"]},
                            "node_modules/@x/y-linux-x64-gnu": {"libc": ["musl"]},
                            "node_modules/@x/y-linux-arm64-gnueabihf": {"libc": ["glibc"]},
                            "node_modules/@x/y-darwin-x64": {}}}
        self.assertEqual(missing_libc(bad), ["node_modules/@x/y-linux-x64-gnu", "node_modules/@x/y-linux-x64-musl"])

    def test_the_guest_lockfile_is_held_by_npm_ci_and_the_libc_test(self):
        # #2914 / #5990: CI once re-resolved the lockfile with a second copy of the pinned Node. That
        # step is gone: a lock-only re-resolve keeps a libc-less entry as it is (so the libc test
        # above checks the field itself), and the rootfs build's `npm ci` refuses a package.json
        # whose dependencies the lockfile does not hold. This pins both premises.
        sh = (ROOT / "guest/openclaw/build-rootfs.sh").read_text()
        self.assertIn('cp "$here/package.json" "$here/package-lock.json" opt/openclaw/', sh)
        self.assertRegex(sh, r"\(cd opt/openclaw && PATH=\"\$out/usr/local/bin:\$PATH\" npm ci ")
        self.assertNotRegex(sh, r"npm (?:i|install)\b")
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("sh guest/openclaw/build-rootfs.sh /tmp/ocroot", ci)
        self.assertNotIn("package-lock-only", ci)


    def test_package_json_and_the_lockfile_root_name_the_same_dependencies(self):
        # #6061 item 1: `npm ci` accepts a package.json whose only dependency was removed while the
        # lockfile root still names it (exit 0 with npm 10.9), so the two are compared here.
        pkg = json.loads((ROOT / "guest/openclaw/package.json").read_text())
        lock = json.loads((ROOT / "guest/openclaw/package-lock.json").read_text())
        self.assertEqual(root_mismatch(pkg, lock), [])
        self.assertTrue(pkg["dependencies"], "package.json names no dependency")
        dropped = dict(pkg, dependencies={})
        self.assertEqual(root_mismatch(dropped, lock), ["dependencies"])
        bare = {"packages": dict(lock["packages"], **{"": {"name": lock["name"]}})}
        self.assertEqual(root_mismatch(pkg, bare), ["dependencies"])
        self.assertEqual(root_mismatch(dict(pkg, devDependencies={"x": "1"}), lock), ["devDependencies"])

    def test_every_override_names_a_package_the_lockfile_installs(self):
        # #6061 item 3: an override for a package nothing depends on passes `npm ci` and does nothing.
        pkg = json.loads((ROOT / "guest/openclaw/package.json").read_text())
        lock = json.loads((ROOT / "guest/openclaw/package-lock.json").read_text())
        self.assertTrue(pkg["overrides"], "no override left to check")
        self.assertEqual(stale_overrides(pkg, lock), [])
        planted = dict(pkg, overrides=dict(pkg["overrides"], **{"left-pad": "1.3.0"}))
        self.assertEqual(stale_overrides(planted, lock), ["left-pad"])
        nested = {"overrides": {"@hono/node-server@^2": {".": "2.1.8", "@x/absent": "1"}, "zod": "4.6.7"}}
        self.assertEqual(stale_overrides(nested, lock), ["@x/absent"])
        self.assertEqual(list(override_names({"@a/b@^1": "1", "c@2": {"d": "3"}})), ["@a/b", "c", "d"])

if __name__ == "__main__":
    unittest.main()
