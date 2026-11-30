#!/usr/bin/env python3
"""Purge packages the box does not need, then refuse a tree that links a library it lacks (#2919).

It runs on both trees the box boots. mkosi.postinst runs it with the image tree's path, before it
copies dpkg's status file out for the known-vulnerability scan (EVL-5), so the scan and the package
manifest see the packages gone. The default initrd's mkosi.postinst is a link to this file, which
mkosi runs with the argument `final` and the initrd's tree in $BUILDROOT: there it purges INITRD_DROP
with the same checks, then copies the initrd's dpkg status to INITRD_STATUS for the scan (#4927). Each
package below is a hard dependency of one the box keeps, so apt would remove the keeper with it;
dpkg purges it with --force-depends instead, and FILES removes what used it. The NEEDED check then
fails the build if any ELF file under usr still names a library a dropped package shipped: a forced
purge must not leave a binary that cannot load. The #! check does the same for an executable script
whose interpreter a dropped package shipped (perl), bar the package tools in PERL_TOOLS. dash
goes too: /usr/bin/sh is diverted and relinked to bash first, so sh still runs (as bash).

Source names are Debian's (what the advisories and assurance/vulncheck.json name); a dropped
source has no image record there, and an initrd-dropped one no image/initrd record
(tests/test_image_drop.py)."""
import glob
import json
import os
import shutil
import stat
import struct
import subprocess
import sys

# package: (its Debian source, why the box does not need it)
DROP = {
    "initramfs-tools": ("initramfs-tools", "mkosi builds the initrd itself (InitrdInclude=); the kernel package depends on it"),
    "initramfs-tools-core": ("initramfs-tools", "as initramfs-tools"),
    "initramfs-tools-bin": ("initramfs-tools", "as initramfs-tools"),
    "dracut-install": ("dracut", "only initramfs-tools-core needs it"),
    "cpio": ("cpio", "only initramfs-tools-core needs it"),
    "mokutil": ("mokutil", "shim-signed-common depends on it; it edits shim's MOK list from a shell, and the box has none"),
    "libefivar1t64": ("efivar", "only mokutil links it"),
    "tar": ("tar", "Essential, but nothing on the box runs it: build.sh and mkosi unpack on the build host"),
    "diffutils": ("diffutils", "Essential, but nothing on the box runs diff or cmp"),
    "perl-base": ("perl", "Essential, but only package maintainer scripts run perl, and the box runs no package manager"),
    "libsqlite3-0": ("sqlite3", "only liblastlog2-2 links it"),
    "liblastlog2-2": ("util-linux", "only lslogins links it, an account-listing tool for a person at a shell; the box has no login"),
    "libtirpc3t64": ("libtirpc", "only ss links it (RPC service names); nothing on the box runs ss"),
    "libtirpc-common": ("libtirpc", "only libtirpc3t64 reads its /etc/netconfig"),
    "libgssapi-krb5-2": ("krb5", "only libtirpc3t64 linked it, and that is dropped"),
    "libkrb5-3": ("krb5", "as libgssapi-krb5-2"),
    "libk5crypto3": ("krb5", "as libgssapi-krb5-2"),
    "libkrb5support0": ("krb5", "as libgssapi-krb5-2"),
    "libkeyutils1": ("keyutils", "only krb5 links it"),
    "libbz2-1.0": ("bzip2", "only dpkg-deb links it; the box unpacks no package"),
    "dash": ("dash", "Essential as /bin/sh, which is relinked to bash first; nothing runs dash by name"),
    # IMG-no-bus (#6970): systemd-resolved depends on a system bus, but resolved, networkd and PID 1 run
    # without one, and nothing on the box calls one (image/ASSUMPTIONS.md IMG-no-bus).
    "dbus": ("dbus", "systemd-resolved depends on a system bus; nothing on the box calls one"),
    "dbus-daemon": ("dbus", "as dbus"),
    "dbus-bin": ("dbus", "as dbus"),
    "dbus-system-bus-common": ("dbus", "as dbus"),
    "dbus-session-bus-common": ("dbus", "as dbus"),
    "libdbus-1-3": ("dbus", "only the dbus packages link it"),
    "libexpat1": ("expat", "only dbus-daemon links it"),
}
# The default initrd's drops (#4927): what the main tree drops and the initrd also carries (mkosi-initrd
# installs every Essential package), and the account tools tpm-udev's tss group pulled in. Traced
# with the initrd's own package list (image.yml build (a) at b64c943b, 2026-11-06).
INITRD_DROP = {p: DROP[p] for p in ("tar", "diffutils", "perl-base", "libsqlite3-0", "liblastlog2-2",
                                    "libbz2-1.0", "dash")}
INITRD_DROP.update({
    "adduser": ("adduser", "tpm-udev's postinst ran it to add the tss group; it is perl, and nothing in the initrd runs it"),
    "passwd": ("shadow", "only adduser needs it; systemd-firstboot writes root's entry, and the initrd adds no account"),
    "login.defs": ("shadow", "only passwd's tools read it"),
    "libsemanage2": ("libsemanage", "only passwd links it, and it links libbz2 (CI build (a) of #5051)"),
    "libsemanage-common": ("libsemanage", "only libsemanage2 reads its /etc/selinux/semanage.conf"),
    "libsepol2": ("libsepol", "only libsemanage2 links it"),
    "p11-kit": ("p11-kit", "mkosi-initrd adds it for PKCS#11 unlocking, and no crypttab or unit here names a token"),
    "p11-kit-modules": ("p11-kit", "as p11-kit"),
    "libp11-kit0": ("p11-kit", "only p11-kit and p11-kit-modules link it; systemd opens it only for a PKCS#11 token"),
})
# Dropped packages whose source the box still runs other packages of, so the source's image
# records stay (tests/test_image_drop.py).
PARTIAL = ("liblastlog2-2",)
INITRD_PARTIAL = ("liblastlog2-2",)
# Essential packages: dpkg removes them only with --force-remove-essential, in a second call after
# the rest, so no other package's removal script finds perl or diff already gone.
ESSENTIAL = ("tar", "diffutils", "perl-base")
# dash ships /usr/bin/sh. Before it goes, sh is diverted (so dash's purge leaves it) and relinked to
# bash, which runs as POSIX sh by that name; dash is then purged alone, before ESSENTIAL, since its
# postrm and debianutils' trigger run /bin/sh and debconf's purge step needs perl.
SHELL = "dash"
SH = "/usr/bin/sh"
# Files a kept package ships that link a dropped one. Each pattern must match: a stale one fails.
FILES = (
    "usr/bin/ss",
    "usr/bin/lslogins",
    # dpkg's package unpacker, the last file linking libbz2; the box's dpkg database never changes.
    "usr/bin/dpkg-deb",
    # dpkg's daily database backup runs tar and cmp; the box's dpkg database never changes.
    "usr/lib/systemd/system/dpkg-db-backup.service",
    "usr/lib/systemd/system/dpkg-db-backup.timer",
    "usr/libexec/dpkg/dpkg-db-backup",
)
# The initrd's: it has no ss, so libtirpc and krb5 are not dropped there.
INITRD_FILES = tuple(f for f in FILES if f != "usr/bin/ss")
# Where the initrd's dpkg status goes: mkosi-initrd sets CleanPackageMetadata=yes, so /var/lib/dpkg
# is gone before mkosi.finalize runs; tools/vulncheck.py reads it from here (its INITRD_STATUS).
INITRD_STATUS = "usr/share/agentos/initrd.dpkg-status"
# And each regular file's package, {path: package} from owners(), for image/import_sweep.py's records of the
# initrd's files: its packages are not all the image's (#6448, #6801).
INITRD_OWNERS = "usr/share/agentos/initrd.dpkg-owners"
# Kept packages whose perl scripts stay, unrunnable: package and admin tools that only maintainer
# scripts or a person at a shell would start, and the box runs neither. The #! check refuses a perl
# script from any other package, and a package here that ships none is stale.
PERL_TOOLS = {
    "debconf": "debconf and its frontends, run by maintainer scripts",
    "init-system-helpers": "deb-systemd-helper, deb-systemd-invoke, update-rc.d (maintainer scripts)",
    "libpam-runtime": "pam-auth-update, pam_getenv",
    "linux-base": "the kernel package's install hooks",
    "openssl": "c_rehash, CA.pl, tsget.pl",
}
ET_EXEC, ET_DYN, EM_X86_64 = 2, 3, 62
PT_LOAD, PT_DYNAMIC = 1, 2
DT_NEEDED, DT_STRTAB = 1, 5


def dynamic(data):
    """The NEEDED names of a 64-bit little-endian x86-64 executable or shared object, or None for
    any other file."""
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        return None
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type not in (ET_EXEC, ET_DYN) or e_machine != EM_X86_64:
        return None
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    loads, dyn = [], None
    for i in range(phnum):
        off = phoff + i * phentsize
        if off + 56 > len(data):
            raise ValueError("program header past the end of the file")
        p_type, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", data, off)
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC:
            dyn = (p_offset, p_filesz)
    if dyn is None:
        return []
    tags = []
    for off in range(dyn[0], min(dyn[0] + dyn[1], len(data)) - 15, 16):
        tag, val = struct.unpack_from("<qQ", data, off)
        if tag == 0:
            break
        tags.append((tag, val))
    if not any(t == DT_NEEDED for t, _ in tags):
        return []  # also a separate debug file, whose dynamic section holds no bytes
    strtab = next((v for t, v in tags if t == DT_STRTAB), None)
    if strtab is None:
        raise ValueError("a dynamic section with no string table")
    base = next((o + strtab - va for va, o, sz in loads if va <= strtab < va + sz), None)
    if base is None:
        raise ValueError("string table outside every loaded segment")

    def string(v):
        end = data.find(b"\0", base + v)
        if end < 0:
            raise ValueError("unterminated string")
        return data[base + v:end].decode(errors="surrogateescape")

    return [string(v) for t, v in tags if t == DT_NEEDED]


def needed_violations(root, gone, top="usr"):
    """One line per ELF file under TOP whose NEEDED names a library in GONE, the file names the
    dropped packages shipped. Only those: a gap the stock packages already have is not this check's."""
    out = []
    for d, dirs, files in os.walk(os.path.join(root, top)):
        dirs.sort()
        for n in sorted(files):
            p = os.path.join(d, n)
            rel = os.path.relpath(p, root)
            if not stat.S_ISREG(os.lstat(p).st_mode):
                continue
            with open(p, "rb") as f:
                head = f.read(64)
                if len(head) < 64 or head[:6] != b"\x7fELF\x02\x01":
                    continue
                e_type, e_machine = struct.unpack_from("<HH", head, 16)
                if e_type not in (ET_EXEC, ET_DYN) or e_machine != EM_X86_64:
                    continue
                data = head + f.read()
            try:
                needed = dynamic(data)
            except (ValueError, struct.error) as e:
                out.append("%s: unreadable dynamic section (%s)" % (rel, e))
                continue
            out += ["%s: needs %s, which a dropped package shipped" % (rel, lib) for lib in needed if lib in gone]
    return out


def shipped(paths):
    """The library file names among the paths dpkg-query -L lists."""
    return {os.path.basename(p) for p in paths if ".so" in os.path.basename(p)}


def usr_path(p):
    """P with the merged-/usr /bin and /sbin spelled under /usr."""
    return "/usr" + p if p.startswith(("/bin/", "/sbin/")) else p


def programs(paths):
    """The programs among the paths dpkg-query -L lists, as /usr paths."""
    return {usr_path(p) for p in paths if os.path.dirname(usr_path(p)) in ("/usr/bin", "/usr/sbin")}


def interpreter(line):
    """The program a #! line runs: its interpreter, or the command /usr/bin/env runs. None for a
    line that is not #!."""
    if not line.startswith(b"#!"):
        return None
    words = line[2:].decode(errors="surrogateescape").split()
    if not words:
        return ""
    if usr_path(words[0]) == "/usr/bin/env":
        args = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
        return args[0] if args else ""
    return usr_path(words[0])


def owners(root):
    """Each installed file's package, from dpkg's file lists in the tree: {"/usr/bin/x": "pkg"}."""
    out = {}
    for lst in sorted(glob.glob(os.path.join(root, "var/lib/dpkg/info/*.list"))):
        pkg = os.path.basename(lst)[:-len(".list")].split(":")[0]
        with open(lst, encoding="utf-8", errors="surrogateescape") as f:
            for line in f:
                out[usr_path(line.rstrip("\n"))] = pkg
    return out


def interpreter_violations(root, gone, allowed=(), top="usr", name="drop.py's PERL_TOOLS"):
    """One line per executable script under TOP whose #! runs a program in GONE, the programs the
    dropped packages shipped, unless a package in ALLOWED owns it: a forced purge must not leave a
    script the box could start and that cannot run. A bare name (from env) matches a dropped
    program of that name. Also one line per package in ALLOWED that owns no such script, naming
    NAME as the stale list."""
    names = {os.path.basename(g) for g in gone}
    owner = owners(root)
    out, used = [], set()
    for d, dirs, files in os.walk(os.path.join(root, top)):
        dirs.sort()
        for n in sorted(files):
            p = os.path.join(d, n)
            mode = os.lstat(p).st_mode
            if not stat.S_ISREG(mode) or not mode & 0o111:
                continue
            with open(p, "rb") as f:
                prog = interpreter(f.readline(256))
            if not prog or not (prog in gone or ("/" not in prog and prog in names)):
                continue
            rel = os.path.relpath(p, root)
            pkg = owner.get("/" + rel)
            if pkg in allowed:
                used.add(pkg)
            else:
                out.append("%s: runs %s, which a dropped package shipped" % (rel, prog))
    out += ["%s: owns no script a dropped program runs; %s is stale" % (p, name)
            for p in sorted(set(allowed) - used)]
    return out


def remove_files(root, patterns=None, name="drop.py's FILES"):
    """Delete PATTERNS (FILES by default) from the tree, and the links under etc/systemd that
    enabled a unit among them; one line per pattern that matched nothing, naming NAME as the stale
    list."""
    out, units = [], set()
    for pattern in FILES if patterns is None else patterns:
        hits = sorted(glob.glob(os.path.join(root, pattern)))
        if not hits:
            out.append("%s: matches nothing; %s is stale" % (pattern, name))
        for h in hits:
            os.unlink(h)
            if "/systemd/system/" in h:
                units.add(os.path.basename(h))
    for d, _, files in os.walk(os.path.join(root, "etc/systemd")):
        for n in files:
            if n in units and os.path.islink(os.path.join(d, n)):
                os.unlink(os.path.join(d, n))
    return out


def relink_sh(root):
    """Divert /usr/bin/sh from dash and point it at bash, so dash's purge leaves a working sh."""
    subprocess.run(["mkosi-chroot", "dpkg-divert", "--local", "--no-rename", "--divert", SH + ".distrib",
                    "--add", SH], check=True)
    link = os.path.join(root, SH[1:])
    os.symlink("bash", link + ".new")
    os.replace(link + ".new", link)


def installed(root):
    """The packages dpkg lists in the tree."""
    return {os.path.basename(p)[:-len(".list")].split(":")[0]
            for p in glob.glob(os.path.join(root, "var/lib/dpkg/info/*.list"))}


def main(root, initrd=False):
    """Purge DROP from the image tree at ROOT, or with INITRD, INITRD_DROP from the initrd's, and
    check the tree; 1 if a check fails. PERL_TOOLS lists the main tree's packages; in the initrd
    only those it installs apply, and each of them must still own a perl script. In the initrd each
    problem line starts "initrd:" and names the initrd's lists."""
    pkgs = INITRD_DROP if initrd else DROP
    files = INITRD_FILES if initrd else FILES
    tools = {p: w for p, w in PERL_TOOLS.items() if p in installed(root)} if initrd else PERL_TOOLS
    if not os.path.isfile(os.path.join(root, "usr/bin/bash")):
        raise SystemExit("drop.py: usr/bin/bash is missing, so sh cannot move off dash")
    listed = subprocess.run(["mkosi-chroot", "dpkg-query", "-L", *pkgs], check=True,
                            stdout=subprocess.PIPE, text=True).stdout.splitlines()
    rest = [p for p in pkgs if p not in ESSENTIAL and p != SHELL]
    subprocess.run(["mkosi-chroot", "dpkg", "--purge", "--force-depends", *rest], check=True)
    relink_sh(root)
    subprocess.run(["mkosi-chroot", "dpkg", "--purge", "--force-depends", "--force-remove-essential",
                    SHELL], check=True)
    subprocess.run(["mkosi-chroot", "dpkg", "--purge", "--force-depends", "--force-remove-essential",
                    *ESSENTIAL], check=True)
    names = (("drop.py's INITRD_FILES", "drop.py's PERL_TOOLS, as filtered to the initrd's packages")
             if initrd else ("drop.py's FILES", "drop.py's PERL_TOOLS"))
    problems = (remove_files(root, files, names[0]) + needed_violations(root, shipped(listed))
                + interpreter_violations(root, programs(listed) - {SH}, tools, name=names[1]))
    for p in problems:
        print("drop.py: " + ("initrd: " if initrd else "") + p, file=sys.stderr)
    return 1 if problems else 0


def keep_initrd_status(root):
    """Copy the initrd's dpkg status, now without the dropped packages, to INITRD_STATUS, and write the
    package of each of its regular files to INITRD_OWNERS."""
    dest = os.path.join(root, INITRD_STATUS)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.copyfile(os.path.join(root, "var/lib/dpkg/status"), dest)
    def regular(p):
        try:
            return stat.S_ISREG(os.lstat(root + p).st_mode)
        except OSError:  # listed, then removed (FILES, a purge)
            return False
    files = {p: pkg for p, pkg in owners(root).items() if regular(p)}
    with open(os.path.join(root, INITRD_OWNERS), "w") as f:
        json.dump(files, f, sort_keys=True)
        f.write("\n")


# The argument mkosi passes a postinst script (mkosi v24.3); it selects initrd mode.
MKOSI_ARG = "final"


def run(argv, env):
    """The initrd, on the tree in $BUILDROOT, when ARGV is mkosi's `final` or empty: its postinst is
    this file. The main tree when ARGV names one directory (mkosi.postinst). Anything else is
    refused, so a mistyped tree never runs initrd mode on $BUILDROOT unannounced."""
    if len(argv) > 1:
        raise SystemExit("drop.py: takes one argument, the image tree; got %d" % len(argv))
    if argv and argv[0] != MKOSI_ARG:
        if not os.path.isdir(argv[0]):
            raise SystemExit("drop.py: %s is not a directory; pass the image tree, or run as the initrd's "
                             "mkosi.postinst (argument %s or none, with $BUILDROOT set)" % (argv[0], MKOSI_ARG))
        return main(argv[0])
    root = env.get("BUILDROOT", "")
    if not os.path.isdir(root):
        raise SystemExit("drop.py: pass the image tree, or run as the initrd's mkosi.postinst with $BUILDROOT set")
    rc = main(root, initrd=True)
    if rc == 0:
        keep_initrd_status(root)
    return rc


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:], os.environ))
