"""IMG-boot-inputs-signed (#6908): every boot input on the ESP reaches a PCR the TPM seal selects.

The ESP is writable by whoever holds the drive, and Secure Boot covers neither the loader entry's
command line nor the initrd. finish_image.py names each file the boot reads from the ESP and the PCRs
its content reaches (BOOT_INPUTS, ENTRY_INPUTS), and fails the build when one reaches a PCR outside
tpmseal.BootPCRs, or when the built entry lacks a word of mkosi.conf's KernelCommandLine. On the box,
tpmseal.SignBoot approves a boot only when the event log shows that same command line (the Go tests in
broker/tpmseal/zz_bootpath_test.go), against the copy mkosi.postinst writes onto the verified /usr."""
# REQ: HW-5a, A8
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import MK, finish  # noqa: E402

MISSING = "%s: in mkosi.conf's KernelCommandLine, not in the boot entry"


class BootInputsTest(unittest.TestCase):
    def go(self, line):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = pathlib.Path(tmp.name) / "bootpath.go"
        p.write_text("package tpmseal\n\n%s\n" % line)
        return p

    def test_every_input_reaches_a_sealed_pcr(self):
        self.assertEqual(finish.sealed_pcrs(), {4, 7, 9, 12})
        self.assertEqual(finish.boot_input_violations(), [])
        self.assertEqual(finish.ESP_ALLOWED, tuple(p for p, _ in finish.BOOT_INPUTS))
        # The command line reaches PCR 12 and 9: a seal without 12 fails the build.
        v = finish.boot_input_violations(go=self.go("var BootPCRs = []uint{4, 7, 9}"))
        self.assertIn("loader/entries/agentos_[^/]+\\.conf reaches PCR 12, which the seal does not select "
                      "(tpmseal.BootPCRs [4, 7, 9])", v)
        self.assertIn("initrd reaches PCR 9, which the seal does not select (tpmseal.BootPCRs [4, 7, 12])",
                      finish.boot_input_violations(go=self.go("var BootPCRs = []uint{4, 7, 12}")))
        # A new input names the PCR its content reaches, or the build fails.
        self.assertEqual(finish.boot_input_violations(inputs=finish.BOOT_INPUTS + ((r"loader/keys/.*", (5,)),)),
                         ["loader/keys/.* reaches PCR 5, which the seal does not select (tpmseal.BootPCRs [4, 7, 9, 12])"])
        with self.assertRaises(ValueError):
            finish.sealed_pcrs(self.go("var BootPCRs = []uint{}"))

    def test_the_built_entry_carries_every_shipped_word(self):
        words = finish.config_cmdline()
        for w in ("rootflags=prjquota,noexec", "init_on_free=1", "systemd.swap=0", "panic=10", "cgroup_no_v1=all,named"):
            self.assertIn(w, words)
        entry = "options %s usrhash=%s\n" % (" ".join(words), "a" * 64)
        self.assertEqual(finish.cmdline_violations(entry), [])
        for i, w in enumerate(words):
            with self.subTest(dropped=w[:40]):
                dropped = "options %s usrhash=%s\n" % (" ".join(words[:i] + words[i + 1:]), "a" * 64)
                self.assertEqual(finish.cmdline_missing(dropped), [MISSING % w[:80]])
                self.assertIn(MISSING % w[:80], finish.cmdline_violations(dropped))

    def test_words_are_counted(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        conf = pathlib.Path(tmp.name) / "mkosi.conf"
        conf.write_text("[Content]\nKernelCommandLine=console=tty0 console=tty0 \"q=1\"\n")
        self.assertEqual(finish.cmdline_missing("options console=tty0 console=tty0 q=1\n", conf), [])
        self.assertEqual(finish.cmdline_missing("options console=tty0 q=1\n", conf), [MISSING % "console=tty0"])
        self.assertEqual(finish.cmdline_missing("options console=tty0 console=tty0\n", conf), [MISSING % '"q=1"'])

    def test_postinst_writes_the_command_line_onto_usr(self):
        """mkosi.postinst's step, run on mkosi's config JSON: the words as mkosi read them, one line."""
        text = (MK / "mkosi.postinst").read_text()
        start = text.index("python3 -I -c 'import json, os, sys\n")
        end = text.index("' > \"$BUILDROOT/usr/lib/agentos/boot-cmdline\"\n", start)
        script = text[start + len("python3 -I -c '"):end]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        conf = pathlib.Path(tmp.name) / "config.json"

        def run(words):
            conf.write_text(json.dumps({"KernelCommandLine": words}))
            return subprocess.run([sys.executable, "-I", "-c", script], env={"MKOSI_CONFIG": str(conf)},
                                  capture_output=True, text=True)
        r = run(["rw", "init_on_free=1"])
        self.assertEqual((r.returncode, r.stdout), (0, "rw init_on_free=1\n"))
        for bad in ([], "rw", ["rw", 1], ["rw\tx"], ["rw\u00e9"]):
            with self.subTest(bad=bad):
                r = run(bad)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main()
