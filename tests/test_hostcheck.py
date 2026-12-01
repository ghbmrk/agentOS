# HOST-1e host-untouched check (spec A1, HW-8): snapshot, diff against
# HW-8's disclosed list, and the QEMU/OVMF/swtpm run with a Windows-like
# second disk. REQ: HW-8
#
# The unit tests run everywhere. The QEMU tests boot the stand-in guest and
# need qemu, OVMF, swtpm, tpm2-tools and virt-fw-vars; they run when
# HOSTCHECK_QEMU=1 (the `hostcheck` CI job) and fail rather than skip there if
# a tool is missing. HOSTCHECK_KERNEL names the guest kernel; HOSTCHECK_TOOLS_ROOT, if set,
# a root holding qemu, swtpm and OVMF (CI: the image's Debian snapshot, #4906).
import argparse
import hashlib
import importlib.machinery
import importlib.util
import http.server
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import hostcheck  # noqa: E402

sys.path.insert(0, str(ROOT / "tests"))
from test_workflows import job_steps  # noqa: E402

GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
SYSTEMD = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
SHIM = "605dab50-e046-4300-abb6-3dd810dd8b23"
MOR = "e20939be-32d4-41be-a150-897f85d49829:MemoryOverwriteRequestControl"
COUNTER_ATTRS = 0x02040014  # authwrite|counter|authread|no_da, as tpmseal makes it


def snap(**over):
    s = {
        "disk": {"win": "aa" * 32},
        "uefi": {f"{GLOBAL}:BootOrder": {"attr": 7, "sha256": "11"},
                 f"{GLOBAL}:Boot0000": {"attr": 7, "sha256": "22"}},
        "tpm-nv": {"0x1500020": {"name": "n1", "attributes": 0x20060006, "size": 8, "data": "d1"}},
        "tpm-persistent": {},
        "tpm-setting": {"lockoutAuthSet": 0, "TPM2_PT_MAX_AUTH_FAIL": 3},
        "uefi-source": "varstore",
    }
    for k, v in over.items():
        s[k.replace("_", "-")] = v
    return s


def flagged(report):
    return {(f["kind"], f["key"], f["change"]) for f in report["flagged"]}


class DiffTest(unittest.TestCase):
    def setUp(self):
        self.allow = hostcheck.load_allow()

    def check(self, before, after, **kw):
        return hostcheck.evaluate(before, after, self.allow, **kw)

    def test_identical_passes(self):
        r = self.check(snap(), snap())
        self.assertTrue(r["pass"])
        self.assertEqual(r["flagged"], [])

    def test_disk_write_flagged(self):
        r = self.check(snap(), snap(disk={"win": "bb" * 32}))
        self.assertFalse(r["pass"])
        self.assertEqual(flagged(r), {("disk", "win", "changed")})

    def test_new_uefi_variable_flagged(self):
        after = snap()
        after["uefi"]["0000-x:Canary"] = {"attr": 7, "sha256": "33"}
        self.assertEqual(flagged(self.check(snap(), after)), {("uefi", "0000-x:Canary", "added")})

    def test_removed_and_changed_uefi_variable_flagged(self):
        after = snap()
        del after["uefi"][f"{GLOBAL}:Boot0000"]
        after["uefi"][f"{GLOBAL}:BootOrder"] = {"attr": 7, "sha256": "99"}
        self.assertEqual(flagged(self.check(snap(), after)),
                         {("uefi", f"{GLOBAL}:Boot0000", "removed"),
                          ("uefi", f"{GLOBAL}:BootOrder", "changed")})

    def test_boot_order_disclosed_only_when_owner_changed_it(self):
        after = snap()
        after["uefi"][f"{GLOBAL}:BootOrder"] = {"attr": 7, "sha256": "99"}
        after["uefi"][f"{GLOBAL}:Boot0003"] = {"attr": 7, "sha256": "44"}
        self.assertFalse(self.check(snap(), after)["pass"])
        r = self.check(snap(), after, flags={"owner-boot-order"})
        self.assertTrue(r["pass"], r)
        self.assertEqual({d["change_id"] for d in r["disclosed"]}, {"boot-order"})

    def test_mok_and_other_shim_variables_are_not_disclosed(self):
        after = snap()
        after["uefi"]["605dab50-e046-4300-abb6-3dd810dd8b23:MokList"] = {"attr": 7, "sha256": "1"}
        self.assertFalse(self.check(snap(), after, flags={"owner-boot-order"})["pass"])

    def test_loader_token_and_sbat_level_disclosed(self):
        after = snap()
        after["uefi"][f"{SYSTEMD}:LoaderSystemToken"] = {"attr": 7, "sha256": "1"}
        after["uefi"][f"{SHIM}:SbatLevel"] = {"attr": 7, "sha256": "2"}
        r = self.check(snap(), after)
        self.assertTrue(r["pass"], r)
        self.assertEqual({d["change_id"] for d in r["disclosed"]},
                         {"loader-system-token", "sbat-level"})

    def test_new_nv_index_flagged(self):
        after = snap()
        after["tpm-nv"]["0x1500016"] = {"name": "n2", "attributes": 0x20060006, "size": 8, "data": "x"}
        self.assertEqual(flagged(self.check(snap(), after)), {("tpm-nv", "0x1500016", "added")})

    def test_written_existing_nv_index_flagged(self):
        after = snap()
        after["tpm-nv"]["0x1500020"] = dict(after["tpm-nv"]["0x1500020"], data="d2")
        self.assertEqual(flagged(self.check(snap(), after)), {("tpm-nv", "0x1500020", "changed")})

    def test_vault_counter_disclosed_only_in_its_shape(self):
        ok = snap()
        ok["tpm-nv"]["0x18a0b0c"] = {"name": "c", "attributes": COUNTER_ATTRS | hostcheck.NV_WRITTEN,
                                     "size": 8, "data": None}
        r = self.check(snap(), ok)
        self.assertTrue(r["pass"], r)
        self.assertEqual([d["change_id"] for d in r["disclosed"]], ["tpm-vault-counter"])
        for bad in ({"attributes": COUNTER_ATTRS | 1 << 17},  # owner-readable: not tpmseal's
                    {"size": 16}):
            after = snap()
            after["tpm-nv"]["0x18a0b0c"] = dict(ok["tpm-nv"]["0x18a0b0c"], **bad)
            self.assertFalse(self.check(snap(), after)["pass"], bad)
        outside = snap()
        outside["tpm-nv"]["0x1c00000"] = ok["tpm-nv"]["0x18a0b0c"]
        self.assertFalse(self.check(snap(), outside)["pass"])
        # A counter the PC already had is never redefined.
        before = snap()
        before["tpm-nv"]["0x18a0b0c"] = dict(ok["tpm-nv"]["0x18a0b0c"], name="old")
        self.assertFalse(self.check(before, ok)["pass"])

    def test_srk_disclosed_only_when_added(self):
        after = snap(tpm_persistent={"0x81000001": "srk"})
        r = self.check(snap(), after)
        self.assertTrue(r["pass"], r)
        replaced = self.check(snap(tpm_persistent={"0x81000001": "windows"}), after)
        self.assertEqual(flagged(replaced), {("tpm-persistent", "0x81000001", "changed")})
        other = self.check(snap(), snap(tpm_persistent={"0x81000002": "x"}))
        self.assertFalse(other["pass"])

    def test_lockout_settings_disclosed(self):
        after = snap(tpm_setting={"lockoutAuthSet": 1, "TPM2_PT_MAX_AUTH_FAIL": 32})
        self.assertTrue(self.check(snap(), after)["pass"])
        owner = snap(tpm_setting={"lockoutAuthSet": 0, "TPM2_PT_MAX_AUTH_FAIL": 3, "ownerAuthSet": 1})
        self.assertFalse(self.check(snap(tpm_setting=dict(owner["tpm-setting"], ownerAuthSet=0)), owner)["pass"])

    def test_rtc_write_flagged(self):
        r = self.check(snap(), snap(), rtc_writes=[{"phase": "task", "offset": 0}])
        self.assertFalse(r["pass"])
        self.assertEqual(flagged(r), {("rtc", "task", "written")})

    def test_rtc_writes_after_the_os_starts_in_each_post_are_the_guests(self):
        # OVMF sets the clock's registers on every power-on self-test, and
        # QEMU throttles RTC_CHANGE to one event a second, so how many events
        # the firmware's writes make varies (CI saw 1 and 2). A write is the
        # guest's when it comes after the OS started (the STOP its os step
        # asks QEMU for) and before the next reset.
        ev = lambda t, name, **d: {"event": name, "timestamp": {"seconds": t, "microseconds": 0}, "data": d}
        events = [ev(1, "RTC_CHANGE", offset=0), ev(2, "RTC_CHANGE", offset=-1), ev(6, "RESET"),
                  ev(7, "RTC_CHANGE", offset=0), ev(12, "RTC_CHANGE", offset=0), ev(20, "SHUTDOWN")]
        marked = lambda *ts: sorted(events + [ev(t, "STOP") for t in ts], key=lambda e: e["timestamp"]["seconds"])
        self.assertEqual(hostcheck.guest_rtc_writes(marked(3, 8)), [events[4]])
        self.assertEqual(hostcheck.guest_rtc_writes(marked(3, 13)), [])
        self.assertEqual(hostcheck.guest_rtc_writes(events), [])
        self.assertEqual(hostcheck.guest_rtc_writes(marked(0.5)), [events[0], events[1]])

    def test_a_throttled_rtc_event_counts_where_its_timestamp_puts_it(self):
        # #5256 item 2: QEMU holds back an RTC_CHANGE within a second of the last one and sends it
        # later with its write's timestamp, so it can arrive after the reboot that followed the
        # write. Ordered by arrival it would fall in the firmware's window and pass; by QEMU's one
        # clock it is the guest's. The same holds for a firmware write sent after the OS's mark.
        ev = lambda t, name, **d: {"event": name, "timestamp": {"seconds": t, "microseconds": 0}, "data": d}
        write = ev(9, "RTC_CHANGE", offset=5)
        self.assertEqual(hostcheck.guest_rtc_writes([ev(3, "STOP"), ev(10, "RESET"), write]), [write])
        firmware = ev(2, "RTC_CHANGE", offset=0)
        self.assertEqual(hostcheck.guest_rtc_writes([ev(3, "STOP"), firmware, ev(20, "SHUTDOWN")]), [])

    def test_firmware_noise_excluded_for_uefi_only(self):
        noisy = f"eb704011-1402-11d3-8e77-00a0c969723b:MTC"
        before, after = snap(), snap(disk={"win": "cc" * 32})
        before["uefi"][noisy] = {"attr": 7, "sha256": "1"}
        after["uefi"][noisy] = {"attr": 7, "sha256": "2"}
        r = self.check(before, after, noise={("uefi", noisy), ("disk", "win")})
        self.assertEqual(flagged(r), {("disk", "win", "changed")})
        self.assertEqual([n["key"] for n in r["noise"]], [noisy])

    def test_missing_part_is_an_error_not_a_pass(self):
        after = snap()
        del after["tpm-nv"]
        with self.assertRaises(hostcheck.HostcheckError):
            self.check(snap(), after)

    def test_mor_set_disclosed_only_after_an_unclean_end(self):
        # The EFI stub sets MOR at every boot; an orderly shutdown clears it (#4794).
        before = snap()
        before["uefi"][MOR] = {"attr": 7, "sha256": "00"}
        after = snap()
        after["uefi"][MOR] = {"attr": 7, "sha256": "01"}
        self.assertEqual(flagged(self.check(before, after)), {("uefi", MOR, "changed")})
        self.assertEqual(flagged(self.check(before, after, flags={"owner-boot-order"})),
                         {("uefi", MOR, "changed")})
        r = self.check(before, after, flags={"unclean-end"})
        self.assertTrue(r["pass"], r)
        self.assertEqual([d["change_id"] for d in r["disclosed"]], ["mor"])

    def test_unclean_end_allows_nothing_but_mor_changed(self):
        before = snap()
        before["uefi"][MOR] = {"attr": 7, "sha256": "00"}
        for name, edit, want in [
            ("mor created", lambda a: a["uefi"].__setitem__(MOR, {"attr": 7, "sha256": "01"}), "added"),
            ("mor removed", lambda a: a["uefi"].pop(MOR), "removed"),
        ]:
            with self.subTest(name):
                b = before if want != "added" else snap()
                after = json.loads(json.dumps(b))
                edit(after)
                self.assertEqual(flagged(self.check(b, after, flags={"unclean-end"})), {("uefi", MOR, want)})
        # Neighbours present before and changed after, so only the rule's key can reject them.
        neighbours = ["bb983ccf-151d-40e1-a07b-4a17be168292:MemoryOverwriteRequestControlLock",  # MORLock
                      f"{MOR}Lock", f"{GLOBAL}:MemoryOverwriteRequestControl",
                      f"x{MOR}"]
        for key in neighbours:
            with self.subTest(key):
                b = json.loads(json.dumps(before))
                b["uefi"][key] = {"attr": 7, "sha256": "00"}
                after = json.loads(json.dumps(b))
                after["uefi"][MOR] = {"attr": 7, "sha256": "01"}
                after["uefi"][key] = {"attr": 7, "sha256": "01"}
                self.assertEqual(flagged(self.check(b, after, flags={"unclean-end"})), {("uefi", key, "changed")})


class PhaseFlagsTest(unittest.TestCase):
    def test_only_the_unclean_phase_gets_the_flag(self):
        phases = hostcheck.standin_phases("")
        self.assertEqual(hostcheck.phase_flags("task", phases["task"], ["owner-boot-order"]), ["owner-boot-order"])
        self.assertEqual(hostcheck.phase_flags("restart", phases["restart"], []), [])
        self.assertEqual(hostcheck.phase_flags("unclean", phases["unclean"], []), ["unclean-end"])

    def test_unclean_phase_must_end_in_a_power_cut(self):
        orderly = hostcheck.standin_phases("")["task"]
        # #5256 item 3: a bare QMP quit could fire after the guest halted or before it ran anything;
        # only the power cut, which waits for the guest's fresh answer, ends the phase.
        for steps in (orderly, [], [("Linux version", "os"), ("HOSTCHECK-READY", "qmp:system_powerdown")],
                      [("Linux version", "os"), ("HOSTCHECK-READY", "qmp:quit")]):
            with self.subTest(steps=steps):
                with self.assertRaises(hostcheck.HostcheckError):
                    hostcheck.phase_flags("unclean", steps, [])

    def test_unclean_phase_holds_no_orderly_end(self):
        # M12: an unclean phase that shuts down or reboots in order before its quit would leave MOR
        # cleared yet be judged unclean, so a later MOR left set would pass as disclosed.
        os_start, cut = ("Linux version", "os"), ("HOSTCHECK-READY", "power-cut")
        hostcheck.phase_flags("unclean", [os_start, ("HOSTCHECK-READY", "serial:task -\n"), ("DONE", None), cut], [])
        for steps in ([os_start, ("HOSTCHECK-READY", "qmp:system_powerdown"), cut],
                      [os_start, ("HOSTCHECK-READY", "qmp:system_reset"), cut],
                      [os_start, ("HOSTCHECK-READY", "serial:reboot\n"), os_start, cut],
                      [("HOSTCHECK-READY", "serial:reboot\n"), os_start, cut],
                      [cut]):
            with self.subTest(steps=steps):
                with self.assertRaises(hostcheck.HostcheckError):
                    hostcheck.phase_flags("unclean", steps, [])

    def test_an_orderly_end_the_guest_makes_fails_the_unclean_phase(self):
        # The guest can shut down or reboot on its own; QEMU's events show it.
        ev = lambda name, t, reason: {"event": name, "timestamp": {"seconds": t, "microseconds": 0},
                                      "data": {"guest": reason != "host-qmp-quit", "reason": reason}}
        cut, os_mark = ev("SHUTDOWN", 30, "host-qmp-quit"), {"event": "STOP", "timestamp": {"seconds": 10,
                                                                                            "microseconds": 0}}
        hostcheck.power_cut_only("unclean", [ev("RESET", 5, "guest-reset"), os_mark, cut])
        for events in ([os_mark, ev("SHUTDOWN", 20, "guest-shutdown")],
                       [os_mark, ev("SHUTDOWN", 20, "guest-shutdown"), cut],
                       [os_mark, ev("RESET", 20, "guest-reset"), cut],
                       [os_mark, ev("RESET", 10, "host-qmp-system-reset"), cut],
                       [ev("SHUTDOWN", 20, "host-signal")],
                       # No quit seen (a reader that lost events), a quit not last, or two quits.
                       [], [ev("RESET", 5, "guest-reset")], [cut, ev("RTC_CHANGE", 31, None)], [cut, cut]):
            with self.subTest(events=events):
                with self.assertRaisesRegex(hostcheck.HostcheckError, "not in a power cut"):
                    hostcheck.power_cut_only("unclean", [os_mark] + events if events[:1] != [os_mark] else events)

    def test_a_reset_is_placed_by_its_place_in_qemus_stream_not_by_a_clock(self):
        # #5256 item 2: RESET, STOP and SHUTDOWN reach QMP unthrottled, in the order they happen, so
        # their order decides; a timestamp that says otherwise (a stepped clock) changes nothing.
        ev = lambda name, t, **d: {"event": name, "timestamp": {"seconds": t, "microseconds": 0}, "data": d}
        cut = ev("SHUTDOWN", 30, reason="host-qmp-quit")
        hostcheck.power_cut_only("unclean", [ev("RESET", 50, reason="guest-reset"), ev("STOP", 10), cut])
        with self.assertRaisesRegex(hostcheck.HostcheckError, "rebooted"):
            hostcheck.power_cut_only("unclean", [ev("STOP", 10), ev("RESET", 5, reason="guest-reset"), cut])

    def test_a_qmp_reader_that_stops_early_fails_the_boot(self):
        # A line the reader cannot parse ends it before EOF: later events (a guest shutdown) would be
        # lost and the phase judged on what came before, so the boot fails instead.
        def reader(stream):
            q = hostcheck.Qemu.__new__(hostcheck.Qemu)
            q.label, q.events, q.qmp_file = "unclean", [], stream
            q.qmp_reader = unittest.mock.Mock(is_alive=lambda: False)
            q._read_qmp()
            return q

        import io
        quit_ = b'{"event": "SHUTDOWN", "data": {"reason": "host-qmp-quit"}}\n'
        q = reader(io.BytesIO(b'{"return": {}}\n' + quit_))
        q._qmp_done()
        self.assertEqual([e["event"] for e in q.events], ["SHUTDOWN"])
        q = reader(io.BytesIO(b'not json\n{"event": "SHUTDOWN", "data": {"reason": "guest-shutdown"}}\n' + quit_))
        self.assertEqual(q.events, [])
        with self.assertRaisesRegex(hostcheck.HostcheckError, "not read to the end"):
            q._qmp_done()
        with tempfile.TemporaryDirectory() as d:  # wait() checks it for every boot
            q.work, q.sock_dir, q.os_marks = pathlib.Path(d), os.path.join(d, "s"), 0
            q.args = argparse.Namespace(tools_root=None, ld_log=None)
            q.proc = unittest.mock.Mock(returncode=0)
            q.swtpm = unittest.mock.Mock()
            with self.assertRaisesRegex(hostcheck.HostcheckError, "not read to the end"):
                q.wait(time.monotonic() + 5)

        class Broken(io.BytesIO):
            def __iter__(self):
                raise OSError("reset")  # QEMU gone: EOF by another name
        reader(Broken())._qmp_done()
        q = reader(io.BytesIO(quit_))
        q.qmp_reader = unittest.mock.Mock(is_alive=lambda: True)
        with self.assertRaisesRegex(hostcheck.HostcheckError, "reader still running"):
            q._qmp_done()

    def test_operator_cannot_flag_a_whole_qemu_run_unclean(self):
        with self.assertRaises(SystemExit):
            hostcheck.main(["qemu", "--work", "/nonexistent/x", "--kernel", "k", "--initrd", "i",
                            "--host-disk", "w=/dev/null", "--flag", "unclean-end"])


class CmdQemuTest(unittest.TestCase):
    """cmd_qemu's own wiring, with QEMU and the snapshots stubbed (M9)."""

    def run_qemu(self, phases, file_phases, events, flags=(), source=("--image", "/x/agentos.img"), on_boot=None, stubs=None,
                 extra=()):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "vars.fd").write_bytes(b"")
            (d / "phases.json").write_text(json.dumps(file_phases))
            seen, judged = [], []

            def boot_once(args, work, label, steps, boot):
                seen.append((label, steps, boot))
                if on_boot:
                    on_boot(args, label)
                return {"rtc": [], "errors": [], "events": events.get(label, [])}

            evaluate = hostcheck.evaluate

            def spy(before, after, allow, flags=(), **kw):
                judged.append(list(flags))
                return evaluate(before, after, allow, flags=flags, **kw)

            argv = ["qemu", "--work", str(d / "work"), *source, "--phases-file",
                    str(d / "phases.json"), "--host-disk", "w=/dev/null", "--ovmf-vars", str(d / "vars.fd"),
                    "--phases", phases, *extra] + [a for f in flags for a in ("--flag", f)]
            with unittest.mock.patch.multiple(hostcheck, boot_once=boot_once, seed_tpm=lambda a, w: None,
                                              qemu_snapshot=lambda a, w: snap(), evaluate=spy, **(stubs or {})):
                rc = hostcheck.main(argv)
            report = d / "work" / "report.json"
            return rc, seen, judged, json.loads(report.read_text()) if report.exists() else None

    PHASES = {"task": [["Linux version", "os"], ["READY", "serial:task\n"], ["READY", "serial:poweroff\n"]],
              "unclean": [["Linux version", "os"], ["READY", "power-cut"]]}
    CUT = {"event": "SHUTDOWN", "timestamp": {"seconds": 30, "microseconds": 0},
           "data": {"guest": False, "reason": "host-qmp-quit"}}

    def test_flags_reach_each_phase_and_unclean_end_the_unclean_phase_alone(self):
        sizes = []

        def blank_size(args, label):
            if label.startswith("firmware-"):
                sizes.append(os.path.getsize(pathlib.Path(args.work) / "blank-usb.img"))

        rc, seen, judged, report = self.run_qemu("task,unclean,task", self.PHASES, {"unclean": [self.CUT]},
                                                 flags=["owner-boot-order"], on_boot=blank_size)
        self.assertEqual(rc, 0, report)
        self.assertEqual(len(sizes), 2)
        self.assertTrue(all(sizes), sizes)  # a drive the firmware can see: a zero-byte one may get no option
        self.assertEqual([s[0] for s in seen], ["firmware-1", "firmware-2", "task", "unclean", "task"])
        # The firmware-only boots have a blank USB drive at the image's slot, so the boot option the
        # firmware adds for a plugged drive is in the baseline (HOST-1e2); the image is never attached.
        blank = [s[2] for s in seen[:2]]
        self.assertEqual(blank[0], blank[1])
        self.assertEqual(blank[0][0], "-drive")
        self.assertRegex(blank[0][1], r"\Aif=none,id=agentos,format=raw,file=.*/work/blank-usb\.img\Z")
        self.assertEqual(blank[0][2:], seen[2][2][2:6])  # the same controller and slot as the image's
        self.assertNotIn("/x/agentos.img", " ".join(blank[0]))
        self.assertTrue(all(s[2] for s in seen[2:]))
        self.assertEqual(seen[3][1], [tuple(x) for x in self.PHASES["unclean"]])
        self.assertEqual(judged, [["owner-boot-order"], ["owner-boot-order", "unclean-end"], ["owner-boot-order"]])
        rc, _, judged, _ = self.run_qemu("unclean", self.PHASES, {"unclean": [self.CUT]})
        self.assertEqual((rc, judged), (0, [["unclean-end"]]))

    def test_credentials_and_memory_reach_the_os_boots_alone(self):
        # HOST-1e2: the image's responder rides as SMBIOS credentials on its own boots; the firmware-only
        # boots get none.
        with tempfile.TemporaryDirectory() as d:
            unit = pathlib.Path(d, "unit")
            unit.write_bytes(b"[Unit]\nDescription=x\n")
            memory = []
            rc, seen, _, _ = self.run_qemu("task", self.PHASES, {}, on_boot=lambda a, label: memory.append(a.memory),
                                           extra=("--credential", f"systemd.extra-unit.x@y.service={unit}",
                                                  "--memory", "8192"))
            self.assertEqual(rc, 0)
            self.assertEqual(memory, [8192] * 3)
            self.assertNotIn("-smbios", seen[0][2] + seen[1][2])
            boot = seen[2][2]
            want = "type=11,value=io.systemd.credential.binary:systemd.extra-unit.x@y.service=W1VuaXRdCkRlc2NyaXB0aW9uPXgK"
            self.assertEqual(boot[-2:], ["-smbios", want])
            rc, _, _, _ = self.run_qemu("task", self.PHASES, {}, on_boot=lambda a, label: memory.append(a.memory))
            self.assertEqual(memory[-1], 1024)
            for bad in ("noequals", f"a,b={unit}", f"a b={unit}", f"={unit}", "x=/nonexistent/file"):
                with self.subTest(bad):
                    rc, seen, _, report = self.run_qemu("task", self.PHASES, {}, extra=("--credential", bad))
                    self.assertEqual((rc, report), (2, None))
                    self.assertEqual(seen, [])  # refused before any boot

    def test_the_memory_reaches_qemus_command(self):
        # --memory reaches QEMU itself, not only the args each boot gets (Potency on #5816).
        class Built(Exception):
            pass

        for memory in (1536, 8192):
            with self.subTest(memory), tempfile.TemporaryDirectory() as d:
                # main hands each boot its parsed --memory (test_credentials_and_memory_reach_the_os_boots_alone).
                args = argparse.Namespace(memory=memory, tools_root=None, ovmf_code="code.fd", host_disks_bus=[])
                popened = []

                def popen(args_, name, argv, seen=popened, **kw):
                    seen.append((name, argv))
                    return unittest.mock.Mock()

                def connect(path, proc):
                    raise Built

                with unittest.mock.patch.multiple(hostcheck, stack_popen=popen, _wait_path=lambda p: None,
                                                  _connect=connect, qemu_data_args=lambda root: []), \
                        unittest.mock.patch.object(hostcheck.tempfile, "mkdtemp", lambda **kw: d), \
                        self.assertRaises(Built):
                    hostcheck.Qemu(args, pathlib.Path(d), "task")
                (_, cmd), = [x for x in popened if x[0] == "qemu-system-x86_64"]
                i = cmd.index("-m")
                self.assertEqual(cmd[i + 1], str(memory))
                self.assertNotIn("-m", cmd[i + 1:])

    def test_a_phases_file_replaces_the_stand_ins_phases(self):
        # The halting-guest QEMU test boots the stand-in with its own unclean phase (#5256).
        _, seen, _, _ = self.run_qemu("unclean", self.PHASES, {"unclean": [self.CUT]},
                                      source=("--kernel", "k", "--initrd", "i"))
        self.assertEqual(seen[2][1], [tuple(x) for x in self.PHASES["unclean"]])
        self.assertEqual(seen[2][2][:2], ["-kernel", "k"])
        self.assertEqual([s[2] for s in seen[:2]], [None, None])  # the stand-in's firmware-only boots: no drive

    def test_an_unclean_phase_from_a_phases_file_with_an_orderly_end_is_refused(self):
        # The row's failure path: a phases file whose unclean phase powers off in order before the quit.
        shaped = dict(self.PHASES, unclean=[["Linux version", "os"], ["READY", "qmp:system_powerdown"],
                                            ["X", "power-cut"]])
        rc, seen, judged, report = self.run_qemu("unclean", shaped, {})
        self.assertEqual((rc, judged, report), (2, [], None))
        self.assertEqual([s[0] for s in seen], ["firmware-1", "firmware-2"])  # refused before it boots
        # A guest that powers off on its own, told by the console alone, is caught by QEMU's events.
        off = {"event": "SHUTDOWN", "timestamp": {"seconds": 20, "microseconds": 0},
               "data": {"guest": True, "reason": "guest-shutdown"}}
        rc, _, judged, report = self.run_qemu("unclean", self.PHASES, {"unclean": [off, self.CUT]})
        self.assertEqual((rc, judged, report), (2, [], None))


    def test_a_record_written_after_its_process_was_checked_fails_the_run(self):
        # #5231: stack_done checks the records as each stack process ends; one written after that (by a
        # child still running) is caught by one more sweep before report.json is written.
        class Listing:
            pid, returncode = 1, 0

            def communicate(self, timeout=None):
                return os.path.join(root, "usr/share/qemu") + "\n", None

        with tempfile.TemporaryDirectory() as root:
            fake_root(root)
            for where, want in ((root, 0), ("/lib/x86_64-linux-gnu", 2)):
                def late(args, label):
                    if label == "unclean":
                        pathlib.Path(f"{args.ld_log}.9").write_bytes(os.fsencode(f"{where}/libc.so.6\0"))
                with self.subTest(where):
                    rc, _, _, report = self.run_qemu(
                        "unclean", self.PHASES, {"unclean": [self.CUT]}, on_boot=late,
                        source=("--image", "/x/agentos.img", "--tools-root", root),
                        stubs=dict(stack_popen=lambda *a, **kw: Listing(), stack_done=lambda a, p: None))
                    self.assertEqual((rc, report is None), (want, want == 2))


class DriveTest(unittest.TestCase):
    """Qemu.drive against a scripted console: the OS mark and the power cut's liveness check (#5256)."""

    def qemu(self, answer):
        q = hostcheck.Qemu.__new__(hostcheck.Qemu)
        q.label, q.console, q.os_marks, q.sent = "unclean", bytearray(b"Linux version 6\r\nHOSTCHECK-READY\r\n"), 0, []
        q.proc = unittest.mock.Mock(poll=lambda: None)
        q._qmp_send = lambda msg: q.sent.append(("qmp", msg["execute"]))

        def sendall(data):
            q.sent.append(("serial", data))
            if reply := answer(data.decode()):
                q.console += reply.encode()
        q.serial = unittest.mock.Mock(sendall=sendall)
        return q

    def drive(self, q, steps=(("Linux version", "os"), ("HOSTCHECK-READY", "power-cut"))):
        with unittest.mock.patch.object(hostcheck, "ALIVE_WAIT", 0.2):
            q.drive(list(steps), time.monotonic() + 60)

    def test_the_os_start_is_a_stop_in_qemus_own_stream(self):
        q = self.qemu(lambda line: f"{line.replace('alive', 'HOSTCHECK-ALIVE')}\r\n")
        self.drive(q)
        self.assertEqual(q.os_marks, 1)
        self.assertEqual(q.sent[:2], [("qmp", "stop"), ("qmp", "cont")])

    def test_the_power_cut_quits_only_after_a_fresh_answer(self):
        q = self.qemu(lambda line: f"echo {line}HOSTCHECK-ALIVE {line.split()[1]}\r\n")
        self.drive(q)
        (kind, challenge), quit_ = q.sent[2:]
        self.assertEqual(kind, "serial")
        self.assertRegex(challenge, rb"^alive [0-9a-f]{16}\n$")
        self.assertEqual(quit_, ("qmp", "quit"))
        nonces = set()
        for _ in range(3):
            q = self.qemu(lambda line: f"HOSTCHECK-ALIVE {line.split()[1]}\r\n")
            self.drive(q)
            nonces.add(q.sent[2][1])
        self.assertEqual(len(nonces), 3)

    def test_a_guest_that_does_not_answer_is_not_cut_and_fails_naming_the_line(self):
        # A halted guest prints nothing; the kernel's echo of the challenge, an answer printed before
        # it, or one with another nonce are not answers.
        for name, console, answer in [
                ("halted", b"", lambda line: None),
                ("tty echo", b"", lambda line: line),
                ("stale", b"HOSTCHECK-ALIVE 0123456789abcdef\r\n", lambda line: None),
                ("wrong nonce", b"", lambda line: "HOSTCHECK-ALIVE 0123456789abcdef\r\n")]:
            with self.subTest(name):
                q = self.qemu(answer)
                q.console += console
                start = time.monotonic()
                with self.assertRaisesRegex(hostcheck.HostcheckError, r"unclean: no 'HOSTCHECK-ALIVE [0-9a-f]{16}'"):
                    self.drive(q)
                self.assertNotIn(("qmp", "quit"), q.sent)
                self.assertLess(time.monotonic() - start, 30)  # ALIVE_WAIT bounds it, not the run's deadline

    def test_each_step_waits_for_a_match_after_the_last(self):
        # The restart phase waits for the OS's first line twice; one boot's line must not serve both.
        q = self.qemu(lambda line: None)
        with self.assertRaisesRegex(hostcheck.HostcheckError, "no 'Linux version' on the console in time"):
            q.drive([("Linux version", "os"), ("Linux version", "os")], time.monotonic() + 0.3)
        self.assertEqual(q.os_marks, 1)

    def test_stop_events_must_match_the_os_marks(self):
        # A STOP QEMU sent on its own (a disk error) would pass for an OS start.
        with tempfile.TemporaryDirectory() as d:
            for marks, events, ok in ((1, [{"event": "STOP"}], True), (1, [], False),
                                      (1, [{"event": "STOP"}, {"event": "STOP"}], False)):
                with self.subTest(marks=marks, events=events):
                    q = hostcheck.Qemu.__new__(hostcheck.Qemu)
                    q.label, q.work, q.sock_dir, q.os_marks = "task", pathlib.Path(d), os.path.join(d, "s"), marks
                    q.events = [dict(e, timestamp={"seconds": 1, "microseconds": 0}) for e in events]
                    q.args = argparse.Namespace(tools_root=None, ld_log=None)
                    q.proc, q.swtpm = unittest.mock.Mock(returncode=0), unittest.mock.Mock()
                    q.qmp_reader, q.qmp_error = unittest.mock.Mock(is_alive=lambda: False), None
                    if ok:
                        self.assertEqual(q.wait(time.monotonic() + 5), [])
                    else:
                        with self.assertRaisesRegex(hostcheck.HostcheckError, "STOP events for 1 OS starts"):
                            q.wait(time.monotonic() + 5)


class AllowListTest(unittest.TestCase):
    def test_entries_name_owner_guide_changes(self):
        # Every disclosed change the check allows is one the owner's guide
        # lists (broker/hostchange), and every UEFI or TPM item there has a
        # rule, so the check and the guide cannot drift apart.
        src = (ROOT / "broker" / "hostchange" / "hostchange.go").read_text()
        guide = {m.group(1): m.group(2) for m in re.finditer(r'\{"([a-z-]+)",\s*(UEFI|TPM|Windows)\}', src)}
        self.assertIn("boot-order", guide)
        allow = hostcheck.load_allow()
        ids = {r["change"] for r in allow}
        self.assertLessEqual(ids, set(guide))
        self.assertEqual(ids, {i for i, k in guide.items() if k in ("UEFI", "TPM")})

    # Keys each keyed rule must disclose; a rule added without one fails the test below.
    EXAMPLES = {"boot-order": [f"{GLOBAL}:BootOrder", f"{GLOBAL}:Boot0000", f"{GLOBAL}:Boot00FF"],
                "loader-system-token": [f"{SYSTEMD}:LoaderSystemToken"],
                "sbat-level": [f"{SHIM}:SbatLevel"],
                "mor": [MOR],
                "tpm-srk": ["0x81000001"],
                "tpm-lockout": ["lockoutAuthSet", "TPM2_PT_MAX_AUTH_FAIL", "TPM2_PT_LOCKOUT_INTERVAL",
                                "TPM2_PT_LOCKOUT_RECOVERY"]}

    def test_every_rule_key_is_anchored_and_flags_its_neighbours(self):
        # An unanchored or loosened key would disclose a variable or setting next to the one HW-8 names.
        allow = hostcheck.load_allow()
        flags = {"owner-boot-order", "unclean-end"}
        keyed = [r for r in allow if "key" in r]
        self.assertEqual({r["change"] for r in keyed}, set(self.EXAMPLES))
        self.assertTrue(all("range" in r for r in allow if "key" not in r))
        empty = dict({k: {} for k in hostcheck.KINDS}, **{"uefi-source": "varstore"})
        for rule in keyed:
            self.assertTrue(rule["key"].startswith("^") and rule["key"].endswith("$"), rule["key"])
            for key in self.EXAMPLES[rule["change"]]:
                guid, sep, name = key.rpartition(":")
                near = [f"x{key}", f"{key}x", f" {key}", f"{key}\n", key.lower() if key != key.lower() else key.upper()]
                if sep:
                    near += [f"{SYSTEMD if guid != SYSTEMD else SHIM}:{name}", f"{guid}:{name}x", f"{guid}:x{name}"]
                for change in rule["changes"]:
                    for k, want in [(key, "disclosed")] + [(n, "flagged") for n in near]:
                        with self.subTest(rule=rule["change"], key=k, change=change):
                            b, a = json.loads(json.dumps(empty)), json.loads(json.dumps(empty))
                            if change != "added":
                                b[rule["kind"]][k] = 0
                            if change != "removed":
                                a[rule["kind"]][k] = 1
                            r = hostcheck.evaluate(b, a, allow, flags=flags)
                            self.assertEqual([f["key"] for f in r[want]], [k], r)


# HOST-1e2b1 (#6135): what the S1 PC run needs from the tool. A third system
# reads the PC's RTC against an SNTP reference, the owner's opted-in disk
# (HW-8a) is named rather than waved through, and pcrlock pins nothing.
# REQ: HW-8, HW-8a
def rtc(offset):
    return {"rtc": 1_800_000_000, "reference": 1_800_000_000 - offset, "offset": offset, "server": "ntp.test"}


class RtcOffsetTest(unittest.TestCase):
    def check(self, before, after, **kw):
        return hostcheck.evaluate(before, after, hostcheck.load_allow(), **kw)

    def test_offset_moved_past_tolerance_is_flagged(self):
        # Natural drift and read error stay inside the tolerance; a write that moves the clock does not.
        self.assertTrue(self.check(snap(rtc=rtc(600.2)), snap(rtc=rtc(601.9)))["pass"])
        r = self.check(snap(rtc=rtc(600.2)), snap(rtc=rtc(0.1)))
        self.assertFalse(r["pass"])
        self.assertEqual(flagged(r), {("rtc", "offset", "changed")})
        self.assertFalse(self.check(snap(rtc=rtc(-100.0)), snap(rtc=rtc(-102.5)))["pass"])
        self.assertTrue(self.check(snap(rtc=rtc(-100.0)), snap(rtc=rtc(-102.5)), rtc_tolerance=3)["pass"])
        # A tolerance that is not a finite, non-negative number would switch the check off.
        for bad in (float("nan"), float("inf"), -1.0):
            with self.assertRaisesRegex(hostcheck.HostcheckError, "tolerance"):
                self.check(snap(rtc=rtc(600.0)), snap(rtc=rtc(0.0)), rtc_tolerance=bad)

    def test_a_tolerance_at_the_baseline_floor_is_refused(self):
        # A write to true time moves the offset by at least RTC_BASELINE_FLOOR, so a tolerance
        # that large would pass it: baseline 3600, after 0 and tolerance 4000 must not pass.
        floor = hostcheck.RTC_BASELINE_FLOOR
        for bad in (floor, 4000.0):
            with self.assertRaisesRegex(hostcheck.HostcheckError, "tolerance"):
                self.check(snap(rtc=rtc(3600.0)), snap(rtc=rtc(0.0)), rtc_tolerance=bad)
        r = self.check(snap(rtc=rtc(floor)), snap(rtc=rtc(0.0)), rtc_tolerance=floor - 0.5)
        self.assertEqual(flagged(r), {("rtc", "offset", "changed")})
        with tempfile.TemporaryDirectory() as d:
            b, a = pathlib.Path(d, "b.json"), pathlib.Path(d, "a.json")
            b.write_text(json.dumps(snap(rtc=rtc(3600.0))))
            a.write_text(json.dumps(snap(rtc=rtc(0.0))))
            with unittest.mock.patch("sys.stderr"):
                self.assertEqual(hostcheck.main(["diff", str(b), str(a), "--rtc-tolerance", "4000"]), 2)

    def test_a_baseline_near_true_time_is_flagged(self):
        # An image whose kernel writes true time into an RTC that was already near true time
        # leaves the offset where it was, so the baseline must start well away from it.
        r = self.check(snap(rtc=rtc(0.3)), snap(rtc=rtc(0.1)))
        self.assertFalse(r["pass"])
        self.assertEqual(flagged(r), {("rtc", "offset", "baseline-near-true-time")})
        self.assertIn("firmware setup", r["flagged"][0]["fix"])
        self.assertIn("rerun the session", r["flagged"][0]["fix"])
        floor = hostcheck.RTC_BASELINE_FLOOR
        self.assertTrue(self.check(snap(rtc=rtc(-floor)), snap(rtc=rtc(-floor)))["pass"])
        self.assertFalse(self.check(snap(rtc=rtc(floor - 1)), snap(rtc=rtc(floor - 1)))["pass"])
        nan = self.check(snap(rtc=rtc(float("nan"))), snap(rtc=rtc(float("nan"))))
        self.assertEqual(flagged(nan), {("rtc", "offset", "baseline-near-true-time"), ("rtc", "offset", "changed")})

    def test_snapshot_warns_on_a_baseline_near_true_time(self):
        # The operator learns at the snapshot, not at the diff after a whole session.
        for offset, warned in ((5.0, True), (-hostcheck.RTC_BASELINE_FLOOR, False)):
            with tempfile.TemporaryDirectory() as d, \
                    unittest.mock.patch.object(hostcheck, "snapshot", return_value=snap(rtc=rtc(offset))), \
                    unittest.mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                self.assertEqual(hostcheck.main(["snapshot", "--efivarfs", d, "--tcti", "device:/dev/null",
                                                 "--rtc-reference", "ntp.test", "-o", f"{d}/s.json"]), 0)
            self.assertEqual("firmware setup" in err.getvalue(), warned, err.getvalue())

    def test_offset_in_one_snapshot_only_is_flagged(self):
        # A run that forgot the RTC in one snapshot cannot pass as clean.
        for before, after in ((snap(rtc=rtc(1)), snap()), (snap(), snap(rtc=rtc(1)))):
            r = self.check(before, after)
            self.assertEqual(flagged(r), {("rtc", "offset", "missing")})
            self.assertIn("--rtc-reference", r["flagged"][0]["fix"])
        self.assertTrue(self.check(snap(), snap())["pass"])  # the QEMU run records no offset

    def test_a_pc_snapshot_without_an_offset_is_flagged(self):
        # Two PC snapshots taken without --rtc-reference (old or hand-made) would leave the RTC unchecked.
        pc = snap(uefi_source="efivarfs")
        for before, after in ((pc, pc), (snap(), pc), (pc, snap())):
            r = self.check(before, after)
            self.assertEqual(flagged(r), {("rtc", "offset", "missing")})
            self.assertIn("--rtc-reference", r["flagged"][0]["fix"])
        unknown = snap()
        del unknown["uefi-source"]
        self.assertEqual(flagged(self.check(unknown, unknown)), {("rtc", "offset", "missing")})
        self.assertTrue(self.check(snap(uefi_source="efivarfs", rtc=rtc(600)),
                                   snap(uefi_source="efivarfs", rtc=rtc(600)))["pass"])
        # The snapshot records where its UEFI variables came from.
        with unittest.mock.patch.object(hostcheck, "uefi_from_varstore", return_value={}), \
                unittest.mock.patch.object(hostcheck, "uefi_from_efivarfs", return_value={}), \
                unittest.mock.patch.object(hostcheck, "rtc_snapshot", return_value=rtc(600)):
            self.assertEqual(hostcheck.snapshot({}, varstore="v")["uefi-source"], "varstore")
            self.assertEqual(hostcheck.snapshot({}, efivarfs="e", rtc_reference="ntp.test")["uefi-source"], "efivarfs")

    def test_rtc_is_read_at_its_second_edge(self):
        # sysfs gives whole seconds; the edge where the value ticks gives the sub-second phase.
        reads = iter(["100\n", "100\n", "100\n", "101\n"])
        clock = iter([5.0, 5.1, 5.2, 5.3, 5.4, 5.5])
        value, at = hostcheck.rtc_at_edge(lambda: next(reads), lambda: next(clock), sleep=lambda s: None)
        self.assertEqual(value, 101)
        self.assertGreaterEqual(at, 5.2)
        self.assertLessEqual(at, 5.5)
        with self.assertRaisesRegex(hostcheck.HostcheckError, "did not tick"):
            t = iter(range(100))
            hostcheck.rtc_at_edge(lambda: "100\n", lambda: float(next(t)), sleep=lambda s: None)

    def sntp_server(self, reply):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(5)

        def serve():
            try:
                data, peer = sock.recvfrom(512)
            except OSError:
                return
            sock.sendto(reply(data), peer)
        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(sock.close)
        return sock.getsockname()[1]

    @staticmethod
    def ntp_reply(request, offset, echo=True, mode=4, stratum=2, leap=0):
        t = time.time() + offset
        secs = int(t)
        now = (secs + hostcheck.NTP_EPOCH).to_bytes(4, "big") + int((t - secs) * (1 << 32)).to_bytes(4, "big")
        out = bytearray(48)
        out[0] = (leap << 6) | (4 << 3) | mode
        out[1] = stratum
        out[24:32] = request[40:48] if echo else b"\1" * 8
        out[32:40] = now
        out[40:48] = now
        return bytes(out)

    def test_sntp_reference_checks_the_echo(self):
        port = self.sntp_server(lambda req: self.ntp_reply(req, 600))
        self.assertAlmostEqual(hostcheck.sntp_offset("127.0.0.1", port), 600, delta=0.5)
        for bad, why in (({"echo": False}, "echo"), ({"mode": 3}, "mode"), ({"stratum": 0}, "stratum"),
                         ({"leap": 3}, "leap indicator")):
            port = self.sntp_server(lambda req, bad=bad: self.ntp_reply(req, 0, **bad))
            with self.assertRaisesRegex(hostcheck.HostcheckError, why):
                hostcheck.sntp_offset("127.0.0.1", port)

    def test_server_names_parse(self):
        self.assertEqual(hostcheck.parse_server("ntp.test"), ("ntp.test", 123))
        self.assertEqual(hostcheck.parse_server("ntp.test:1123"), ("ntp.test", 1123))
        self.assertEqual(hostcheck.parse_server("fd00::1"), ("fd00::1", 123))
        self.assertEqual(hostcheck.parse_server("[fd00::1]:1123"), ("fd00::1", 1123))
        for bad in ("ntp.test:x", "ntp.test:0", "[fd00::1]:99999", ":123", "[]"):
            with self.assertRaises(hostcheck.HostcheckError, msg=bad):
                hostcheck.parse_server(bad)

    @staticmethod
    def timex(status, junk=0xA5):
        # struct timex on LP64: modes, 4 bytes of padding, four longs, then status at byte 40.
        raw = bytearray([junk]) * 512
        raw[40:44] = status.to_bytes(4, sys.byteorder)
        return bytes(raw)

    def test_the_timex_decode_reads_status_and_its_polarity(self):
        # The guard against a synchronised third system: a wrong offset or polarity fails open in silence,
        # so the decode is tested on crafted bytes with junk around status, and against adjtimex's return.
        self.assertTrue(hostcheck.timex_synced(self.timex(0), 0))
        self.assertTrue(hostcheck.timex_synced(self.timex(0x2001), 1))  # STA_PLL | STA_NANO: still synchronised
        self.assertFalse(hostcheck.timex_synced(self.timex(hostcheck.STA_UNSYNC), hostcheck.TIME_ERROR))
        self.assertFalse(hostcheck.timex_synced(self.timex(0x41, junk=0), hostcheck.TIME_ERROR))
        self.assertTrue(hostcheck.timex_synced(self.timex(hostcheck.STA_CLOCKERR), hostcheck.TIME_ERROR))
        # Status and return value disagree: the bytes were not read as the kernel wrote them.
        for status, ret in ((hostcheck.STA_UNSYNC, 0), (0, hostcheck.TIME_ERROR)):
            with self.assertRaisesRegex(hostcheck.HostcheckError, "does not match"):
                hostcheck.timex_synced(self.timex(status), ret)
        # A PPS fault (CONFIG_NTP_PPS) also returns TIME_ERROR with STA_UNSYNC clear: refused, naming that cause.
        with self.assertRaisesRegex(hostcheck.HostcheckError, "PPS"):
            hostcheck.timex_synced(self.timex(0x0004), hostcheck.TIME_ERROR)  # STA_PPSTIME, no STA_PPSSIGNAL

        def fake(status, ret):
            def adjtimex(buf):
                buf.raw = self.timex(status)
                return ret
            return adjtimex
        self.assertFalse(hostcheck.kernel_clock_synced(fake(hostcheck.STA_UNSYNC, hostcheck.TIME_ERROR)))
        self.assertTrue(hostcheck.kernel_clock_synced(fake(0, 0)))
        # The live kernel's answer passes the same agreement check, so the layout is the kernel's.
        self.assertIsInstance(hostcheck.kernel_clock_synced(), bool)

    def test_a_pc_snapshot_needs_an_rtc_reference(self):
        with tempfile.TemporaryDirectory() as d, \
                unittest.mock.patch("sys.stderr"), self.assertRaises(SystemExit) as e:
            hostcheck.main(["snapshot", "--efivarfs", d, "--tcti", "device:/dev/null", "-o", f"{d}/s.json"])
        self.assertEqual(e.exception.code, 2)

    def test_snapshot_refuses_while_the_kernel_clock_is_synchronised(self):
        # A synchronised kernel copies its clock into the RTC every 11 minutes,
        # which would hide the image's write behind the third system's.
        with tempfile.TemporaryDirectory() as d:
            dev = pathlib.Path(d, "since_epoch")
            dev.write_text("100\n")
            with unittest.mock.patch.object(hostcheck, "kernel_clock_synced", return_value=True), \
                    unittest.mock.patch.object(hostcheck, "sntp_offset", return_value=0.0):
                with self.assertRaisesRegex(hostcheck.HostcheckError, "synchronised") as e:
                    hostcheck.rtc_snapshot("ntp.test", device=dev)
                # A unit that is only stopped starts again at boot.
                self.assertIn("systemctl disable --now systemd-timesyncd", str(e.exception))
                self.assertIn("reboot", str(e.exception))
            with unittest.mock.patch.object(hostcheck, "kernel_clock_synced", return_value=False), \
                    unittest.mock.patch.object(hostcheck, "sntp_offset", return_value=10.0), \
                    unittest.mock.patch.object(hostcheck, "rtc_at_edge", return_value=(1000, 1600.25)):
                r = hostcheck.rtc_snapshot("ntp.test", device=dev)
        self.assertEqual(r["rtc"], 1000)
        self.assertAlmostEqual(r["offset"], 1000 - 1610.25)
        self.assertEqual(r["server"], "ntp.test")

    def test_a_bad_rtc_device_stops_the_snapshot(self):
        # A missing or garbled device is an operator error (exit 2), not a traceback.
        with tempfile.TemporaryDirectory() as d:
            garbled = pathlib.Path(d, "garbled")
            reads = iter(["12x\n", "13x\n"])
            with unittest.mock.patch.object(hostcheck, "kernel_clock_synced", return_value=False), \
                    unittest.mock.patch.object(hostcheck, "sntp_offset", return_value=0.0), \
                    unittest.mock.patch.object(pathlib.Path, "read_text", lambda self: next(reads)):
                with self.assertRaisesRegex(hostcheck.HostcheckError, "RTC"):
                    hostcheck.rtc_snapshot("ntp.test", device=garbled)
            with unittest.mock.patch.object(hostcheck, "kernel_clock_synced", return_value=False), \
                    unittest.mock.patch.object(hostcheck, "sntp_offset", return_value=0.0):
                with self.assertRaisesRegex(hostcheck.HostcheckError, "RTC"):
                    hostcheck.rtc_snapshot("ntp.test", device=pathlib.Path(d, "missing"))

    def test_the_clock_is_checked_before_the_disks_are_hashed(self):
        # A bad clock or server is reported before a full disk hash, not after it.
        hashed = []
        with unittest.mock.patch.object(hostcheck, "hash_disk", side_effect=hashed.append), \
                unittest.mock.patch.object(hostcheck, "rtc_snapshot",
                                           side_effect=hostcheck.HostcheckError("synchronised")):
            with self.assertRaises(hostcheck.HostcheckError):
                hostcheck.snapshot({"win": "/dev/null"}, efivarfs="e", rtc_reference="ntp.test")
        self.assertEqual(hashed, [])


class OptedInDiskTest(unittest.TestCase):
    def check(self, before, after, **kw):
        return hostcheck.evaluate(before, after, hostcheck.load_allow(), **kw)

    def test_only_the_named_disk_change_is_excluded(self):
        before = snap(disk={"win": "aa" * 32, "data": "cc" * 32})
        written = snap(disk={"win": "aa" * 32, "data": "dd" * 32})
        self.assertFalse(self.check(before, written)["pass"])
        r = self.check(before, written, opted_in_disk="data")
        self.assertTrue(r["pass"], r)
        self.assertEqual([(e["key"], e["requirement"]) for e in r["excluded"]], [("data", "HW-8a")])
        both = snap(disk={"win": "bb" * 32, "data": "dd" * 32})
        self.assertEqual(flagged(self.check(before, both, opted_in_disk="data")), {("disk", "win", "changed")})
        gone = snap(disk={"win": "aa" * 32})
        self.assertEqual(flagged(self.check(before, gone, opted_in_disk="data")), {("disk", "data", "removed")})
        # The flag names a disk, never another kind of key.
        after = snap(disk=before["disk"])
        after["uefi"][f"{GLOBAL}:BootOrder"] = {"attr": 7, "sha256": "99"}
        self.assertFalse(self.check(before, after, opted_in_disk=f"{GLOBAL}:BootOrder")["pass"])

    def test_a_second_opted_in_disk_is_refused(self):
        # HW-8a gives agentOS one disk; naming two would exclude both.
        with tempfile.TemporaryDirectory() as d:
            b, a = pathlib.Path(d, "b.json"), pathlib.Path(d, "a.json")
            b.write_text(json.dumps(snap(disk={"sda": "aa" * 32, "nvme0": "cc" * 32})))
            a.write_text(json.dumps(snap(disk={"sda": "bb" * 32, "nvme0": "dd" * 32})))
            with unittest.mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                self.assertEqual(hostcheck.main(["diff", str(b), str(a), "--opted-in-disk", "sda",
                                                 "--opted-in-disk", "nvme0"]), 2)
            self.assertIn("HW-8a", err.getvalue())

    def test_unknown_name_stops_the_diff(self):
        with tempfile.TemporaryDirectory() as d:
            b, a = pathlib.Path(d, "b.json"), pathlib.Path(d, "a.json")
            b.write_text(json.dumps(snap()))
            a.write_text(json.dumps(snap()))
            with unittest.mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                self.assertEqual(hostcheck.main(["diff", str(b), str(a), "--opted-in-disk", "dta"]), 2)
            self.assertIn("'win'", err.getvalue())  # the names the snapshots hold


class PcrlockTest(unittest.TestCase):
    def test_the_image_pins_no_pcrlock_index(self):
        # Debian's systemd-pcrlock-make-policy.service carries ConditionSecurity=measured-uki, so
        # it runs only after systemd-stub, which a non-UKI image never has (image I1). If the image
        # moves to UKIs or names pcrlock itself, P2-1 pins an index and hostcheck_hw8.json needs a rule.
        conf = (ROOT / "image" / "mkosi" / "mkosi.conf").read_text()
        self.assertRegex(conf, r"(?m)^UnifiedKernelImages=no$")
        named = [p for p in (ROOT / "image").rglob("*") if p.is_file() and p.suffix != ".allow"
                 and "pcrlock" in p.read_text(errors="replace")]
        self.assertEqual(named, [])
        self.assertFalse([r for r in hostcheck.load_allow() if "pcrlock" in json.dumps(r)])
        # With no rule, any index pcrlock would define fails the diff.
        for handle in ("0x1000000", "0x1800000", "0x1d10000"):
            after = snap()
            after["tpm-nv"][handle] = {"name": "p", "attributes": 0x2004000a, "size": 8, "data": None}
            self.assertEqual(flagged(hostcheck.evaluate(snap(), after, hostcheck.load_allow())),
                             {("tpm-nv", handle, "added")})


class SourcesTest(unittest.TestCase):
    def test_disk_hash_sees_last_byte(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d, "disk.img")
            p.write_bytes(b"\0" * (hostcheck.CHUNK + 5))
            h1 = hostcheck.hash_disk(p)
            with open(p, "r+b") as f:
                f.seek(-1, os.SEEK_END)
                f.write(b"\1")
            self.assertNotEqual(h1, hostcheck.hash_disk(p))

    def test_efivarfs_keeps_only_non_volatile(self):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, f"BootOrder-{GLOBAL}").write_bytes((7).to_bytes(4, "little") + b"\0\0")
            pathlib.Path(d, f"BootCurrent-{GLOBAL}").write_bytes((6).to_bytes(4, "little") + b"\0\0")
            v = hostcheck.uefi_from_efivarfs(d)
            self.assertEqual(set(v), {f"{GLOBAL}:BootOrder"})
            self.assertEqual(v[f"{GLOBAL}:BootOrder"]["attr"], 7)


# CI-hostcheck-image-tools (#4906, #5055): the VM stack hostcheck boots (qemu, swtpm, OVMF) comes
# from a root installed from the image's pinned Debian snapshot, never the runner's archive, and a
# shared object it looks for or loads outside that root fails the run, so a runner package update
# cannot change a result.
PINNED = ("qemu-system-x86", "ovmf", "swtpm", "swtpm-tools")


def fake_root(d, versions=None, skip=()):
    """A tools root with the loader, the three binaries and OVMF as regular files."""
    for rel in (hostcheck.TOOLS_LOADER, *hostcheck.TOOLS.values(), *hostcheck.TOOLS_OVMF):
        if rel in skip:
            continue
        f = pathlib.Path(d, rel)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"x")
    status = pathlib.Path(d, "var/lib/dpkg/status")
    status.parent.mkdir(parents=True, exist_ok=True)
    versions = {p: "1:1.0-1" for p in PINNED} if versions is None else versions
    status.write_text("\n\n".join(f"Package: {p}\nStatus: install ok installed\nVersion: {v}"
                                  for p, v in versions.items()) + "\n")
    return d


def qemu_argv(work, root, kernel="k", initrd="i"):
    return ["qemu", "--work", str(work), "--kernel", kernel, "--initrd", initrd,
            "--host-disk", "w=/dev/null", "--tools-root", root]


class ToolsRootTest(unittest.TestCase):
    def test_no_root_runs_the_path_tools(self):
        self.assertEqual(hostcheck.tool_argv(None, "swtpm"), ["swtpm"])
        self.assertEqual(hostcheck.qemu_data_args(None), [])
        self.assertIsNone(hostcheck.tool_env(None, "/x/ld"))
        hostcheck.audit_loads(None, "/nonexistent/ld", 1)  # the runner's own tools: nothing to audit

    def test_root_tools_run_on_the_roots_loader_and_libraries(self):
        with tempfile.TemporaryDirectory() as d:
            fake_root(d)
            for name, rel in hostcheck.TOOLS.items():
                argv = hostcheck.tool_argv(d, name)
                self.assertEqual(argv[:2], [os.path.join(d, hostcheck.TOOLS_LOADER), "--inhibit-cache"])
                self.assertEqual(argv[-3:], ["--argv0", name, os.path.join(d, rel)])
                libs = argv[argv.index("--library-path") + 1].split(":")
                self.assertTrue(libs and all(lib.startswith(d + os.sep) for lib in libs), libs)
            self.assertEqual(hostcheck.qemu_data_args(d), ["-L", os.path.join(d, "usr/share/qemu")])

    def test_the_stack_gets_none_of_the_hosts_environment(self):
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.dict(
                os.environ, {"LD_PRELOAD": "/x/evil.so", "LD_DEBUG": "", "QEMU_MODULE_DIR": "/usr/lib"}):
            self.assertEqual(hostcheck.tool_env(d, "/w/ld/stack"), {
                "PATH": "/usr/sbin:/usr/bin", "QEMU_MODULE_DIR": os.path.join(d, "usr/lib/x86_64-linux-gnu/qemu"),
                "LD_AUDIT": hostcheck.auditor(), "AGENTOS_LOADER_RECORD": "/w/ld/stack"})

    def test_missing_or_linked_tool_is_an_error_not_the_runners(self):
        for rel in (hostcheck.TOOLS_LOADER, hostcheck.TOOLS["swtpm"]):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as d:
                fake_root(d, skip=(rel,))
                with self.assertRaises(hostcheck.HostcheckError):
                    hostcheck.tool_argv(d, "swtpm")
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                os.symlink("/usr/bin/true", os.path.join(d, rel))  # an absolute link reads the runner's
                with self.assertRaises(hostcheck.HostcheckError):
                    hostcheck.tool_argv(d, "swtpm")

    def test_qemu_rom_directories_outside_the_root_must_not_exist(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as host:
            mine = os.path.join(d, "usr/share/qemu")
            os.makedirs(mine)
            listing = f"{mine}\n{d}/usr/lib/share/qemu\n/nonexistent/share/qemu\n{host}\n"
            self.assertEqual(hostcheck.foreign_data_dirs(d, listing), [host])
            os.symlink(host, os.path.join(d, "usr/share/seabios"))  # a link in the root out to the host
            self.assertEqual(hostcheck.foreign_data_dirs(d, f"{d}/usr/share/seabios\n"), [f"{d}/usr/share/seabios"])
            self.assertEqual(hostcheck.foreign_data_dirs(d, f"{mine}\n/nonexistent\n"), [])

    def test_tools_are_checked_before_any_state_is_made(self):
        for name, rel in hostcheck.TOOLS.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                fake_root(d, skip=(rel,))
                work = pathlib.Path(d, "work")
                self.assertEqual(hostcheck.main(qemu_argv(work, d)), 2)
                self.assertFalse(work.exists())

    def test_ovmf_defaults_follow_the_root(self):
        with tempfile.TemporaryDirectory() as d:
            fake_root(d)
            a = argparse.Namespace(tools_root=d, ovmf_code=None, ovmf_vars=None)
            hostcheck.resolve_tools(a)
            self.assertEqual((a.ovmf_code, a.ovmf_vars), tuple(os.path.join(d, r) for r in hostcheck.TOOLS_OVMF))
            a = argparse.Namespace(tools_root=d, ovmf_code="/x/code.fd", ovmf_vars=None)
            hostcheck.resolve_tools(a)
            self.assertEqual(a.ovmf_code, "/x/code.fd")
        a = argparse.Namespace(tools_root=None, ovmf_code=None, ovmf_vars=None)
        hostcheck.resolve_tools(a)
        self.assertEqual((a.ovmf_code, a.ovmf_vars), ("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
                                                      "/usr/share/OVMF/OVMF_VARS_4M.fd"))

    def test_report_names_the_stack_it_booted(self):
        with tempfile.TemporaryDirectory() as d:
            fake_root(d, versions={"qemu-system-x86": "1:10.0.2+ds-2", "ovmf": "2025.02-8",
                                   "swtpm": "0.7.3-1", "swtpm-tools": "0.7.3-1"})
            self.assertEqual(hostcheck.stack_versions(d)["ovmf"], "2025.02-8")
        with tempfile.TemporaryDirectory() as d:
            fake_root(d, versions={"qemu-system-x86": "1", "ovmf": "1", "swtpm": "1"})
            with self.assertRaises(hostcheck.HostcheckError):  # swtpm-tools not installed
                hostcheck.stack_versions(d)
        self.assertEqual(hostcheck.stack_versions(None), "runner")

    def test_only_installed_packages_count(self):
        # A package removed with its config files kept stays in dpkg's status, not installed.
        with tempfile.TemporaryDirectory() as d:
            fake_root(d)
            status = pathlib.Path(d, "var/lib/dpkg/status")
            text = status.read_text().replace("Package: ovmf\nStatus: install ok installed",
                                              "Package: ovmf\nStatus: deinstall ok config-files")
            self.assertIn("config-files", text)
            status.write_text(text)
            with self.assertRaisesRegex(hostcheck.HostcheckError, "ovmf"):
                hostcheck.stack_versions(d)

    def test_a_root_without_dpkg_status_names_the_path(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(hostcheck.HostcheckError, re.escape(os.path.join(d, "var/lib/dpkg/status"))):
                hostcheck.stack_versions(d)
            self.assertEqual(hostcheck.main(qemu_argv(pathlib.Path(d, "work"), d)), 2)


class LoaderAuditTest(unittest.TestCase):
    """#5055: run through the root's loader with --library-path, a library the root lacks still loads
    from the host's directories, so the loader's record of every search and load is checked. The
    probe is the host's ls, which links more than libc (libselinux on Ubuntu), in a root that holds
    the host's loader and libc (and, for the control, every library ls needs)."""

    PROBE = "/usr/bin/ls"

    def root(self, d, with_deps):
        out = subprocess.run(["ldd", self.PROBE], capture_output=True, text=True, check=True).stdout
        libs = [a or b for a, b in re.findall(r"=> (/\S+)|^\s*(/\S+)", out, re.M)]
        keep = [lib for lib in libs if with_deps or re.search(r"/(ld-linux-x86-64\.so\.2|libc\.so\.6)$", lib)]
        self.assertGreater(len(libs), len(keep) if not with_deps else 2, libs)
        for lib in keep:
            dst = pathlib.Path(d, "usr/lib/x86_64-linux-gnu", os.path.basename(lib))
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(os.path.realpath(lib), dst)
        pathlib.Path(d, "usr/bin").mkdir(parents=True)
        shutil.copy(self.PROBE, pathlib.Path(d, hostcheck.TOOLS["swtpm"]))
        return libs

    def run_probe(self, d, ld_log):
        args = argparse.Namespace(tools_root=d, ld_log=ld_log)
        p = hostcheck.stack_popen(args, "swtpm", [d], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out, err = p.communicate(timeout=60)
        self.assertEqual(p.returncode, 0, err)  # it starts: the run would have passed without the record
        hostcheck.stack_done(args, p)

    def test_the_root_alone_serves_the_stack(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as log:
            self.root(d, with_deps=True)
            self.run_probe(d, os.path.join(log, "stack"))

    def test_a_library_the_root_lacks_fails_the_run(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as log:
            self.root(d, with_deps=False)
            with self.assertRaisesRegex(hostcheck.HostcheckError, r"outside the tools root.*libselinux"):
                self.run_probe(d, os.path.join(log, "stack"))

    def test_a_link_out_of_the_root_fails_the_run(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as log:
            libs = self.root(d, with_deps=True)
            sel = next(lib for lib in libs if "libselinux" in lib)
            dst = pathlib.Path(d, "usr/lib/x86_64-linux-gnu", os.path.basename(sel))
            dst.unlink()
            dst.symlink_to(os.path.realpath(sel))  # absolute: the host's copy
            with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                self.run_probe(d, os.path.join(log, "stack"))

    def test_a_missing_empty_or_cut_record_fails_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(hostcheck.HostcheckError, "kept no record"):
                hostcheck.audit_loads(d, os.path.join(d, "stack"), 42)
            pathlib.Path(d, "stack.43").write_bytes(os.fsencode(f"{d}/libc.so.6\0"))  # another process's only
            with self.assertRaisesRegex(hostcheck.HostcheckError, "kept no record"):
                hostcheck.audit_loads(d, os.path.join(d, "stack"), 42)
            os.unlink(os.path.join(d, "stack.43"))
            for data, why in ((b"", "names no shared object"), (b"\0linux-vdso.so.1\0libc.so.6\0", "names no shared object"),
                              (os.fsencode(d) + b"/libc.so.6", "ends inside a name")):
                with self.subTest(data):
                    pathlib.Path(d, "stack.42").write_bytes(data)
                    with self.assertRaisesRegex(hostcheck.HostcheckError, why):
                        hostcheck.audit_loads(d, os.path.join(d, "stack"), 42)

    def test_a_child_the_stack_starts_is_audited(self):
        # The probe is the host's dash in the root (libc alone); it runs the host's true, whose own
        # loader and libc are the runner's. Only the child's record shows it.
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as log:
            libs = self.root(d, with_deps=True)
            dash = os.path.realpath("/bin/sh")
            self.assertIn("libc.so.6", subprocess.run(["ldd", dash], capture_output=True, text=True).stdout)
            shutil.copy(dash, pathlib.Path(d, hostcheck.TOOLS["swtpm"]))
            args = argparse.Namespace(tools_root=d, ld_log=os.path.join(log, "stack"))
            p = hostcheck.stack_popen(args, "swtpm", ["-c", "/usr/bin/true; exit 0"])
            self.assertEqual(p.wait(timeout=60), 0)
            self.assertEqual(len(os.listdir(log)), 2, os.listdir(log))
            with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                hostcheck.stack_done(args, p)
            self.assertTrue(libs)

    def test_records_are_read_as_whole_names(self):
        # #5231: names are NUL-ended, so a name holding a newline, a record-shaped line or " [N];  " is one
        # name, read whole, as bytes; a relative name (the process's cwd, unknown here) fails.
        with tempfile.TemporaryDirectory() as d:
            up = "/.." * 12
            rec = pathlib.Path(d, "stack.7")
            for name in (f"{d}/a\n      7:\ttrying file={d}/b{up}/lib/libc.so.6",
                         f"{d}/a [0];  generating link map{up}/lib/libc.so.6",
                         f"{d}/../lib/x86_64-linux-gnu/libc.so.6", "/lib/x86_64-linux-gnu/libbar.so.2", "./libx.so"):
                with self.subTest(name):
                    rec.write_bytes(os.fsencode(f"{d}/usr/lib/libc.so.6\0{name}\0"))
                    with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                        hostcheck.audit_loads(d, os.path.join(d, "stack"), 7)
            rec.write_bytes(os.fsencode(f"\0libc.so.6\0{d}/a\n\n 1:\tq [0];  needed by\0{d}/usr/lib/libc.so.6\0"))
            hostcheck.audit_loads(d, os.path.join(d, "stack"), 7)
            pathlib.Path(d, "stack.8").write_bytes(b"/lib/x86_64-linux-gnu/libc.so.6\0")  # a child's, beside it
            with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                hostcheck.audit_loads(d, os.path.join(d, "stack"), 7)
            os.unlink(os.path.join(d, "stack.8"))
            cwd = os.getcwd()  # a relative name fails even when it would resolve inside the root
            try:
                os.chdir(d)
                rec.write_bytes(b"./libx.so\0")
                with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                    hostcheck.audit_loads(d, os.path.join(d, "stack"), 7)
            finally:
                os.chdir(cwd)
            os.symlink("/usr/lib", os.path.join(os.fsencode(d), b"\xff"))  # not UTF-8: realpath gets its bytes
            rec.write_bytes(os.fsencode(d) + b"/\xff/libc.so.6\0")
            with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                hostcheck.audit_loads(d, os.path.join(d, "stack"), 7)

    DLOPEN = ("#define _GNU_SOURCE\n#include <dlfcn.h>\nint main(int c, char **v) {\n"  # a 2nd argument: a new namespace
              "  return c < 2 || c > 3 || !(c == 3 ? dlmopen(LM_ID_NEWLM, v[1], RTLD_NOW) : dlopen(v[1], RTLD_NOW)); }\n")

    def dlopen_root(self, d):
        """A root of the host's loader and libc whose `swtpm` dlopens its one argument."""
        self.root(d, with_deps=False)
        src = pathlib.Path(d, "dl.c")
        src.write_text(self.DLOPEN)
        subprocess.run(["cc", "-o", os.path.join(d, hostcheck.TOOLS["swtpm"]), str(src)], check=True)

    def test_every_forged_name_fails_through_the_real_loader(self):
        # #5310's review repros, each a name in the root that LD_DEBUG's text let pass: the loader maps the
        # runner's libm through it, and the record names it whole, so its real path fails the run. The same
        # names leading to the root's own libc pass.
        libm = next(p for p in ("/usr/lib/x86_64-linux-gnu/libm.so.6", "/lib/x86_64-linux-gnu/libm.so.6")
                    if os.path.isfile(p))
        names = ("L [0];  needed by y [2]; ",  # L3 and Security round 1: a name holding its own split
                 "X [0];  generating link map\n 1:\topening file=q",  # Security round 1: newline, another PID
                 "Y [0];  generating link map\n\n 1:\tq",  # Security round 3: a blank line, then another PID
                 "Z\n      7:\ttrying file=libc.so.6", b"\xff")  # a record line; not UTF-8
        for name in names:
            for target, ok in ((libm, False), ("usr/lib/x86_64-linux-gnu/libc.so.6", True)):
                with self.subTest(name=name, ok=ok), tempfile.TemporaryDirectory() as d, \
                        tempfile.TemporaryDirectory() as log:
                    self.dlopen_root(d)
                    path = os.path.join(os.fsencode(d), os.fsencode(name))
                    os.symlink(target, path)
                    args = argparse.Namespace(tools_root=d, ld_log=os.path.join(log, "stack"))
                    p = hostcheck.stack_popen(args, "swtpm", [path])
                    self.assertEqual(p.wait(timeout=60), 0)  # it loaded: only the record tells
                    if ok:
                        hostcheck.stack_done(args, p)
                        continue
                    with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                        hostcheck.stack_done(args, p)
        # A search the runner's directories end, for a name found nowhere (an optional library), fails too:
        # a runner update could add the library there.
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as log:
            self.dlopen_root(d)
            args = argparse.Namespace(tools_root=d, ld_log=os.path.join(log, "stack"))
            p = hostcheck.stack_popen(args, "swtpm", ["libagentos-absent.so.9"])
            self.assertEqual(p.wait(timeout=60), 1)  # not found: the tool goes on without it
            with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root.*libagentos-absent"):
                hostcheck.stack_done(args, p)
        # dlmopen into a new namespace by path asks no search of the module, only maps: la_objopen names it.
        for target, ok in ((libm, False), (None, True)):
            with self.subTest(dlmopen=target), tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as log:
                self.dlopen_root(d)
                args = argparse.Namespace(tools_root=d, ld_log=os.path.join(log, "stack"))
                p = hostcheck.stack_popen(args, "swtpm", [target or os.path.join(d, hostcheck.TOOLS_LIBS[0], "libc.so.6"), "new"])
                self.assertEqual(p.wait(timeout=60), 0)
                if ok:
                    hostcheck.stack_done(args, p)
                    continue
                with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root.*libm"):
                    hostcheck.stack_done(args, p)
        # A path that leaves the root by ".." is named as given, so its real path fails too.
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as log:
            self.dlopen_root(d)
            os.makedirs(os.path.join(d, "a [0];  needed by ", "x"))
            args = argparse.Namespace(tools_root=d, ld_log=os.path.join(log, "stack"))
            p = hostcheck.stack_popen(args, "swtpm", [os.path.join(d, "a [0];  needed by ", "x") + "/.." * 40 + libm])
            self.assertEqual(p.wait(timeout=60), 0)
            with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                hostcheck.stack_done(args, p)

    def test_a_forked_child_passes_and_a_process_without_its_record_stops(self):
        # #5310 round 2: a child forked without an exec (bash's subshell) is normal output, not a failure.
        # The probe is the host's bash in the root with every library it links.
        bash = os.path.realpath(shutil.which("bash"))
        out = subprocess.run(["ldd", bash], capture_output=True, text=True, check=True).stdout
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as log:
            for lib in [a or b for a, b in re.findall(r"=> (/\S+)|^\s*(/\S+)", out, re.M)]:
                dst = pathlib.Path(d, "usr/lib/x86_64-linux-gnu", os.path.basename(lib))
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(os.path.realpath(lib), dst)
            pathlib.Path(d, "usr/bin").mkdir(parents=True)
            shutil.copy(bash, pathlib.Path(d, hostcheck.TOOLS["swtpm"]))
            args = argparse.Namespace(tools_root=d, ld_log=os.path.join(log, "stack"))
            p = hostcheck.stack_popen(args, "swtpm", ["-c", "( echo sub >/dev/null; ); echo done"],
                                      stdout=subprocess.DEVNULL)
            self.assertEqual(p.wait(timeout=60), 0)
            hostcheck.stack_done(args, p)
            # The module stops a process that has no record to write to, rather than run it unrecorded.
            # Nor one whose record path is relative or cannot be written.
            for record in (None, "stack", os.path.join(log, "absent", "stack")):
                with self.subTest(record=record):
                    env = hostcheck.tool_env(d, os.path.join(log, "other"))
                    if record is None:
                        del env["AGENTOS_LOADER_RECORD"]
                    else:
                        env["AGENTOS_LOADER_RECORD"] = record
                    p = subprocess.run(hostcheck.tool_argv(d, "swtpm") + ["-c", "exit 0"], env=env, cwd=log)
                    self.assertEqual(p.returncode, 127)

    def test_records_alone_need_one_and_read_every_one(self):
        # #5231: audit_records, for tools with no PID to name (tests/test_image.py image_tool), needs a record.
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(hostcheck.HostcheckError, "kept no record"):
                hostcheck.audit_records(d, os.path.join(d, "tool"))
            pathlib.Path(d, "toolbox.3").write_bytes(os.fsencode(f"{d}/libc.so.6\0"))
            with self.assertRaisesRegex(hostcheck.HostcheckError, "kept no record"):  # another prefix's
                hostcheck.audit_records(d, os.path.join(d, "tool"))
            pathlib.Path(d, "tool.3").write_bytes(os.fsencode(f"{d}/libc.so.6\0"))
            hostcheck.audit_records(d, os.path.join(d, "tool"))
            pathlib.Path(d, "tool.4").write_bytes(b"/lib/x86_64-linux-gnu/libc.so.6\0")
            with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root"):
                hostcheck.audit_records(d, os.path.join(d, "tool"))
        hostcheck.audit_records(None, "/nonexistent/tool")


class StandinTest(unittest.TestCase):
    """The stand-in guest clears MOR's ClearMemory bit, and only it, on every way out but the negative
    test's halt (#4794, #5055, #5256).
    The EFI stub sets the bit again at each boot and a later poweroff clears it too, so a QEMU run
    cannot see a reboot that skips the clear: the script's lines are pinned and the function runs here."""

    def setUp(self):
        src = (ROOT / "tools" / "hostcheck_standin.sh").read_text()
        self.init = re.search(r"^cat >\"\$root/init\" <<'EOF'\n(.*?)^EOF$", src, re.S | re.M).group(1)
        self.func = re.search(r"^mor_clear\(\) \{\n.*?^\}\n", self.init, re.S | re.M).group(0)

    def exits(self, init):
        return [ln.strip() for ln in init.splitlines() if re.search(r"\b(reboot|poweroff|halt)\b.*-f\b", ln)]

    def test_every_exit_clears_mor_first(self):
        self.assertEqual(self.exits(self.init), [
            'read -r cmd arg || { sync; mor_clear "$MOR"; exec poweroff -f; }',
            'reboot) sync; mor_clear "$MOR"; reboot -f; exit 1 ;;',
            'poweroff) sync; mor_clear "$MOR"; poweroff -f; exit 1 ;;',
            'halt) sync; halt -f; exit 1 ;;'])  # the halting guest's: it must leave MOR set (#5256)
        self.assertIn("\nMOR=/sys/firmware/efi/efivars/MemoryOverwriteRequestControl-"
                      "e20939be-32d4-41be-a150-897f85d49829\n", self.init)
        for old, new in (('reboot) sync; mor_clear "$MOR"; ', "reboot) sync; "),
                         ('poweroff) sync; mor_clear "$MOR"; ', "poweroff) sync; "),
                         ('{ sync; mor_clear "$MOR"; exec', "{ sync; exec")):
            with self.subTest(old):
                self.assertNotEqual(self.exits(self.init.replace(old, new)), self.exits(self.init))

    def loop(self, init, cmds, returns=False):
        """Run the init's command loop on CMDS with its exits stubbed: each prints EXIT and ends the
        shell, as a real `-f` exit never returns (RETURNS: it returns instead); mor_clear prints CLEAR.
        Nothing real is called."""
        body = re.search(r"^while :; do\n.*?^done$", init, re.S | re.M).group(0)
        end = "" if returns else "; exit 0"
        stubs = "".join(f'{t}() {{ echo "EXIT {t}"{end}; }}\n' for t in ("reboot", "poweroff", "halt"))
        stubs += 'mor_clear() { echo CLEAR; }\nsync() { :; }\ndd() { :; }\nplant() { :; }\nMOR=/nonexistent\n'
        with tempfile.TemporaryDirectory() as d:  # the end-of-input branch execs poweroff by PATH
            pathlib.Path(d, "poweroff").write_text("#!/bin/sh\necho 'EXIT poweroff'\n")
            pathlib.Path(d, "poweroff").chmod(0o755)
            p = subprocess.run(["/bin/sh", "-c", stubs + body], input=cmds, capture_output=True, text=True,
                               timeout=30, env={"PATH": d})
        return [ln for ln in p.stdout.splitlines() if ln != "HOSTCHECK-READY"]

    def test_a_guest_in_shutdown_does_not_answer(self):
        # HOST-1h (#5267): the power cut's answer proves the guest was running at the quit only if no
        # answer can come once an exit has begun, and every MOR clear follows the last answer.
        for exit_, clears in (("reboot", True), ("poweroff", True), ("halt", False)):
            with self.subTest(exit_):
                out = self.loop(self.init, f"alive A\n{exit_}\nalive B\n")
                self.assertEqual(out, ["HOSTCHECK-ALIVE A"] + ["CLEAR"] * clears + [f"EXIT {exit_}"])
        self.assertEqual(self.loop(self.init, "alive A\n"), ["HOSTCHECK-ALIVE A", "CLEAR", "EXIT poweroff"])
        # An exit that returned would still not reach the loop again: the init's exit 1 follows it.
        for exit_ in ("reboot", "poweroff", "halt"):
            with self.subTest(returns=exit_):
                self.assertNotIn("HOSTCHECK-ALIVE B", self.loop(self.init, f"{exit_}\nalive B\n", returns=True))
                bare = self.init.replace(f"{exit_} -f; exit 1 ;;", f"{exit_} -f ;;")
                self.assertIn("HOSTCHECK-ALIVE B", self.loop(bare, f"{exit_}\nalive B\n", returns=True))
        # The test can fail: a loop that goes on reading while its exit runs answers B.
        backgrounded = self.init.replace('poweroff) sync; mor_clear "$MOR"; poweroff -f; exit 1 ;;',
                                         'poweroff) sync; mor_clear "$MOR"; poweroff -f & wait ;;')
        self.assertNotEqual(backgrounded, self.init)
        self.assertIn("HOSTCHECK-ALIVE B", self.loop(backgrounded, "alive A\npoweroff\nalive B\n"))

    def clear(self, data, failing=()):
        with tempfile.TemporaryDirectory() as d:
            stubs = pathlib.Path(d, "bin")
            stubs.mkdir()
            for tool, rc in (("chattr", 0), *((t, 1) for t in failing)):  # efivarfs's immutable flag
                pathlib.Path(stubs, tool).write_text(f"#!/bin/sh\nexit {rc}\n")
                pathlib.Path(stubs, tool).chmod(0o755)
            var = pathlib.Path(d, "mor")
            if data is not None:
                var.write_bytes(data)
            p = subprocess.run(["sh", "-c", self.func + 'mor_clear "$1"', "sh", str(var)], capture_output=True,
                               text=True, env={"PATH": f"{stubs}:/usr/bin:/bin"})
            self.assertEqual(p.returncode, 0, p.stderr)
            return (var.read_bytes() if data is not None else None), p.stdout.strip()

    def test_only_the_clear_memory_bit_is_cleared(self):
        attrs = b"\x07\x00\x00\x00"
        for before, after in ((0x01, 0x00), (0x03, 0x02), (0xff, 0xfe), (0x02, 0x02), (0x00, 0x00)):
            with self.subTest(before=before):
                self.assertEqual(self.clear(attrs + bytes([before])), (attrs + bytes([after]), ""))
        self.assertEqual(self.clear(None), (None, ""))  # firmware without the variable

    def test_a_failed_clear_says_so(self):
        self.assertEqual(self.clear(b"\x07\x00\x00\x00"), (b"\x07\x00\x00\x00", "HOSTCHECK-MOR-FAILED size"))
        self.assertEqual(self.clear(b"\x07\x00\x00\x00\x01", failing=("dd",))[1], "HOSTCHECK-MOR-FAILED write")

    def test_hostcheck_shows_a_guest_failure(self):
        console = b"HOSTCHECK-READY\r\nHOSTCHECK-MOR-FAILED write\r\nHOSTCHECK-PLANT-FAILED nv\r\nHOSTCHECK-DONE\r\n"
        self.assertEqual(hostcheck.guest_errors(console), ["HOSTCHECK-MOR-FAILED write", "HOSTCHECK-PLANT-FAILED nv"])
        self.assertEqual(hostcheck.guest_errors(b"HOSTCHECK-READY\r\nHOSTCHECK-DONE\r\n"), [])
        ok = {"pass": True, "flagged": []}
        self.assertEqual(hostcheck.with_guest_errors(ok, []), dict(ok, guest_errors=[]))
        self.assertEqual(hostcheck.with_guest_errors(ok, ["HOSTCHECK-MOR-FAILED write"]),
                         {"pass": False, "flagged": [], "guest_errors": ["HOSTCHECK-MOR-FAILED write"]})
        self.assertFalse(hostcheck.with_guest_errors({"pass": False}, [])["pass"])


IMAGE_DIR = ROOT / "tools" / "hostcheck_image"
# The systemctl calls the responder's diagnosis and its seccomp check make (#6881), which read and change nothing.
SECCOMP_READS = ("show ", "is-system-running ", "list-units ", "list-jobs ")
RESPONDER = "hostcheck-responder.service"
# HOST-1e2: what the image boots with on the QEMU host, as SMBIOS credentials: the responder unit and its
# script, its start, and the serial login kept off its console.
IMAGE_CREDENTIALS = {
    f"systemd.extra-unit.{RESPONDER}": RESPONDER,
    "hostcheck.responder": "responder.sh",
    "systemd.unit-dropin.multi-user.target": "multi-user.conf",
    "systemd.unit-dropin.serial-getty@ttyS0.service": "serial-getty.conf",
}
OS_START = "BdsDxe: starting Boot"  # OVMF's line as it hands over to the boot loader


def unit_values(text):
    """{(section, key): [values]} of a unit file, every assignment in order."""
    out, section = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            section = line.strip("[]")
            continue
        key, _, value = line.partition("=")
        out.setdefault((section, key.strip()), []).append(value.strip())
    return out


def responder_unit_problems(text):
    """Why the responder unit's answers could outlast agentos-mor.service's MOR clear (HOST-1h)."""
    v = unit_values(text)
    words = lambda key: [w for x in v.get(("Unit", key), []) for w in x.split()]
    out = []
    if any(x.lower() in ("no", "false", "0", "off") for x in v.get(("Unit", "DefaultDependencies"), [])):
        out.append("default dependencies off: nothing orders its stop before the clear")
    if "agentos-mor.service" not in words("After"):
        out.append("not After=agentos-mor.service, so its stop is not ordered before the clear")
    if "agentos-mor.service" in words("Before"):
        out.append("Before=agentos-mor.service stops it after the clear")
    if "shutdown.target" not in words("Conflicts"):
        out.append("no Conflicts=shutdown.target")
    if v.get(("Unit", "Before")) or v.get(("Unit", "Wants")) or v.get(("Unit", "Requires")):
        out.append("other ordering or dependencies than the pinned ones")
    if v.get(("Service", "ImportCredential")) != ["hostcheck.responder"]:
        out.append("does not import the responder script")
    for key in ("ExecStop", "ExecStopPost", "ExecStartPost", "ExecReload"):
        if v.get(("Service", key)):
            out.append(f"{key}= runs more than the responder")
    return out


def stub_journal(d):
    """A systemd-cat in D that runs the responder with its stdout into D/journal, as journald would store it."""
    stub = pathlib.Path(d, "systemd-cat")
    stub.write_text(f'#!/bin/sh\n[ "$1 $2" = "-t hostcheck-responder" ] || exit 64\nshift 2\nexec "$@" > {d}/journal\n')
    stub.chmod(0o755)


class ResponderTest(unittest.TestCase):
    """The image's responder (HOST-1e2, HOST-1h part 2) answers until systemd stops it, and its unit is
    ordered so that stop comes before agentos-mor.service's MOR clear."""
    # Each run's HOSTCHECK_SECCOMP_ROOT is its stub directory, so its seccomp check's end mark stays there.

    def setUp(self):
        self.unit = (IMAGE_DIR / RESPONDER).read_text()

    def test_the_unit_stops_before_the_mor_clear(self):
        self.assertEqual(responder_unit_problems(self.unit), [])
        for name, (old, new) in {
            "default dependencies off": ("[Unit]\n", "[Unit]\nDefaultDependencies=no\n"),
            "not after": ("After=agentos-mor.service\n", ""),
            "before instead": ("After=agentos-mor.service\n", "Before=agentos-mor.service\n"),
            "before too": ("After=agentos-mor.service\n", "After=agentos-mor.service\nBefore=agentos-mor.service\n"),
            "no conflict": ("Conflicts=shutdown.target\n", ""),
            "a stop command": ("[Service]\n", "[Service]\nExecStop=/bin/sleep 60\n"),
        }.items():
            with self.subTest(name):
                self.assertIn(old, self.unit)
                self.assertNotEqual(responder_unit_problems(self.unit.replace(old, new, 1)), [])

    def test_the_credentials_name_what_the_image_reads(self):
        for name, f in IMAGE_CREDENTIALS.items():
            self.assertRegex(name, hostcheck.CREDENTIAL_NAME)
            self.assertTrue((IMAGE_DIR / f).is_file(), f)
        self.assertIn(f"Wants={RESPONDER}", (IMAGE_DIR / "multi-user.conf").read_text())
        phases = json.loads((IMAGE_DIR / "phases.json").read_text())
        self.assertEqual(sorted(phases), ["boot", "restart", "unclean"])
        for name, steps in phases.items():
            with self.subTest(name):
                hostcheck.phase_flags(name, [tuple(s) for s in steps], [])  # the unclean phase's shape
                self.assertEqual([s for s in steps if s[1] == "os"], [[OS_START, "os"]] * (2 if name == "restart" else 1))

    def run_responder(self, cmds, script=None):
        with tempfile.TemporaryDirectory() as d:
            stub = pathlib.Path(d, "systemctl")
            stub.write_text(f'#!/bin/sh\necho "$*" >> {d}/calls\n')
            stub.chmod(0o755)
            stub_journal(d)
            path = pathlib.Path(d, "responder.sh")
            path.write_text(script or (IMAGE_DIR / "responder.sh").read_text())
            p = subprocess.run(["/bin/sh", str(path)], input=cmds, capture_output=True, text=True, timeout=30,
                               env={"PATH": f"{d}:/usr/bin:/bin", "HOSTCHECK_SECCOMP_ROOT": d})
            calls = pathlib.Path(d, "calls")
            out = [ln for ln in p.stdout.splitlines() if not ln.startswith(("HOSTCHECK-DIAG ", "HOSTCHECK-SECCOMP "))]
            calls = calls.read_text().splitlines() if calls.exists() else []
            # Every answer reaches the journal too, and nothing else does (HOST-1h part 2).
            self.assertEqual(pathlib.Path(d, "journal").read_text().splitlines(),
                             [x for x in out if x.startswith("HOSTCHECK-ALIVE ")])
            return out, [c for c in calls if not c.startswith(SECCOMP_READS)]  # the diagnosis's and seccomp's reads

    def test_the_responder_answers_and_keeps_answering_after_an_exit(self):
        for exit_ in ("poweroff", "reboot"):
            with self.subTest(exit_):
                out, calls = self.run_responder(f"alive A\n{exit_}\nalive B\nbogus\n")
                self.assertEqual(out, ["HOSTCHECK-READY", "HOSTCHECK-ALIVE A", "HOSTCHECK-ALIVE B"])
                self.assertEqual(calls, [f"--no-block {exit_}"])
        # A responder that ends its own answers at an exit would hide the ordering from the image test.
        script = (IMAGE_DIR / "responder.sh").read_text()
        quits = script.replace('"$cmd") || echo "HOSTCHECK-EXIT-FAILED $cmd" ;;', '"$cmd"); exit 0 ;;')
        self.assertNotEqual(quits, script)
        self.assertNotIn("HOSTCHECK-ALIVE B", self.run_responder("poweroff\nalive B\n", quits)[0])
        # It outlives SIGTERM, so only the unit's stop timeout ends it.
        self.assertEqual(unit_values(self.unit)[("Service", "TimeoutStopSec")], ["2s"])

    def test_an_exit_request_survives_the_stop_it_starts(self):
        # HOST-restart-flake (#5992): the exit request stops this unit, whose SIGTERM reaches its whole
        # cgroup, systemctl included, and can come before systemctl reads systemd's answer. The stub
        # sends that SIGTERM to the responder's process group, so a systemctl it kills says EXIT-FAILED.
        def run(script):
            with tempfile.TemporaryDirectory() as d:
                stub = pathlib.Path(d, "systemctl")
                stub.write_text(f'#!/bin/sh\ncase $1 in show | is-system-running | list-units) exit 0 ;; esac\n'
                                f'kill -TERM 0\necho "$*" >> {d}/calls\n')
                stub.chmod(0o755)
                stub_journal(d)
                path = pathlib.Path(d, "responder.sh")
                path.write_text(script)
                p = subprocess.run(["/bin/sh", str(path)], input="reboot\nalive B\n", capture_output=True, text=True,
                                   timeout=30, env={"PATH": f"{d}:/usr/bin:/bin", "HOSTCHECK_SECCOMP_ROOT": d}, start_new_session=True)
                calls = pathlib.Path(d, "calls")
                return p, calls.read_text().splitlines() if calls.exists() else []

        script = (IMAGE_DIR / "responder.sh").read_text()
        p, calls = run(script)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(hostcheck.guest_errors(p.stdout.encode()), [], p.stdout)
        self.assertIn("HOSTCHECK-DIAG stop ", p.stdout)  # the SIGTERM came, during the request
        self.assertTrue(p.stdout.endswith("HOSTCHECK-ALIVE B\n"), p.stdout)
        self.assertEqual(calls, ["--no-block reboot"])
        # A systemctl that keeps the default SIGTERM dies of it and reports the stop it started as failed.
        killed = script.replace("(trap '' TERM; exec systemctl --no-block \"$cmd\")", 'systemctl --no-block "$cmd"')
        self.assertNotEqual(killed, script)
        p, calls = run(killed)
        self.assertEqual(hostcheck.guest_errors(p.stdout.encode()), ["HOSTCHECK-EXIT-FAILED reboot"], p.stdout)
        self.assertEqual(calls, [])

    def test_the_responder_outlives_sigterm_and_says_what_the_clear_will_find(self):
        with tempfile.TemporaryDirectory() as d:
            for tool in ("systemctl", "journalctl"):
                pathlib.Path(d, tool).write_text(f'#!/bin/sh\necho "{tool} $*"\n')
                pathlib.Path(d, tool).chmod(0o755)
            stub_journal(d)
            p = subprocess.Popen(["/bin/sh", str(IMAGE_DIR / "responder.sh")], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, text=True, env={"PATH": f"{d}:/usr/bin:/bin", "HOSTCHECK_SECCOMP_ROOT": d})
            try:
                lines = [p.stdout.readline()]  # the start's diagnosis and seccomp's line, then READY
                while lines[-1] not in ("HOSTCHECK-READY\n", ""):
                    lines.append(p.stdout.readline())
                # The stub's is-system-running answers its own command line, no state, so nothing is checked.
                self.assertEqual(lines.pop(-2), "HOSTCHECK-SECCOMP skipped: system systemctl is-system-running --wait\n")
                self.assertEqual(lines[-1], "HOSTCHECK-READY\n", lines)
                p.stdin.write("alive A\n")
                p.stdin.flush()
                self.assertEqual(p.stdout.readline(), "HOSTCHECK-ALIVE A\n")
                p.send_signal(signal.SIGTERM)
                stop = [p.stdout.readline() for _ in range(len(lines) - 1)]
                p.stdin.write("alive B\n")
                p.stdin.close()
                rest = p.stdout.read()
                self.assertEqual(p.wait(timeout=30), 0)  # end of input, with no SIGTERM since, ends it
            finally:
                p.kill()
        self.assertTrue(all(x.startswith("HOSTCHECK-DIAG start ") for x in lines[:-1]), lines)
        self.assertIn("HOSTCHECK-DIAG start agentos-mor.service systemctl show -p ActiveState -p SubState -p Result "
                      "--value agentos-mor.service \n", lines)
        self.assertIn("HOSTCHECK-DIAG start journal -1: journalctl -q -b -1 -u agentos-mor.service -o cat\n", lines)
        self.assertIn("HOSTCHECK-DIAG start order: journalctl -q -b -1 -o short-monotonic -t hostcheck-responder "
                      "-t agentos-mor\n", lines)
        self.assertTrue(all(x.startswith("HOSTCHECK-DIAG stop ") for x in stop), stop)
        self.assertEqual(rest, "HOSTCHECK-ALIVE B\n")  # still answering after the SIGTERM

    def test_a_failed_exit_request_says_so(self):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "systemctl").write_text("#!/bin/sh\nexit 1\n")
            pathlib.Path(d, "systemctl").chmod(0o755)
            stub_journal(d)
            p = subprocess.run(["/bin/sh", str(IMAGE_DIR / "responder.sh")], input="poweroff\n", capture_output=True,
                               text=True, timeout=30, env={"PATH": f"{d}:/usr/bin:/bin", "HOSTCHECK_SECCOMP_ROOT": d})
        self.assertEqual(hostcheck.guest_errors(p.stdout.encode()), ["HOSTCHECK-EXIT-FAILED poweroff"])



class SeccompCheckTest(unittest.TestCase):
    """IMG-seccomp-at-boot (#6881, #6890): before HOSTCHECK-READY the responder checks that every process of
    agentosd.service and of every other running service shows Seccomp: 2 and, for a service the image build
    lists (mkosi.finalize's /usr/lib/agentos/seccomp-units), as many Seccomp_filters as the list gives it;
    anything else prints a HOSTCHECK-SECCOMP-FAILED line, which fails the phase (hostcheck.guest_errors)."""
    # REQ: KRN-2

    def check(self, units, state="running", nested=None, settles=(), after=None, back=None, listed=None, states=None,
              outside=None, queued=(0, "", {})):
        """The responder's HOSTCHECK-SECCOMP lines and its guest errors on a box whose systemctl reports STATE
        and UNITS ({name: (control group or "", {pid: status})}). A status is a Seccomp value (with 1 filter at 2,
        else none), a (Seccomp, filters) pair, "hidden" for a process whose status cannot be read, or None for one
        gone. LISTED is the build's list ({name: filters}; by default 1 for each service; False for none). Each
        sleep the check makes sets each of SETTLES' processes ({pid: status}, or pids for (2, 1)) as a process
        still in systemd-executor loads its filters. Each unit's InvocationID is inv-<name> and its SubState
        running, or, read after its first InvocationID, AFTER's {name: (InvocationID, SubState)}, until BACK's
        {name: sleeps} have been slept, when it is running again. STATES ({service: SubState}) adds services, with
        no process, to list-units --all. OUTSIDE ({pid: kernel thread or not}) is the root group's processes.
        QUEUED (sleeps, jobs, {control group: {pid: status}}): list-jobs prints JOBS until that many sleeps, and
        the last of them starts those processes, as the isolate's start jobs do (#7030)."""
        settles = settles if isinstance(settles, dict) else {pid: (2, 1) for pid in settles}

        def status(v):
            m, f = v if isinstance(v, tuple) else (v, 1 if v == 2 else 0)
            return f"Name:\tx\nSeccomp:\t{m}\nSeccomp_filters:\t{f}\n"
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d, "root")
            (root / "run").mkdir(parents=True)
            (root / "sys/fs/cgroup").mkdir(parents=True)
            (root / "run/hostcheck-seccomp.done").write_text("")  # a last check's mark, which this one removes first
            if listed is not False:
                (root / "usr/lib/agentos").mkdir(parents=True)
                listed = {n: 1 for n in units if n.endswith(".service")} if listed is None else listed
                (root / "usr/lib/agentos/seccomp-units").write_text("".join(f"{n} {c}\n" for n, c in listed.items()))
            show = []
            for name, (cg, procs) in units.items():
                inv, sub = (after or {}).get(name, (f"inv-{name}", "running"))
                k = (back or {}).get(name, 99)
                show.append(f'"-p InvocationID --value -- {name}") if [ -e {d}/read-{name} ]; then echo {inv}; '
                            f'else echo inv-{name}; : >{d}/read-{name}; fi ;;')
                show.append(f'"-p SubState --value -- {name}") if [ -e {d}/read-{name} ] && '
                            f'[ "$(cat {d}/slept 2>/dev/null | wc -l)" -lt {k} ]; then echo {sub}; else echo running; fi ;;')
                if cg:
                    g = root / "sys/fs/cgroup" / cg.lstrip("/")
                    g.mkdir(parents=True, exist_ok=True)
                    (g / "cgroup.procs").write_text("".join(f"{pid}\n" for pid in procs))
                for pid, v in procs.items():
                    if v is not None:
                        (root / "proc" / str(pid)).mkdir(parents=True)
                    if v not in (None, "hidden"):
                        (root / "proc" / str(pid) / "status").write_text(status(v))
            if nested:  # (a control group below a unit's, relative to the root; {pid: status})
                (root / nested[0]).mkdir(parents=True)
                (root / nested[0] / "cgroup.procs").write_text("".join(f"{pid}\n" for pid in nested[1]))
                for pid, v in nested[1].items():
                    (root / "proc" / str(pid)).mkdir(parents=True)
                    (root / "proc" / str(pid) / "status").write_text(status(v))
            for pid, kernel in (outside or {}).items():
                (root / "proc" / str(pid)).mkdir(parents=True)
                (root / "proc" / str(pid) / "status").write_text(status(0))
                flags = 0x208040 if kernel else 0x400100
                (root / "proc" / str(pid) / "stat").write_text(f"{pid} (k w) S 2 0 0 0 -1 {flags} 0 0 0 0\n")
            (root / "sys/fs/cgroup/cgroup.procs").write_text("".join(f"{pid}\n" for pid in outside or {}))
            subs = {n: "running" for n, (_, procs) in units.items() if procs and n.endswith(".service")}
            subs.update(states or {})
            every = "".join(f"{'● ' if s == 'failed' else ''}{n} loaded x {s} x\n" for n, s in subs.items())
            stub = pathlib.Path(d, "systemctl")
            stub.write_text("#!/bin/sh\ncase $1 in\n"
                            f"is-system-running) [ -e {root}/run/hostcheck-seccomp.done ] && echo stale; echo {state} ;;\n"
                            f"list-units) [ \"$*\" = 'list-units --all --type=service --plain --no-legend' ] && printf '{every}' ;;\n"
                            f"list-jobs) [ \"$*\" = 'list-jobs --no-legend' ] || exit 64\n"
                            f"\t[ \"$(cat {d}/slept 2>/dev/null | wc -l)\" -ge {queued[0]} ] || printf '{queued[1]}' ;;\n"
                            'show) shift; case "$*" in\n' + "\n".join(show) + "\nesac ;;\nesac\n")
            stub.chmod(0o755)
            sleep = pathlib.Path(d, "sleep")
            sleep.write_text("#!/bin/sh\n" + "".join(f"rm -r {root}/proc/{pid}\n" if v is None else
                                                     f"mkdir -p {root}/proc/{pid}; printf '{status(v)}' >{root}/proc/{pid}/status\n"
                                                     for pid, v in settles.items()) + f"echo x >>{d}/slept\n"
                             + f"[ \"$(wc -l <{d}/slept)\" -eq {queued[0]} ] || exit 0\n"
                             + "".join(f"mkdir -p {root}/sys/fs/cgroup{cg} {root}/proc/{pid}; echo {pid} >>{root}/sys/fs/cgroup{cg}/cgroup.procs\n"
                                       f"printf '{status(v)}' >{root}/proc/{pid}/status\n"
                                       for cg, procs in queued[2].items() for pid, v in procs.items()))
            sleep.chmod(0o755)
            stub_journal(d)
            journalctl = pathlib.Path(d, "journalctl")
            journalctl.write_text(f'#!/bin/sh\necho "$*" >>{d}/journalctl.args\necho "a line"\n')
            journalctl.chmod(0o755)
            p = subprocess.run(["/bin/sh", str(IMAGE_DIR / "responder.sh")], input="", capture_output=True, text=True,
                               timeout=60, env={"PATH": f"{d}:/usr/bin:/bin", "HOSTCHECK_SECCOMP_ROOT": str(root)})
            args = pathlib.Path(d, "journalctl.args")
            self.journal = args.read_text().splitlines() if args.exists() else []
            self.diag = [ln for ln in p.stdout.splitlines() if ln.startswith("HOSTCHECK-DIAG seccomp ")]
            self.slept = len(pathlib.Path(d, "slept").read_text().split()) if pathlib.Path(d, "slept").exists() else 0
            self.assertTrue((root / "run/hostcheck-seccomp.done").exists(), "no end mark")
        lines = [ln for ln in p.stdout.splitlines() if ln.startswith("HOSTCHECK-SECCOMP")]
        return lines, hostcheck.guest_errors(p.stdout.encode())

    def core(self, procs):
        return {"agentosd.service": ("/agentos.slice/agentosd.service", procs)}

    def test_filtered_processes_pass_and_each_checked_unit_is_named(self):
        units = dict(self.core({101: 2, 102: 2}), **{
            "agentos-link.service": ("/system.slice/agentos-link.service", {201: 2}),
            "dbus.service": ("/system.slice/dbus.service", {303: 2})})
        self.assertEqual(self.check(units), (["HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:2 "
                                              "agentos-link.service:1 dbus.service:1"], []))
        self.assertEqual(self.slept, 0)
        # Every service is checked, its filter in the unit or not: every service has one.
        units["getty@tty1.service"] = ("/system.slice/system-getty.slice/getty@tty1.service", {302: 0})
        self.assertEqual(self.check(units)[1], ["HOSTCHECK-SECCOMP-FAILED getty@tty1.service pid 302 Seccomp 0 "
                                                "filters 0, want 2 and 1"])
        # A degraded boot (a unit failed) has finished starting too.
        self.assertEqual(self.check(units, "degraded"), self.check(units))

    def test_each_process_shows_the_count_the_build_listed(self):
        # IMG-seccomp-at-boot-fu item 1 (#6890): Seccomp 2 alone is not enough; the count is the build's.
        units = dict(self.core({101: (2, 3)}), **{
            "systemd-journald.service": ("/system.slice/systemd-journald.service", {201: (2, 17)})})
        listed = {"agentosd.service": 3, "systemd-journald.service": 17}
        self.assertEqual(self.check(units, listed=listed),
                         (["HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1 systemd-journald.service:1"], []))
        # A weaker replacement (fewer filters) and an added one (more) each fail, on the core and any service.
        for core, journald in (((2, 2), (2, 17)), ((2, 4), (2, 17)), ((2, 3), (2, 16)), ((2, 3), (2, 18))):
            with self.subTest(core=core, journald=journald):
                units = dict(self.core({101: core}), **{
                    "systemd-journald.service": ("/system.slice/systemd-journald.service", {201: journald})})
                lines, errors = self.check(units, listed=listed)
                bad = [("agentosd.service", 101, core, 3), ("systemd-journald.service", 201, journald, 17)]
                self.assertEqual(errors, [f"HOSTCHECK-SECCOMP-FAILED {u} pid {p} Seccomp 2 filters {v[1]}, want 2 and {w}"
                                          for u, p, v, w in bad if v[1] != w])
                self.assertTrue(lines[-1].startswith("HOSTCHECK-SECCOMP checked, 1 failed: "), lines)
        # An instance takes its template's count, and its own line before it.
        inst = dict(self.core({101: (2, 3)}), **{"getty@tty1.service": ("/system.slice/getty@tty1.service", {301: (2, 5)})})
        self.assertEqual(self.check(inst, listed={"agentosd.service": 3, "getty@.service": 5})[1], [])
        self.assertEqual(self.check(inst, listed={"agentosd.service": 3, "getty@tty1.service": 5, "getty@.service": 4})[1], [])
        self.assertEqual(self.check(inst, listed={"agentosd.service": 3, "getty@.service": 4})[1],
                         ["HOSTCHECK-SECCOMP-FAILED getty@tty1.service pid 301 Seccomp 2 filters 5, want 2 and 4"])

    def test_the_list_is_the_builds_and_the_core_must_be_on_it(self):
        # Item 3 (#6890): the services and counts come from the build's list, which names every service the
        # bpf check reads; the responder holds no list of its own, the core aside.
        self.assertEqual(set(re.findall(r"[\w.-]+(?:@[\w.-]*)?\.service", seccomp_function())), {"agentosd.service"})
        units = dict(self.core({101: 2}), **{"agentos-link.service": ("/system.slice/agentos-link.service", {201: 2})})
        self.assertEqual(self.check(units, listed=False)[1],
                         ["HOSTCHECK-SECCOMP-FAILED no list of services at /usr/lib/agentos/seccomp-units"])
        self.assertEqual(self.check(units, listed={"agentos-link.service": 1})[1],
                         ["HOSTCHECK-SECCOMP-FAILED agentosd.service is not on the list of services"])
        # A service the list does not name (a transient or generated one) needs Seccomp 2 alone, and is marked.
        units["run-u7.service"] = ("/system.slice/run-u7.service", {401: (2, 9)})
        self.assertEqual(self.check(units, listed={"agentosd.service": 1, "agentos-link.service": 1}),
                         (["HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1 agentos-link.service:1 "
                           "run-u7.service:undeclared:1"], []))
        units["run-u7.service"] = ("/system.slice/run-u7.service", {401: 0})
        self.assertEqual(self.check(units, listed={"agentosd.service": 1, "agentos-link.service": 1})[1],
                         ["HOSTCHECK-SECCOMP-FAILED run-u7.service pid 401 Seccomp 0 filters 0, want 2"])

    def test_the_build_list_feeds_the_check(self):
        # Item 3 (#6890): the list the image build writes, read by the boot check: a drop-in that took a unit's
        # filters away (its processes show fewer) fails, though the unit is still running and still filtered.
        with tempfile.TemporaryDirectory() as t:
            tree = pathlib.Path(t)
            units = tree / "usr/lib/systemd/system"
            (units / "service.d").mkdir(parents=True)
            (units / "service.d/99-agentos-bpf.conf").write_text("[Service]\nSystemCallFilter=~bpf:EPERM\n")
            (units / "agentosd.service").write_text("[Service]\nExecStart=/bin/true\n")
            (units / "agentos-link.service").write_text("[Service]\nExecStart=/bin/true\nProtectClock=yes\n")
            listed, bad = image_check().seccomp_units(tree)
        self.assertEqual((listed, bad), ("agentos-link.service 6\nagentosd.service 3\n", []))
        counts = dict(ln.split() for ln in listed.splitlines())
        listed = {n: int(c) for n, c in counts.items()}
        for link, errors in (((2, 6), []), ((2, 3), ["HOSTCHECK-SECCOMP-FAILED agentos-link.service pid 201 Seccomp 2 "
                                                      "filters 3, want 2 and 6"])):
            with self.subTest(link=link):
                units = dict(self.core({101: (2, 3)}), **{
                    "agentos-link.service": ("/system.slice/agentos-link.service", {201: link})})
                self.assertEqual(self.check(units, listed=listed)[1], errors)

    def test_an_unfiltered_process_fails_the_phase(self):
        lines, errors = self.check(self.core({101: 2, 102: 0}))
        self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentosd.service pid 102 Seccomp 0 filters 0, want 2 and 1"])
        self.assertEqual(lines[-1], "HOSTCHECK-SECCOMP checked, 1 failed: agentosd.service:2")
        # A child of a filtered unit (its own control group below the unit's), and strict mode (1), fail too.
        units = dict(self.core({101: 2}), **{"agentos-egress.service": ("/system.slice/agentos-egress.service", {400: 2})})
        child = pathlib.Path("sys/fs/cgroup/system.slice/agentos-egress.service/child")
        lines, errors = self.check(units, nested=(child, {401: 1, 402: 2}))
        self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentos-egress.service pid 401 Seccomp 1 filters 0, want 2 and 1"])
        self.assertEqual(lines[-1], "HOSTCHECK-SECCOMP checked, 1 failed: agentosd.service:1 agentos-egress.service:3")

    def test_the_checked_line_counts_the_failures(self):
        # Item 4 (#6890): a partial failure shows in the checked line itself.
        units = dict(self.core({101: 0, 102: (2, 2)}), **{
            "dbus.service": ("/system.slice/dbus.service", {201: 0}),
            "agentos-link.service": ("/system.slice/agentos-link.service", {301: 2})})
        lines, errors = self.check(units)
        self.assertEqual(len(errors), 3)
        self.assertEqual(lines[-1], "HOSTCHECK-SECCOMP checked, 3 failed: agentosd.service:2 agentos-link.service:1 "
                                    "dbus.service:1")

    def test_a_process_still_loading_its_filter_is_read_again(self):
        # A unit restarting as the check runs: its process is in its group before systemd-executor loads the filter,
        # and the filters load one at a time.
        for start in (0, (2, 0)):
            with self.subTest(start=start):
                units = self.core({101: 2, 102: start})
                self.assertEqual(self.check(units, settles=(102,)),
                                 (["HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:2"], []))
                self.assertEqual(self.slept, 1)
        # One that never loads them is read again each second, 5 seconds at most, and fails.
        self.assertEqual(self.check(self.core({101: 2, 102: 0}))[1],
                         ["HOSTCHECK-SECCOMP-FAILED agentosd.service pid 102 Seccomp 0 filters 0, want 2 and 1"])
        self.assertEqual(self.slept, 5)

    def test_the_whole_check_waits_at_most_one_budget(self):
        # Item 7 (#6890): the 5 seconds are the check's, not each process's: N bad processes wait 5 s, not 5N.
        units = dict(self.core({101: 0, 102: 0, 103: 0}), **{
            "dbus.service": ("/system.slice/dbus.service", {201: 0, 202: 0})})
        lines, errors = self.check(units)
        self.assertEqual(len(errors), 5)
        self.assertEqual(self.slept, 5)
        # A process that settles after the budget is spent is read once more, and fails if it is still loading.
        units = dict(self.core({101: 0, 102: 0}))
        self.assertEqual(self.check(units, settles={102: 2})[1],
                         ["HOSTCHECK-SECCOMP-FAILED agentosd.service pid 101 Seccomp 0 filters 0, want 2 and 1"])
        self.assertEqual(self.slept, 5)

    def test_a_unit_that_restarted_is_read_again_once_it_is_running(self):
        # Item 6 (#6890): its group may then hold a "+" command, which runs without the filter by design, so it is
        # read again at running: one whose new process is filtered passes, with the restart named.
        units = dict(self.core({101: 2}), **{"agentos-egress.service": (
            "/system.slice/agentos-egress.service", {401: 0})})
        for inv, sub in (("inv-agentos-egress.service", "start-pre"), ("inv-2", "running"), ("inv-2", "auto-restart")):
            with self.subTest(inv=inv, sub=sub):
                lines, errors = self.check(units, after={"agentos-egress.service": (inv, sub)}, back={"agentos-egress.service": 1},
                                           settles={401: 2})
                self.assertEqual(errors, [])
                self.assertIn(f"HOSTCHECK-SECCOMP read again at running: agentos-egress.service {inv}/{sub}, was "
                              "inv-agentos-egress.service/running, not right: 401", lines)
                self.assertEqual(lines[-1], "HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1 agentos-egress.service:1")
        # One whose filter a drop-in took away, crash-looping under Restart=always: still unfiltered at running.
        for inv, sub in (("inv-2", "running"), ("inv-2", "auto-restart")):
            with self.subTest(looping=sub):
                lines, errors = self.check(units, after={"agentos-egress.service": (inv, sub)}, back={"agentos-egress.service": 1})
                self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentos-egress.service pid 401 Seccomp 0 filters 0, "
                                          "want 2 and 1"])
        # One not back at running within the check's 5 seconds fails, as the list names it.
        lines, errors = self.check(units, after={"agentos-egress.service": ("inv-2", "auto-restart")})
        self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentos-egress.service was not back at running"])
        self.assertEqual(self.slept, 5)
        # Not the core: it runs no "+" command, so its bad processes fail whatever its state.
        for inv, sub in (("inv-2", "running"), ("inv-agentosd.service", "reloading"), ("inv-2", "start-pre")):
            with self.subTest(core=(inv, sub)):
                lines, errors = self.check(self.core({101: 0, 102: 2}), after={"agentosd.service": (inv, sub)})
                self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentosd.service pid 101 Seccomp 0 filters 0, want 2 and 1"])
                self.assertFalse([x for x in lines if "read again" in x], lines)
        # Still the same run, and still running: the failure stands.
        self.assertEqual(self.check(units)[1], ["HOSTCHECK-SECCOMP-FAILED agentos-egress.service pid 401 Seccomp 0 "
                                                "filters 0, want 2 and 1"])
        # Each bad process of a unit gets its own line.
        self.assertEqual(self.check(self.core({101: 0, 102: 1}))[1],
                         ["HOSTCHECK-SECCOMP-FAILED agentosd.service pid 101 Seccomp 0 filters 0, want 2 and 1",
                          "HOSTCHECK-SECCOMP-FAILED agentosd.service pid 102 Seccomp 1 filters 0, want 2 and 1"])

    def test_a_looping_or_failed_service_fails_whatever_it_holds(self):
        # #6990 (Security): a service in auto-restart has no process to read for most of its loop (RestartSec=30
        # and a filter a drop-in took away), and a failed one none at all, so each fails by its state, listed
        # or not; list-units marks a failed unit with a dot, which the check skips.
        for sub in ("auto-restart", "auto-restart-queued", "failed"):
            for name in ("agentos-egress.service", "run-u7.service"):
                with self.subTest(sub=sub, name=name):
                    lines, errors = self.check(self.core({101: 2}), states={name: sub}, listed={
                        "agentosd.service": 1, "agentos-egress.service": 1})
                    self.assertEqual(errors, [f"HOSTCHECK-SECCOMP-FAILED {name} is {sub}"])
                    self.assertEqual(lines[-1], "HOSTCHECK-SECCOMP checked, 1 failed: agentosd.service:1")
        # Other states without a process (inactive, exited, dead) are not a failure.
        for sub in ("dead", "exited", "condition"):
            with self.subTest(sub=sub):
                self.assertEqual(self.check(self.core({101: 2}), states={"agentos-egress.service": sub})[1], [])

    def test_a_unit_seen_unfiltered_fails_unless_it_is_back_at_running(self):
        # #6990 (Security, probe P1): a service the list does not name, read with an unfiltered process, that then
        # restarts and is not back at running within the budget, fails as a listed one does; it passed as exited.
        units = dict(self.core({101: 2}), **{"evil.service": ("/system.slice/evil.service", {401: 0})})
        lines, errors = self.check(units, listed={"agentosd.service": 1}, after={"evil.service": ("inv-2", "auto-restart")})
        self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED evil.service was not back at running"])
        self.assertEqual(lines[-1], "HOSTCHECK-SECCOMP checked, 1 failed: agentosd.service:1 evil.service:undeclared:exited")
        # One whose unfiltered process exits while it is read (a "+" command) is read again: back at running with
        # its filtered process, it passes; still not back, it fails, listed or not.
        units = dict(self.core({101: 2}), **{"agentos-egress.service": ("/system.slice/agentos-egress.service",
                                                                         {401: 0, 402: None})})
        lines, errors = self.check(units, settles={401: None, 402: 2})
        self.assertEqual(errors, [])
        self.assertIn("HOSTCHECK-SECCOMP read again at running: agentos-egress.service inv-agentos-egress.service/running, "
                      "was inv-agentos-egress.service/running, not right: 401", lines)
        self.assertEqual(lines[-1], "HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1 agentos-egress.service:1")
        for listed in (None, {"agentosd.service": 1}):
            with self.subTest(listed=listed):
                lines, errors = self.check(dict(self.core({101: 2}), **{"agentos-egress.service": (
                    "/system.slice/agentos-egress.service", {401: 0})}), settles={401: None}, listed=listed,
                    after={"agentos-egress.service": ("inv-2", "auto-restart")})
                self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentos-egress.service was not back at running"])
        # The core, a scope or another unit has no "+" command: a process of one seen not right that exits fails.
        for name, cg in (("agentosd.service", "/agentos.slice/agentosd.service"),
                         ("session-1.scope", "/user.slice/user-0.slice/session-1.scope")):
            with self.subTest(name=name):
                units = dict(self.core({101: 2}), **{name: (cg, {502: 2, 501: 0})})
                lines, errors = self.check(units, settles={501: None})
                self.assertEqual(errors, [f"HOSTCHECK-SECCOMP-FAILED {name} pid 501 exited before it showed Seccomp 2"
                                          + (" and 1" if name.endswith(".service") else "")])

    def test_every_process_in_the_tree_is_read_by_its_group(self):
        # #6990 (Security): the check reads the control group tree, not the units systemd lists as running: a
        # scope (a session, systemd-run --scope), a mount's or socket's helper, and a process outside every unit.
        base = self.core({101: 2})
        for name, cg in (("session-1.scope", "/user.slice/user-0.slice/session-1.scope"),
                         ("run-r1.scope", "/system.slice/run-r1.scope"),
                         ("mnt-x.mount", "/system.slice/mnt-x.mount"), ("dbus.socket", "/system.slice/dbus.socket")):
            with self.subTest(name=name):
                self.assertEqual(self.check(dict(base, **{name: (cg, {601: 2})})),
                                 ([f"HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1 {name}:undeclared:1"], []))
                self.assertEqual(self.check(dict(base, **{name: (cg, {601: 0})}))[1],
                                 [f"HOSTCHECK-SECCOMP-FAILED {name} pid 601 Seccomp 0 filters 0, want 2"])
        # PID 1 alone in init.scope runs without a filter; any other process there needs one.
        self.assertEqual(self.check(dict(base, **{"init.scope": ("/init.scope", {1: 0})}))[1], [])
        self.assertEqual(self.check(dict(base, **{"init.scope": ("/init.scope", {1: 0, 77: 0})}))[1],
                         ["HOSTCHECK-SECCOMP-FAILED init.scope pid 77 Seccomp 0 filters 0, want 2"])
        # The root's own processes must be kernel threads, as must a slice's (systemd puts none there).
        self.assertEqual(self.check(base, outside={2: True, 3: True}),
                         (["HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1 -.slice:kernel:2"], []))
        self.assertEqual(self.check(base, outside={2: True, 999: False})[1],
                         ["HOSTCHECK-SECCOMP-FAILED -.slice pid 999 is not a kernel thread, and no unit owns it"])
        self.assertEqual(self.check(dict(base, **{"system.slice": ("/system.slice", {701: 2})}))[1],
                         ["HOSTCHECK-SECCOMP-FAILED system.slice pid 701 is not a kernel thread, and no unit owns it"])
        # A group no unit made, below the root, is owned by its own name, and its processes must be kernel threads.
        self.assertEqual(self.check(dict(base, **{"stray": ("/stray", {801: 0})}))[1],
                         ["HOSTCHECK-SECCOMP-FAILED stray pid 801 is not a kernel thread, and no unit owns it"])

    def test_a_core_that_is_not_running_fails_the_phase(self):
        for cg, procs in (("", {}), ("/agentos.slice/agentosd.service", {})):
            with self.subTest(cg=cg):
                units = {"agentos-link.service": ("/system.slice/agentos-link.service", {201: 2}),
                         "agentosd.service": (cg, procs)}
                lines, errors = self.check(units)
                self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentosd.service has no process"])

    def test_a_vanished_service_fails_only_if_the_list_names_it(self):
        # Item 5 (#6890): a service that exits during the check fails if the build listed it (the core always),
        # and is named as exited, not checked, otherwise.
        units = dict(self.core({101: 2}), **{"run-u7.service": ("/system.slice/run-u7.service", {401: None})})
        units["run-u7.service"][1][402] = None
        self.assertEqual(self.check(units, listed={"agentosd.service": 1}),
                         (["HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1 run-u7.service:undeclared:exited"], []))
        units["agentos-link.service"] = ("/system.slice/agentos-link.service", {501: None})
        lines, errors = self.check(units, listed={"agentosd.service": 1, "agentos-link.service": 1})
        self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentos-link.service has no process"])
        self.assertEqual(lines[-1], "HOSTCHECK-SECCOMP checked, 1 failed: agentosd.service:1 "
                                    "agentos-link.service:0 run-u7.service:undeclared:exited")
        self.assertEqual(self.check(self.core({101: None}))[1], ["HOSTCHECK-SECCOMP-FAILED agentosd.service has no process"])
        # #6990: a listed service that ended cleanly as it was read (a oneshot finishing: dead, or exited with
        # RemainAfterExit=) does not fail; one that looped or died fails by its state instead; the core always fails.
        for sub, errors in (("dead", []), ("exited", []), ("auto-restart", ["agentos-link.service is auto-restart"]),
                            ("failed", ["agentos-link.service is failed"])):
            with self.subTest(sub=sub):
                link = {"agentos-link.service": ("/system.slice/agentos-link.service", {501: None})}
                got = self.check(dict(self.core({101: 2}), **link), after={"agentos-link.service": ("inv-2", sub)},
                                 states={"agentos-link.service": sub})[1]
                self.assertEqual(got, ["HOSTCHECK-SECCOMP-FAILED " + e for e in errors])
        # #6990 (Security at 48fd8b8f): the state read when its processes were gone fails it, though list-units
        # read it running again by the end, and it fails once when both read it looping, listed or not.
        for name in ("agentos-link.service", "run-u7.service"):
            for final in ("running", "auto-restart"):
                with self.subTest(name=name, final=final):
                    units = dict(self.core({101: 2}), **{name: ("/system.slice/" + name, {501: None})})
                    lines, errors = self.check(units, after={name: ("inv-2", "auto-restart")}, states={name: final},
                                               listed={"agentosd.service": 1, "agentos-link.service": 1})
                    self.assertEqual(errors, [f"HOSTCHECK-SECCOMP-FAILED {name} is auto-restart"])
                    self.assertTrue(lines[-1].startswith("HOSTCHECK-SECCOMP checked, 1 failed: "), lines)
                    # Why, from PID 1's own lines about it alone: nothing the service wrote reaches the console.
                    self.assertEqual([a for a in self.journal if "-n 5" in a], [f"-q -b _PID=1 UNIT={name} -o cat -n 5"])
                    self.assertIn(f"HOSTCHECK-DIAG seccomp {name}: a line", self.diag)
        self.assertEqual(self.check(self.core({101: None}), after={"agentosd.service": ("inv-2", "dead")})[1],
                         ["HOSTCHECK-SECCOMP-FAILED agentosd.service has no process"])

    def test_the_check_waits_for_the_isolates_start_jobs(self):
        # IMG-seccomp-isolate-window (#7030): after "systemctl default" from emergency.target the system is already
        # running while the core's start job waits in the queue, so the core has no process yet. The check reads
        # once the queue is empty, and the core started meanwhile is read with its filters.
        job = "1201 agentosd.service start waiting\n"
        core = {"agentosd.service": ("", {})}
        starts = {"/agentos.slice/agentosd.service": {101: 2}}
        self.assertEqual(self.check(core, queued=(3, job, starts)),
                         (["HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1"], []))
        self.assertEqual(self.slept, 3)
        # Before #7030 the check read at once and failed the core that was still starting.
        self.assertEqual(self.check(core)[1], ["HOSTCHECK-SECCOMP-FAILED agentosd.service has no process"])
        # It starts without its filters: that fails as ever.
        lines, errors = self.check(core, queued=(3, job, {"/agentos.slice/agentosd.service": {101: 0}}))
        self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED agentosd.service pid 101 Seccomp 0 filters 0, want 2 and 1"])
        # A queue that never empties fails at 120 seconds, naming its jobs, and the check goes on, so the core that
        # never started fails too.
        lines, errors = self.check(core, queued=(999, job, {}))
        self.assertEqual(errors, ["HOSTCHECK-SECCOMP-FAILED job queue not empty after 120 seconds: "
                                  "1201 agentosd.service start waiting ",
                                  "HOSTCHECK-SECCOMP-FAILED agentosd.service has no process"])
        self.assertEqual((self.slept, lines[-1]), (120, "HOSTCHECK-SECCOMP checked, 2 failed: agentosd.service:0"))
        # A core in auto-restart holds no job (its timer restarts it), so it fails at once, with no wait.
        lines, errors = self.check(core, after={"agentosd.service": ("inv-2", "auto-restart")},
                                   states={"agentosd.service": "auto-restart"})
        self.assertEqual((errors, self.slept), (["HOSTCHECK-SECCOMP-FAILED agentosd.service is auto-restart"], 0))

    def test_an_unread_job_queue_fails(self):
        # #7030: a queue the check cannot read is not an empty one.
        with tempfile.TemporaryDirectory() as d:
            for tool, body in (("systemctl", 'case $1 in is-system-running) echo running ;; list-jobs) echo "no bus" >&2; '
                                             'exit 1 ;; esac\n'), ("sleep", ""), ("journalctl", "")):
                pathlib.Path(d, tool).write_text("#!/bin/sh\n" + body)
                pathlib.Path(d, tool).chmod(0o755)
            stub_journal(d)
            p = subprocess.run(["/bin/sh", str(IMAGE_DIR / "responder.sh")], input="", capture_output=True, text=True,
                               timeout=60, env={"PATH": f"{d}:/usr/bin:/bin", "HOSTCHECK_SECCOMP_ROOT": d})
        self.assertIn("HOSTCHECK-SECCOMP-FAILED job queue not empty after 120 seconds: no bus ",
                      hostcheck.guest_errors(p.stdout.encode()))

    def test_a_process_gone_since_its_cgroup_was_read_is_skipped_and_a_hidden_status_is_not(self):
        lines, errors = self.check(self.core({101: 2, 102: None}))
        self.assertEqual((lines, errors, self.slept), (["HOSTCHECK-SECCOMP checked, 0 failed: agentosd.service:1"], [], 0))
        self.assertEqual(self.check(self.core({101: 2, 102: "hidden"}))[1],
                         ["HOSTCHECK-SECCOMP-FAILED agentosd.service pid 102 Seccomp unread, want 2 and 1"])

    def test_a_boot_that_did_not_finish_starting_checks_nothing(self):
        for state in ("stopping", "starting", ""):
            with self.subTest(state=state):
                lines, errors = self.check(self.core({101: 0}), state)
                self.assertEqual(lines, ["HOSTCHECK-SECCOMP skipped: system %s" % (state or "unknown")])
                self.assertEqual(errors, [])


def image_check():
    """mkosi.finalize as a module, taking this test's uid as the tree's owner (as tests/test_image.py does)."""
    loader = importlib.machinery.SourceFileLoader("image_check_seccomp", str(ROOT / "image/mkosi/mkosi.finalize"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    mod.TREE_OWNER, mod.TREE_GROUP = os.geteuid(), os.getegid()
    return mod


def seccomp_function():
    """The responder's seccomp check, from its first comment line to the line that calls it."""
    text = (IMAGE_DIR / "responder.sh").read_text()
    return text[text.index("# IMG-seccomp-at-boot"):text.index("\nseccomp\n")]

# The tools root step, line for line (blank and comment lines aside): the image's snapshot stanza
# alone, selected by its snapshot URI, exactly one of it, and the four stack packages from it (#5055).
ROOT_STEP = [
    "- name: QEMU, OVMF and swtpm, from the image's Debian snapshot",
    "run: |",
    'src="$RUNNER_TEMP/snapshot.sources"',
    "awk -v RS= -v ORS='\\n\\n' '/\\nURIs: https:\\/\\/snapshot\\.debian\\.org\\//' \\",
    'image/mkosi/mkosi.pkgmngr/etc/apt/sources.list.d/mkosi.sources > "$src"',
    '[ "$(grep -c \'^URIs:\' "$src")" = 1 ] || { echo "want one snapshot stanza, got:" >&2; cat "$src" >&2; exit 1; }',
    'cat "$src"',
    "sudo mmdebstrap --mode=root --variant=essential --include=qemu-system-x86,ovmf,swtpm,swtpm-tools trixie \\",
    '"$RUNNER_TEMP/hostcheck-tools" "$src"',
    'sudo chroot "$RUNNER_TEMP/hostcheck-tools" dpkg-query -W qemu-system-x86 ovmf swtpm swtpm-tools',
]
# A command that installs or fetches packages for the runner: apt, apt-get or aptitude, or dpkg.
APT = re.compile(r"\b(?:apt|apt-get|aptitude)\s.*\b(?:install|reinstall|download)\b")
DPKG = re.compile(r"\bdpkg\s(?:.*\s)?(?:-[A-Za-z]*i\b|--install\b|--unpack\b)")
# CI-hostcheck-mirror-wording (#5525): a curl command; curl honours -q (read no .curlrc) only as its first
# argument, so a .curlrc from CURL_HOME, XDG_CONFIG_HOME or HOME could otherwise add options the
# bound checks never see (retry-all-errors, say). SHELL-CURL-lint-fu (#5533): by any path to it
# (/usr/bin/curl, ./curl, curl.exe); a URL's /curl is not one, since a path has no ':' or '/' before it.
CURL = re.compile(r"(?<![\w.+/:~-])(?:[\w.+~-]*(?:/[\w.+-]+)*/)?curl(?:\.exe)?(?![\w.+-])")


# CI-hostcheck-fetch-retry (#5321): the hostcheck job's guest-kernel fetch, as ci.yml must hold it; each
# source's retry bound comes from BOUND.
KERNEL_FETCH = ("curl -q --proto '=https' -fsSL \"${bound[@]}\" --retry-connrefused --connect-timeout 30 "
                "-o \"$deb\" \"$url\" && { src=$url; break; }")
# CI-hostcheck-mirror-bound (#5470): the mirror's short bound, so a 5xx mirror falls through in seconds;
# then #5321's full schedule, for the snapshot.
MIRROR_BOUND = "bound=(--retry 2 --retry-max-time 20 --max-time 60)"
SNAPSHOT_BOUND = "bound=(--retry 8 --retry-max-time 600 --max-time 180)"
# CI-hostcheck-kernel-mirror (#5463): this repository's release asset first, the snapshot second, then
# the pin decides; the lines from the source loop to the hash check, in order.
KERNEL_SOURCES = [
    "src=",
    MIRROR_BOUND,
    'for url in "$KERNEL_MIRROR_URL" "$KERNEL_URL"; do',
    KERNEL_FETCH,
    'echo "::warning::the guest kernel did not download from $url"',
    SNAPSHOT_BOUND,
    "done",
    '[ -n "$src" ] || { echo "::error::the guest kernel did not download from either source"; exit 1; }',
    'got=$(sha256sum "$deb" | cut -d\' \' -f1)',
    'echo "guest kernel: $src sha256 $got (pinned: $KERNEL_SHA256)"',
    '[ "$got" = "$KERNEL_SHA256" ] || { echo "::error::the guest kernel hashes to $got, pinned $KERNEL_SHA256"; exit 1; }',
]


class HostcheckJobTest(unittest.TestCase):
    """ci.yml's hostcheck job takes the VM stack and guest kernel from pinned snapshots, not the runner's archive."""

    def setUp(self):
        self.ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()

    def problems(self, text):
        out = []
        steps = job_steps(text, "hostcheck")
        # Every runner package command, its continuation lines joined.
        lines = [line for _, b in steps for line in b.replace("\\\n", " ").splitlines()
                 if not line.strip().startswith("#")]
        runner_apt = "\n".join(line for line in lines if APT.search(line))
        for pkg in PINNED:
            if re.search(rf"(?<![\w.+-]){re.escape(pkg)}(?![\w.+-])", runner_apt):
                out.append(f"{pkg} installed from the runner's archive")
        if any(DPKG.search(line) for line in lines):
            out.append("the job installs a package file with dpkg")
        if any(not line[m.end():].startswith(" -q ") for line in lines for m in CURL.finditer(line)):
            out.append("a curl in the job reads a config file (-q is not its first argument, #5525)")
        root = [b for _, b in steps if re.search(r"(?m)^\s*(?:run:\s*)?(?:sudo\s+)?mmdebstrap\s", b)]
        if len(root) != 1:
            out.append("no single mmdebstrap step builds the tools root")
        elif [ln.strip() for ln in root[0].splitlines() if ln.strip() and not ln.strip().startswith("#")] != ROOT_STEP:
            out.append("the tools root step is not the pinned one (the image's snapshot stanza alone, the stack from it)")
        out += self.kernel_problems(steps, runner_apt)
        run = [b for _, b in steps if "tests.test_hostcheck" in b]
        if len(run) != 1 or not re.search(r"HOSTCHECK_TOOLS_ROOT: \$\{\{ runner\.temp \}\}/hostcheck-tools", run[0]):
            out.append("the hostcheck run does not name the tools root")
        return out

    def select(self, sources):
        """Run the pinned step's selection and guard on SOURCES: (exit status, selected stanzas)."""
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d, "image/mkosi/mkosi.pkgmngr/etc/apt/sources.list.d/mkosi.sources")
            src.parent.mkdir(parents=True)
            src.write_text(sources)
            script = "\n".join(ROOT_STEP[2:6]).replace("\\\n", " ")
            p = subprocess.run(["bash", "-e", "-c", script], cwd=d, capture_output=True, text=True,
                               env={"PATH": os.environ["PATH"], "RUNNER_TEMP": d})
            return p.returncode, pathlib.Path(d, "snapshot.sources").read_text()

    def test_the_root_reads_the_images_snapshot_stanza_alone(self):
        sources = (ROOT / "image/mkosi/mkosi.pkgmngr/etc/apt/sources.list.d/mkosi.sources").read_text()
        rc, got = self.select(sources)
        self.assertEqual(rc, 0, got)
        fields = [ln for ln in got.splitlines() if ln and not ln.startswith("#")]
        uris = [ln for ln in fields if ln.startswith("URIs:")]
        self.assertEqual(len(uris), 1, got)
        self.assertRegex(uris[0], r"\AURIs: https://snapshot\.debian\.org/archive/debian/\d{8}T\d{6}Z/\Z")  # one, dated
        self.assertFalse([ln for ln in fields if "security" in ln], got)
        self.assertIn("Signed-By: /usr/share/keyrings/debian-archive-bookworm-automatic.gpg", fields)
        # A second stanza on the snapshot (its security archive, say) joins the selection: the guard stops it.
        two = sources.replace("URIs: http://security.debian.org/debian-security",
                              "URIs: https://snapshot.debian.org/archive/debian-security/20261001T000000Z/")
        self.assertNotEqual(two, sources)
        self.assertNotEqual(self.select(two)[0], 0)
        self.assertNotEqual(self.select(sources.replace("snapshot.debian.org", "deb.debian.org"))[0], 0)

    def kernel_problems(self, steps, runner_apt):
        """#4994: the guest kernel is one exact package from a dated Ubuntu snapshot, hash-checked."""
        out = []
        if re.search(r"linux-image", runner_apt) or any("apt-cache" in b for _, b in steps):
            out.append("the guest kernel comes from the runner's archive")
        k = [b for _, b in steps if "HOSTCHECK_KERNEL=" in b]
        if len(k) != 1:
            return out + ["no single step names the guest kernel"]
        b = k[0]
        env = dict(re.findall(r"^          (KERNEL_\w+): (\S+)$", b, re.M))
        url = re.fullmatch(r"https://snapshot\.ubuntu\.com/ubuntu/\d{8}T\d{6}Z/pool/main/l/linux-signed/"
                           r"linux-image-(\d+\.\d+\.\d+-\d+)-generic_[\w.+~-]+_amd64\.deb",
                           env.get("KERNEL_URL", ""))
        if not url:
            out.append("the guest kernel URL is not one package in a dated Ubuntu snapshot")
        if not re.fullmatch(r"[0-9a-f]{64}", env.get("KERNEL_SHA256", "")):
            out.append("the guest kernel has no SHA-256 pin")
        if not url or env.get("KERNEL_VMLINUZ") != f"boot/vmlinuz-{url.group(1)}-generic":
            out.append("the guest kernel path is not the pinned package's vmlinuz")
        # #5463: the mirror is this repository's release of exactly that package, tagged by its version.
        deb = env.get("KERNEL_URL", "").rsplit("/", 1)[-1]
        ver = re.fullmatch(r"linux-image-[\w.+~-]+_([\w.+~-]+)_amd64\.deb", deb)
        if not ver or env.get("KERNEL_MIRROR_URL") != ("https://github.com/ghbmrk/agentOS/releases/download/"
                                                       f"guest-kernel-{ver.group(1)}/{deb}"):
            out.append("the guest kernel mirror is not this repository's release of the pinned package")
        lines = [ln.strip() for ln in b.splitlines()]
        start = lines.index(KERNEL_SOURCES[0]) if KERNEL_SOURCES[0] in lines else -1
        if start < 0 or lines[start:start + len(KERNEL_SOURCES)] != KERNEL_SOURCES:
            out.append("the guest kernel is not fetched from the mirror, then the snapshot, then hash-checked")
        if sum("curl " in ln for ln in lines) != 1:
            out.append("the guest kernel has a fetch outside the source loop")
        want = ['got=$(sha256sum "$deb" | cut -d\' \' -f1)',
                '[ "$got" = "$KERNEL_SHA256" ] || { echo "::error::the guest kernel hashes to $got, pinned '
                '$KERNEL_SHA256"; exit 1; }',
                'dpkg-deb -x "$deb" "$RUNNER_TEMP/k"',
                'test -f "$RUNNER_TEMP/k/$KERNEL_VMLINUZ"',
                'echo "HOSTCHECK_KERNEL=$RUNNER_TEMP/k/$KERNEL_VMLINUZ" >> "$GITHUB_ENV"']
        idx = [lines.index(w) if w in lines else -1 for w in want]
        if -1 in idx or idx != sorted(idx):
            out.append("the guest kernel is not hash-checked before it is unpacked and named")
        if not any(ln.startswith("curl -q --proto '=https' ") and ln.endswith('-o "$deb" "$url" && { src=$url; break; }')
                   for ln in lines):
            out.append("the guest kernel is not fetched from the pinned URLs over HTTPS")
        if KERNEL_FETCH not in lines:
            out.append("the guest kernel fetch is not the bounded retry (#5321)")
        if [ln for ln in lines if ln.startswith("bound=")] != [MIRROR_BOUND, SNAPSHOT_BOUND]:
            out.append("the mirror is not tried on its short bound, then the snapshot on the full one (#5470)")
        return out

    def fetch(self, answers, mirror=(404,), body=b"ok", pin=None, timeout=60, curlrc=None):
        """Run the job's source loop and hash check against two local servers, the mirror giving MIRROR
        and the snapshot ANSWERS in turn (each serving BODY): (exit, snapshot statuses, stderr, mirror
        statuses; stderr carries stdout too). PIN defaults to BODY's SHA-256. CURLRC, if given, is
        written as .curlrc in a directory that CURL_HOME, XDG_CONFIG_HOME and HOME all name."""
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
        lines = [ln.strip() for _, b in job_steps(self.ci, "hostcheck") if "HOSTCHECK_KERNEL=" in b
                 for ln in b.splitlines()]
        start = lines.index("src=")
        end = next(i for i, ln in enumerate(lines) if ln.startswith('[ "$got" = "$KERNEL_SHA256" ]'))
        script = "\n".join(lines[start:end + 1]).replace("'=https'", "'=http'")
        (m, m_served), (s, s_served) = servers
        try:
            with tempfile.TemporaryDirectory() as d:
                rc = {}
                if curlrc is not None:
                    pathlib.Path(d, ".curlrc").write_text(curlrc)
                    rc = {"CURL_HOME": d, "XDG_CONFIG_HOME": d, "HOME": d}
                p = subprocess.run(["bash", "-e", "-c", 'deb="$D/k.deb"\n' + script],
                                   env={"PATH": os.environ["PATH"], "D": d, **rc,
                                        "KERNEL_SHA256": pin or hashlib.sha256(body).hexdigest(),
                                        "KERNEL_MIRROR_URL": f"http://127.0.0.1:{m.server_port}/k.deb",
                                        "KERNEL_URL": f"http://127.0.0.1:{s.server_port}/k.deb"},
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        finally:
            for srv, _ in servers:
                srv.shutdown()
                srv.server_close()
        return p.returncode, s_served, p.stdout, m_served

    def test_the_kernel_fetch_retries_an_outage_and_not_a_wrong_pin(self):
        # #5321: snapshot.ubuntu.com's 503/504 runs reddened hostcheck on PRs that never moved the pin.
        rc, served, err, _ = self.fetch([503, 504, 200])
        self.assertEqual((rc, served), (0, [503, 504, 200]), err)
        rc, served, err, _ = self.fetch([404, 200])  # a moved pin is the PR's fault: no retry
        self.assertEqual((rc, served), (1, [404]), err)
        self.assertIn("404", err)
        self.assertIn("did not download from either source", err)

    def test_the_kernel_comes_from_the_mirror_first_and_the_pin_decides(self):
        # #5463: the release asset first; the snapshot only when the asset does not download.
        rc, served, err, mirror = self.fetch([200], mirror=[200])
        self.assertEqual((rc, mirror, served), (0, [200], []), err)
        rc, served, err, mirror = self.fetch([200], mirror=[503, 200])  # the mirror's own retry
        self.assertEqual((rc, mirror, served), (0, [503, 200], []), err)
        rc, served, err, mirror = self.fetch([200], mirror=[404])  # no asset: the snapshot serves
        self.assertEqual((rc, mirror, served), (0, [404], [200]), err)
        self.assertIn("did not download from http://127.0.0.1:", err)
        # Bytes off the pin fail the step, from whichever host, and no other source is tried.
        rc, served, err, mirror = self.fetch([200], mirror=[200], pin="0" * 64)
        self.assertEqual((rc, mirror, served), (1, [200], []), err)
        self.assertIn("hashes to", err)
        rc, served, err, mirror = self.fetch([200], mirror=[404], pin="0" * 64)
        self.assertEqual((rc, mirror, served), (1, [404], [200]), err)

    def test_a_down_mirror_falls_through_in_seconds(self):
        # #5470: a mirror answering 5xx gets 3 tries (waits 1 s and 2 s), then the snapshot serves; on the
        # full #5321 schedule it would take 9 tries and 255 s, past this run's 30 s limit.
        t0 = time.monotonic()
        rc, served, err, mirror = self.fetch([200], mirror=[503], timeout=30)
        self.assertEqual((rc, mirror, served), (0, [503] * 3, [200]), err)
        self.assertLess(time.monotonic() - t0, 20, err)
        # The snapshot, the last source, keeps the full schedule behind a down mirror.
        rc, served, err, mirror = self.fetch([503, 504, 502, 200], mirror=[500])
        self.assertEqual((rc, mirror, served), (0, [500] * 3, [503, 504, 502, 200]), err)

    def test_the_kernel_fetch_reads_no_curlrc(self):
        # #5525: a .curlrc asking to retry every error would retry a 404 mirror; -q first ignores it.
        rc, served, err, mirror = self.fetch([200], mirror=[404, 200], curlrc="retry-all-errors\n")
        self.assertEqual((rc, mirror, served), (0, [404], [200]), err)
        # The same .curlrc does reach a curl without -q, so the case above tests -q, not the file.
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, ".curlrc").write_text("bogus-option-from-curlrc\n")
            env = {"PATH": os.environ["PATH"], "CURL_HOME": d, "XDG_CONFIG_HOME": d, "HOME": d}
            read = subprocess.run(["curl", "-sS", "--version"], env=env, capture_output=True, text=True)
            skipped = subprocess.run(["curl", "-q", "-sS", "--version"], env=env, capture_output=True, text=True)
        self.assertIn("bogus-option-from-curlrc", read.stderr)
        self.assertEqual(skipped.returncode, 0, skipped.stderr)

    def test_vm_stack_comes_from_the_snapshot(self):
        self.assertEqual(self.problems(self.ci), [])

    def test_check_catches_mutants(self):
        KEYRING = "python3-virt-firmware mmdebstrap debian-archive-keyring\n"  # the hostcheck job's install
        awk = "'/\\nURIs: https:\\/\\/snapshot\\.debian\\.org\\//'"
        for name, (old, new) in {
            "runner qemu": ("qemu-utils ", "qemu-utils qemu-system-x86 "),
            "runner ovmf": ("qemu-utils ", "qemu-utils ovmf "),
            "runner swtpm": ("qemu-utils ", "qemu-utils swtpm "),
            "runner apt": (KEYRING, KEYRING + "          sudo apt install -yq swtpm\n"),
            "runner apt-get": (KEYRING, KEYRING + "          sudo apt-get -yq install ovmf\n"),
            "runner aptitude": (KEYRING, KEYRING + "          sudo aptitude install -y qemu-system-x86\n"),
            "runner dpkg -i": (KEYRING, KEYRING + '          sudo dpkg -i "$RUNNER_TEMP"/*.deb\n'),
            "runner dpkg --install": (KEYRING, KEYRING + "          sudo dpkg --install q.deb\n"),
            "root without ovmf": ("--include=qemu-system-x86,ovmf,", "--include=qemu-system-x86,"),
            "root with more": ("--include=qemu-system-x86,", "--include=qemu-utils,qemu-system-x86,"),
            "one-line entry": ('"$RUNNER_TEMP/hostcheck-tools" "$src"',
                               '"$RUNNER_TEMP/hostcheck-tools" "deb [check-valid-until=no] $uri trixie main"'),
            "live security mirror": ('"$RUNNER_TEMP/hostcheck-tools" "$src"',
                                     '"$RUNNER_TEMP/hostcheck-tools" "$src" http://security.debian.org/debian-security'),
            "live archive mirror": ('"$RUNNER_TEMP/hostcheck-tools" "$src"',
                                    '"$RUNNER_TEMP/hostcheck-tools" "$src" http://deb.debian.org/debian'),
            "widened stanza pattern": (awk, "'/\\nURIs: /'"),
            "no stanza guard": ('[ "$(grep -c \'^URIs:\' "$src")" = 1 ] ||', "true ||"),
            "guard dropped": ("          [ \"$(grep -c '^URIs:' \"$src\")\" = 1 ]", "          # [ \"$(grep -c '^URIs:' \"$src\")\" = 1 ]"),
            "extra source line": ('          cat "$src"\n', '          cat "$src"\n          echo "deb http://deb.debian.org/debian trixie main" >> "$src"\n'),
            "second root step": ("      - name: KVM for the runner user", "      - name: more\n        run: mmdebstrap trixie /x\n      - name: KVM for the runner user"),
            "no root env": ("HOSTCHECK_TOOLS_ROOT: ${{ runner.temp }}/hostcheck-tools", "HOSTCHECK_X: x"),
            "runner kernel": ('dpkg-deb -x "$deb" "$RUNNER_TEMP/k"',
                              'apt-get download linux-image-generic && dpkg-deb -x "$deb" "$RUNNER_TEMP/k"'),
            "live archive": ("https://snapshot.ubuntu.com/ubuntu/2026", "http://archive.ubuntu.com/ubuntu/x"),
            "undated snapshot": ("ubuntu/20261107T000000Z/", "ubuntu/latest/"),
            "no hash pin": ("KERNEL_SHA256: b8", "KERNEL_SHA256: $X"),
            "hash unchecked": ('[ "$got" = "$KERNEL_SHA256" ] ||', 'true ||'),
            "globbed vmlinuz": ("KERNEL_VMLINUZ: boot/vmlinuz-6.8.0-149-generic", "KERNEL_VMLINUZ: boot/vmlinuz-*"),
            "other vmlinuz": ("KERNEL_VMLINUZ: boot/vmlinuz-6.8.0-149-generic",
                              "KERNEL_VMLINUZ: boot/vmlinuz-6.8.0-150-generic"),
            "plain http": ("curl -q --proto '=https' ", "curl -q "),
            "reads .curlrc": ("curl -q --proto ", "curl --proto "),
            "-q not first": ("curl -q --proto '=https' -fsSL ", "curl --proto '=https' -q -fsSL "),
            "curl elsewhere reads .curlrc": ("        run: |\n          if [ -e /dev/kvm ]; then\n",
                                             "        run: |\n          curl -fsSLO https://example.com/x\n"
                                             "          if [ -e /dev/kvm ]; then\n"),
            "curl by path reads .curlrc": ("        run: |\n          if [ -e /dev/kvm ]; then\n",
                                           "        run: |\n          /usr/bin/curl -fsSLO https://example.com/x\n"
                                           "          if [ -e /dev/kvm ]; then\n"),
            "fewer tries": ("--retry 8 ", "--retry 3 "),
            "unbounded": ("--retry-max-time 600 ", ""),
            "fixed delay": ("--retry 8 ", "--retry 8 --retry-delay 5 "),
            "retry a 404": ("--retry-connrefused ", "--retry-all-errors "),
            "no try timeout": (" --max-time 180)", ")"),
            "mirror on the full schedule": ("bound=(--retry 2 --retry-max-time 20 --max-time 60)",
                                            "bound=(--retry 8 --retry-max-time 600 --max-time 180)"),
            "mirror unbounded": ("          bound=(--retry 2 --retry-max-time 20 --max-time 60)\n", ""),
            "mirror more tries": ("bound=(--retry 2 ", "bound=(--retry 5 "),
            "mirror longer": ("--retry-max-time 20 ", "--retry-max-time 600 "),
            "mirror try longer": ("--max-time 60)", "--max-time 180)"),
            "snapshot on the short bound": ("            bound=(--retry 8 --retry-max-time 600 --max-time 180)\n", ""),
            "bound outside curl": ('-fsSL "${bound[@]}" ', "-fsSL "),
            "no mirror": ('for url in "$KERNEL_MIRROR_URL" "$KERNEL_URL"', 'for url in "$KERNEL_URL"'),
            "no second source": ('for url in "$KERNEL_MIRROR_URL" "$KERNEL_URL"', 'for url in "$KERNEL_MIRROR_URL"'),
            "snapshot first": ('for url in "$KERNEL_MIRROR_URL" "$KERNEL_URL"',
                               'for url in "$KERNEL_URL" "$KERNEL_MIRROR_URL"'),
            "third source": ('for url in "$KERNEL_MIRROR_URL" "$KERNEL_URL"',
                             'for url in "$KERNEL_MIRROR_URL" "$KERNEL_URL" "$X"'),
            "other mirror": ("https://github.com/ghbmrk/agentOS/releases/", "https://example.com/ghbmrk/agentOS/releases/"),
            "other mirror tag": ("download/guest-kernel-6.8.0-149.149/", "download/guest-kernel-6.8.0-150.150/"),
            "other mirror file": ("149.149/linux-image-6.8.0-149-generic_6.8.0-149.149_amd64.deb\n",
                                  "149.149/linux-image-6.8.0-150-generic_6.8.0-150.150_amd64.deb\n"),
            "no source guard": ('          [ -n "$src" ] ||', "          true ||"),
            "retry on a bad hash": ('-o "$deb" "$url" && { src=$url; break; }', '-o "$deb" "$url" && src=$url'),
            "a fetch outside the loop": ("          src=\n", '          src=\n          curl -fsSL -o "$deb" "$X"\n'),
            "kernel env elsewhere": ('echo "HOSTCHECK_KERNEL=$RUNNER_TEMP/k/$KERNEL_VMLINUZ" >> "$GITHUB_ENV"',
                                     'echo "HOSTCHECK_KERNEL=$(ls "$RUNNER_TEMP"/k/boot/vmlinuz-*)" >> "$GITHUB_ENV"'),
        }.items():
            with self.subTest(name):
                self.assertIn(old, self.ci)
                self.assertNotEqual(self.problems(self.ci.replace(old, new, 1)), [])

    def image_job_problems(self, text):
        """HOST-1e2: image.yml's hostcheck-image job boots the built image on the same pinned stack."""
        out = []
        steps = job_steps(text, "hostcheck-image")
        lines = [line for _, b in steps for line in b.replace("\\\n", " ").splitlines()
                 if not line.strip().startswith("#")]
        runner_apt = "\n".join(line for line in lines if APT.search(line))
        for pkg in PINNED:
            if re.search(rf"(?<![\w.+-]){re.escape(pkg)}(?![\w.+-])", runner_apt):
                out.append(f"{pkg} installed from the runner's archive")
        if any(DPKG.search(line) for line in lines):
            out.append("the job installs a package file with dpkg")
        root = [b for _, b in steps if re.search(r"(?m)^\s*(?:run:\s*)?(?:sudo\s+)?mmdebstrap\s", b)]
        if len(root) != 1 or [ln.strip() for ln in root[0].splitlines()
                              if ln.strip() and not ln.strip().startswith("#")] != ROOT_STEP:
            out.append("the tools root step is not the pinned one")
        run = [b for _, b in steps if "tests.test_hostcheck" in b]
        if (len(run) != 1 or "python -m unittest tests.test_hostcheck.ImageTest -v" not in run[0]
                or not re.search(r"HOSTCHECK_TOOLS_ROOT: \$\{\{ runner\.temp \}\}/hostcheck-tools", run[0])
                or "HOSTCHECK_IMAGE: " not in run[0]):
            out.append("the image run does not name the tools root and the image")
        return out

    def test_the_image_job_takes_the_pinned_stack(self):
        image = (ROOT / ".github" / "workflows" / "image.yml").read_text()
        self.assertEqual(self.image_job_problems(image), [])
        for name, (old, new) in {
            "runner qemu": ("tpm2-tools ", "tpm2-tools qemu-system-x86 "),
            "runner ovmf": ("tpm2-tools ", "tpm2-tools ovmf "),
            "root without ovmf": ("--include=qemu-system-x86,ovmf,", "--include=qemu-system-x86,"),
            "no root env": ("HOSTCHECK_TOOLS_ROOT: ${{ runner.temp }}/hostcheck-tools", "HOSTCHECK_X: x"),
            "no image": ("HOSTCHECK_IMAGE: ", "HOSTCHECK_X: "),
            "other tests": ("tests.test_hostcheck.ImageTest -v", "tests.test_hostcheck.ResponderTest -v"),
        }.items():
            with self.subTest(name):
                job = image[image.index("\n  hostcheck-image:\n"):]
                self.assertIn(old, job)
                self.assertNotEqual(self.image_job_problems(image.replace(job, job.replace(old, new, 1))), [])

    def test_curl_is_seen_by_any_path(self):
        # #5533 item 1: the lint's -q check reaches every curl command, and no URL or other word.
        for line in ("curl -fsSL x", "/usr/bin/curl -fsSL x", "./curl x", "bin/curl x", "~/bin/curl x",
                     "curl.exe x", "$(curl x)", 'v="$(/usr/bin/curl x)"', "a;curl x", "a|curl x"):
            with self.subTest(line=line):
                self.assertEqual(len(CURL.findall(line)), 1)
        for line in ("echo https://example.com/curl", "curl-config x", "libcurl x", "curlx x", "x.curl y",
                     "http:/a/curl x", "a//curl x", "dpkg-curl x", "/usr/bin/curlish x"):
            with self.subTest(line=line):
                self.assertEqual(CURL.findall(line), [])

    def test_runner_package_commands_are_told_apart(self):
        for line in ("sudo apt install -yq swtpm", "apt-get -yq install x", "sudo aptitude install y",
                     "apt download z", "sudo apt-get reinstall q"):
            self.assertRegex(line, APT)
        for line in ("sudo dpkg -i a.deb", "dpkg --install a.deb", "dpkg -Ei a.deb", "dpkg --unpack a.deb"):
            self.assertRegex(line, DPKG)
        for line in ('dpkg-deb -x "$deb" "$RUNNER_TEMP/k"', "dpkg-query -W swtpm", "sudo apt-get update -q",
                     "sudo chroot r dpkg-query -W qemu-system-x86 ovmf swtpm swtpm-tools"):
            self.assertNotRegex(line, APT)
            self.assertNotRegex(line, DPKG)


QEMU = os.environ.get("HOSTCHECK_QEMU") == "1"


@unittest.skipUnless(QEMU, "set HOSTCHECK_QEMU=1 to boot the stand-in guest")
class QemuTest(unittest.TestCase):
    """The harness flags writes a guest really makes, seen from outside it."""

    @classmethod
    def setUpClass(cls):
        cls.tools_root = os.environ.get("HOSTCHECK_TOOLS_ROOT") or None
        for tool in ("qemu-system-x86_64", "swtpm", "swtpm_ioctl"):
            if cls.tools_root:
                hostcheck.tool_argv(cls.tools_root, tool)  # raises if the root lacks it
            elif not shutil.which(tool):
                raise AssertionError(f"{tool} missing")
        for tool in ("tpm2_getcap", "virt-fw-vars", "busybox", "mkntfs", "sfdisk"):
            if not shutil.which(tool):
                raise AssertionError(f"{tool} missing")
        kernel = os.environ.get("HOSTCHECK_KERNEL")
        if not kernel or not os.path.exists(kernel):
            raise AssertionError("HOSTCHECK_KERNEL must name a guest kernel")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = pathlib.Path(cls.tmp.name)
        subprocess.run(["sh", str(ROOT / "tools" / "hostcheck_standin.sh"), str(cls.dir / "standin")],
                       check=True)
        cls.kernel = kernel

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_check(self, name, phases, plant=""):
        work = self.dir / name
        cmd = [sys.executable, str(ROOT / "tools" / "hostcheck.py"), "qemu", "--work", str(work),
               "--kernel", self.kernel, "--initrd", str(self.dir / "standin" / "initrd.cpio"),
               "--host-disk", f"windows={self.dir / 'standin' / 'windows.img'},bus=virtio",
               "--phases", phases]
        if plant:
            cmd += ["--plant", plant]
        if self.tools_root:
            cmd += ["--tools-root", self.tools_root]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        report = work / "report.json"
        if not report.exists():
            self.fail(f"no report (exit {p.returncode}):\n{p.stdout[-3000:]}\n{p.stderr[-3000:]}")
        return p.returncode, json.loads(report.read_text())

    def test_clean_session_passes(self):
        # A task that reads the partition table, a restart and a shutdown
        # leave the host as it was; the input disk image is not modified.
        disk = self.dir / "standin" / "windows.img"
        before = hostcheck.hash_disk(disk)
        rc, report = self.run_check("clean", "task,restart")
        self.assertEqual(rc, 0, json.dumps(report, indent=1))
        self.assertEqual([p["phase"] for p in report["phases"]], ["task", "restart"])
        for p in report["phases"]:
            self.assertTrue(p["pass"], p)
            self.assertEqual(p["rtc_writes"], [])
            self.assertEqual(p["guest_errors"], [])
        self.assertTrue(report["baseline"]["tpm-nv"], "the stand-in host has an NV index to keep")
        self.assertEqual(report["stack"], hostcheck.stack_versions(self.tools_root))
        self.assertEqual(before, hostcheck.hash_disk(disk))

    def test_the_stack_loads_from_the_root_alone(self):
        # #5055: each tool starts on TOOLS_LIBS alone, and dropping swtpm's private library directory
        # fails the run rather than loading a copy from the runner's directories.
        if not self.tools_root:
            self.skipTest("the runner's own tools: nothing to audit")

        def start(name, log):
            args = argparse.Namespace(tools_root=self.tools_root, ld_log=os.path.join(log, "stack"))
            p = hostcheck.stack_popen(args, name, ["--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            p.communicate(timeout=60)
            hostcheck.stack_done(args, p)
            return p.returncode

        with tempfile.TemporaryDirectory() as log:
            for name in hostcheck.TOOLS:
                self.assertEqual(start(name, log), 0, name)
            with unittest.mock.patch.object(hostcheck, "TOOLS_LIBS", ("usr/lib/x86_64-linux-gnu",)):
                with self.assertRaisesRegex(hostcheck.HostcheckError, "outside the tools root.*libswtpm_libtpms"):
                    start("swtpm", log)

    def test_unclean_end_leaves_only_mor_and_the_next_shutdown_clears_it(self):
        # A power cut leaves MOR as the EFI stub set it, disclosed (HW-8); the
        # orderly session after it clears it again (#4794).
        rc, report = self.run_check("unclean", "unclean,task")
        self.assertEqual(rc, 0, json.dumps(report, indent=1))
        unclean, task = report["phases"]
        self.assertTrue(unclean["pass"], unclean)
        self.assertEqual([(d["change_id"], d["key"]) for d in unclean["disclosed"]], [("mor", MOR)])
        self.assertTrue(task["pass"], task)
        self.assertNotIn("mor", [d["change_id"] for d in task["disclosed"]])

    def test_a_guest_that_halts_before_the_cut_fails_the_run(self):
        # #5256 item 1: a halt (CPUs stopped, no ACPI power-off) sends QEMU no event, and this one
        # skips the MOR clear, so a quit after it would pass as a power cut with MOR disclosed.
        phases = self.dir / "halt.json"
        phases.write_text(json.dumps({"unclean": [["Linux version", "os"], ["HOSTCHECK-READY", "serial:halt\n"],
                                                  ["System halted", "power-cut"]]}))
        work = self.dir / "halt"
        cmd = [sys.executable, str(ROOT / "tools" / "hostcheck.py"), "qemu", "--work", str(work),
               "--kernel", self.kernel, "--initrd", str(self.dir / "standin" / "initrd.cpio"),
               "--host-disk", f"windows={self.dir / 'standin' / 'windows.img'},bus=virtio",
               "--phases", "unclean", "--phases-file", str(phases)]
        if self.tools_root:
            cmd += ["--tools-root", self.tools_root]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        self.assertEqual(p.returncode, 2, p.stderr[-3000:])
        self.assertRegex(p.stderr, r"unclean: no 'HOSTCHECK-ALIVE [0-9a-f]{16}' on the console in time")
        self.assertFalse((work / "report.json").exists())
        self.assertIn(b"System halted", (work / "console-unclean.log").read_bytes())

    def test_planted_writes_flagged(self):
        rc, report = self.run_check("planted", "task", plant="disk,uefi,nv,rtc")
        self.assertEqual(rc, 1, json.dumps(report, indent=1))
        (phase,) = report["phases"]
        kinds = {(f["kind"], f["change"]) for f in phase["flagged"]}
        self.assertIn(("disk", "changed"), kinds)
        self.assertIn(("tpm-nv", "added"), kinds)
        self.assertIn(("rtc", "written"), kinds)
        uefi = [f["key"] for f in phase["flagged"] if f["kind"] == "uefi"]
        self.assertTrue(any(k.endswith(":HostcheckCanary") for k in uefi), uefi)
        self.assertEqual([f for f in phase["flagged"] if f["kind"] not in ("disk", "uefi", "tpm-nv", "rtc")], [])


IMAGE = os.environ.get("HOSTCHECK_IMAGE")


@unittest.skipUnless(IMAGE, "set HOSTCHECK_IMAGE to a raw agentOS image to boot it")
class ImageTest(unittest.TestCase):
    """HOST-1e2: P2-1's image on the QEMU host leaves it untouched, and its responder's answers end
    before its MOR clear (HOST-1h part 2)."""

    @classmethod
    def setUpClass(cls):
        cls.tools_root = os.environ.get("HOSTCHECK_TOOLS_ROOT") or None
        for tool in ("qemu-system-x86_64", "swtpm", "swtpm_ioctl"):
            if cls.tools_root:
                hostcheck.tool_argv(cls.tools_root, tool)
            elif not shutil.which(tool):
                raise AssertionError(f"{tool} missing")
        for tool in ("tpm2_getcap", "virt-fw-vars", "busybox", "mkntfs", "sfdisk"):
            if not shutil.which(tool):
                raise AssertionError(f"{tool} missing")
        if not os.path.isfile(IMAGE):
            raise AssertionError(f"HOSTCHECK_IMAGE {IMAGE} is not a file")
        # HOSTCHECK_WORK (CI): a directory kept after the run, so the job uploads its consoles and reports.
        cls.tmp = None if os.environ.get("HOSTCHECK_WORK") else tempfile.TemporaryDirectory()
        cls.dir = pathlib.Path(os.environ.get("HOSTCHECK_WORK") or cls.tmp.name)
        cls.dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["sh", str(ROOT / "tools" / "hostcheck_standin.sh"), str(cls.dir / "standin")], check=True)

    @classmethod
    def tearDownClass(cls):
        for drive in cls.dir.glob("*.raw"):
            drive.unlink()
        if cls.tmp:
            cls.tmp.cleanup()

    def argv(self, name, phases, phases_file=IMAGE_DIR / "phases.json"):
        """hostcheck's arguments for a run on a fresh copy of the image (the run writes to its drive)."""
        drive = self.dir / f"{name}.raw"
        subprocess.run(["cp", "--sparse=always", IMAGE, str(drive)], check=True)
        argv = ["qemu", "--work", str(self.dir / name), "--image", str(drive), "--phases-file", str(phases_file),
                "--host-disk", f"windows={self.dir / 'standin' / 'windows.img'},bus=nvme", "--phases", phases,
                "--memory", "8192", "--timeout", "900"]
        for cred, f in IMAGE_CREDENTIALS.items():
            argv += ["--credential", f"{cred}={IMAGE_DIR / f}"]
        if self.tools_root:
            argv += ["--tools-root", self.tools_root]
        return argv

    def report(self, name):
        # The consoles' lines that explain a result, in the job's log beside the uploaded files.
        for log in sorted((self.dir / name).glob("console-*.log")):
            lines = [ln for ln in log.read_bytes().splitlines()
                     if re.search(rb"agentos-mor|agentos-health|HOSTCHECK-(?:DIAG|SECCOMP|[A-Z]+-FAILED)|fallback|Boot[0-9A-F]{4}", ln)]
            print(f"--- {log.name}", *(ln.decode(errors="replace")[:300] for ln in lines[-40:]), sep="\n", file=sys.stderr)
        report = self.dir / name / "report.json"
        self.assertTrue(report.exists(), f"no report for {name}")
        return json.loads(report.read_text())

    def test_the_image_leaves_the_host_untouched(self):
        p = subprocess.run([sys.executable, str(ROOT / "tools" / "hostcheck.py"), *self.argv("untouched", "boot,restart,unclean")],
                           capture_output=True, text=True, timeout=5400)
        print(p.stderr[-5000:], file=sys.stderr)
        report = self.report("untouched")
        self.assertEqual(p.returncode, 0, json.dumps([dict(x, snapshot=None) for x in report["phases"]], indent=1))
        self.assertEqual([x["phase"] for x in report["phases"]], ["boot", "restart", "unclean"])
        for x in report["phases"]:
            self.assertEqual((x["phase"], x["guest_errors"], x["rtc_writes"]), (x["phase"], [], []))
        mor = {x["phase"]: "mor" in [d["change_id"] for d in x["disclosed"]] for x in report["phases"]}
        self.assertEqual(mor, {"boot": False, "restart": False, "unclean": True})
        # IMG-seccomp-at-boot (#6881, #6890): every boot checked the core's processes, and found each under the
        # filters the build counted for it, with no failure counted on the checked line.
        for phase, boots in (("boot", 1), ("restart", 2), ("unclean", 1)):
            checked = re.findall(rb"HOSTCHECK-SECCOMP checked([^\r\n]*)",
                                 (self.dir / "untouched" / f"console-{phase}.log").read_bytes())
            self.assertEqual(len(checked), boots, (phase, checked))
            for line in checked:
                self.assertRegex(line, rb"^, 0 failed: agentosd\.service:[1-9]", (phase, line))
            self.assertNotIn(b"HOSTCHECK-SECCOMP read again at running: agentosd.service",
                             (self.dir / "untouched" / f"console-{phase}.log").read_bytes(), phase)

    def test_a_core_without_its_filter_fails_the_boot(self):
        # IMG-seccomp-at-boot (#6881): a drop-in resets agentosd.service's SystemCallFilter=, as a filter that
        # never loaded would leave it. It is named to sort after every drop-in the image has (the type-wide
        # 99-agentos-bpf.conf among them), so it is applied last. The boot fails on each of the core's
        # processes, and on nothing else.
        d = self.dir / "seccomp-in"
        d.mkdir(exist_ok=True)
        (d / "nofilter.conf").write_text("[Service]\nSystemCallFilter=\n")
        rc = hostcheck.main(self.argv("seccomp", "boot") + [
            "--credential", f"systemd.unit-dropin.agentosd.service~zz-nofilter={d / 'nofilter.conf'}"])
        report = self.report("seccomp")
        self.assertNotEqual(rc, 0)
        [phase] = report["phases"]
        errors = phase["guest_errors"]
        self.assertTrue(errors, phase)
        for e in errors:
            self.assertRegex(e, r"^HOSTCHECK-SECCOMP-FAILED agentosd\.service pid \d+ Seccomp 0 filters 0, want 2 and "
                                r"[1-9]\d*$", errors)
        self.assertEqual(phase["flagged"], [], phase["flagged"])

    def test_a_looping_service_without_its_filters_fails_the_boot(self):
        # #6990 (Security): an instance of a listed template (agentos-imapconn@.service) whose unit file a credential
        # replaces with one that loads none of the template's filters and crash-loops under Restart=always with
        # RestartSec=30, so it holds a process for 2 s of every 32. The responder wants it, without ordering on it.
        # The boot fails on that unit alone, whether the check finds it in auto-restart or reads its process.
        d = self.dir / "looping-in"
        d.mkdir(exist_ok=True)
        (d / "loop.service").write_text("[Unit]\nDescription=hostcheck looping probe (QEMU host check only)\n"
                                        "[Service]\nSystemCallFilter=\nRestart=always\nRestartSec=30\n"
                                        "ExecStart=/bin/sh -c 'sleep 2; exit 1'\n")
        (d / "responder.conf").write_text("[Unit]\nWants=agentos-imapconn@hc.service\n")
        rc = hostcheck.main(self.argv("looping", "boot") + [
            "--credential", f"systemd.extra-unit.agentos-imapconn@hc.service={d / 'loop.service'}",
            "--credential", f"systemd.unit-dropin.{RESPONDER}={d / 'responder.conf'}"])
        report = self.report("looping")
        self.assertNotEqual(rc, 0)
        [phase] = report["phases"]
        errors = phase["guest_errors"]
        self.assertTrue(errors, phase)
        for e in errors:
            self.assertRegex(e, r"^HOSTCHECK-SECCOMP-FAILED agentos-imapconn@hc\.service (?:is auto-restart|"
                                r"pid \d+ Seccomp 2 filters \d+, want 2 and 11|has no process|was not back at running|"
                                r"pid \d+ exited before it showed Seccomp 2 and 11)$", errors)
        self.assertEqual(phase["flagged"], [], phase["flagged"])

    def test_the_image_in_shutdown_does_not_answer(self):
        # HOST-1h part 2 (#5267): the host sends alive every 50 ms from before a poweroff until QEMU
        # exits. The responder keeps answering into the shutdown until systemd stops it, so answers
        # after the poweroff show the window was open; every one must come before the MOR clear. The
        # clear's line reaches no console, so the next boot's responder prints the last boot's last
        # answers and the clear from the journal, on its monotonic clock.
        phases = self.dir / "shutdown.json"
        phases.write_text(json.dumps({"shutdown": [[OS_START, "os"], ["HOSTCHECK-READY", None]],
                                      "after": [[OS_START, "os"], ["HOSTCHECK-READY", "serial:poweroff\n"]]}))
        sent = {}
        drive = hostcheck.Qemu.drive

        def flooding(q, steps, deadline):
            drive(q, steps, deadline)
            if q.label != "shutdown":
                return
            i = 0
            try:
                while q.proc.poll() is None and time.monotonic() < deadline:
                    if i == 20:
                        sent["poweroff"] = i
                        q.serial.sendall(b"poweroff\n")
                    q.serial.sendall(f"alive s{i}\n".encode())
                    i += 1
                    time.sleep(0.05)
            except OSError:
                pass  # QEMU closed the console as it exited
            sent["last"] = i

        with unittest.mock.patch.object(hostcheck.Qemu, "drive", flooding):
            rc = hostcheck.main(self.argv("shutdown", "shutdown,after", phases))
        console = (self.dir / "shutdown" / "console-shutdown.log").read_bytes()
        answers = [int(n) for n in re.findall(rb"HOSTCHECK-ALIVE s(\d+)\r?\n", console)]
        self.assertIn("poweroff", sent)
        late = [n for n in answers if n >= sent["poweroff"]]
        self.assertTrue(late, f"no answer after the poweroff (sent {sent}): the test saw no shutdown window")
        self.assertLess(max(late), sent["last"], "the flood outlasted every answer")
        after = (self.dir / "shutdown" / "console-after.log").read_bytes()
        lines = re.findall(rb"HOSTCHECK-DIAG start order: \[\s*([0-9.]+)\] \S+ (\S+?)(?:\[\d+\])?: ([^\r\n]*)", after)
        clear = [(float(t), text) for t, who, text in lines if who == b"agentos-mor"]
        alive = [float(t) for t, who, text in lines if who == b"hostcheck-responder"]
        self.assertTrue(clear, f"no MOR clear in the last boot's journal: {lines}")
        self.assertTrue(alive, f"no answer in the last boot's journal: {lines}")
        # The journal's last answer is the console's last one (responder.sh writes the journal's copy
        # after the console's), so no answer printed after the clear could have lost its journal line.
        last = [text for t, who, text in lines if who == b"hostcheck-responder"][-1]
        self.assertEqual(last, b"HOSTCHECK-ALIVE s%d" % max(answers), lines)
        self.assertLess(max(alive), clear[-1][0], f"an answer came after the MOR clear: {lines}")
        self.assertEqual(clear[-1][1], b"agentos-mor: mor=cleared", lines)
        report = self.report("shutdown")
        self.assertEqual(rc, 0, [dict(x, snapshot=None) for x in report["phases"]])
        self.assertFalse([x for x in report["phases"] if "mor" in [d["change_id"] for d in x["disclosed"]]])

    def test_a_failed_wipe_is_on_disk_at_the_next_boot(self):
        # #6095 (MOR-wipe-journal, MOR-wipe-owner): one boot whose shutdown wipe fails (a drop-in points its
        # find at a missing directory), then a fresh QEMU process on the same drive. The second boot's journal
        # still holds the first one's wipe error, which shows the journal is kept across a reboot (Storage=
        # persistent and the flush), and the unit's ExecStopPost left the record agentosd's STATUS reads
        # (broker/cmd/agentosd/wipenote.go). A probe unit prints both to the console before the responder starts.
        d = self.dir / "wipefail-in"
        d.mkdir(exist_ok=True)
        (d / "wipe.conf").write_text("[Service]\nExecStop=\nExecStop=/usr/bin/find /run/hostcheck-no-such-dir -delete\n")
        (d / "probe.service").write_text(
            "[Unit]\nDescription=hostcheck wipe probe (QEMU host check only)\n"
            "After=systemd-journal-flush.service local-fs.target\nBefore=serial-getty@ttyS0.service\n"
            "[Service]\nType=oneshot\nStandardOutput=journal+console\nStandardError=journal+console\n"
            "ExecStart=/bin/sh -c 'journalctl -q -b -1 -u agentos-keeper-wipe.service -o cat 2>&1 | "
            "sed \"s/^/HOSTCHECK-WIPE journal: /\"; echo \"HOSTCHECK-WIPE record: $$(cat /var/lib/agentos-wipe/failed 2>&1)\"'\n")
        (d / "responder.conf").write_text("[Unit]\nWants=hostcheck-wipe.service\nAfter=hostcheck-wipe.service\n")
        phases = d / "phases.json"
        boot = [[OS_START, "os"], ["HOSTCHECK-READY", "serial:poweroff\n"]]
        phases.write_text(json.dumps({"fail": boot, "after": boot}))
        argv = self.argv("wipefail", "fail,after", phases) + [
            "--credential", f"systemd.unit-dropin.agentos-keeper-wipe.service={d / 'wipe.conf'}",
            "--credential", f"systemd.extra-unit.hostcheck-wipe.service={d / 'probe.service'}",
            "--credential", f"systemd.unit-dropin.{RESPONDER}={d / 'responder.conf'}"]
        rc = hostcheck.main(argv)
        after = (self.dir / "wipefail" / "console-after.log").read_bytes()
        print(*[ln.decode(errors="replace") for ln in re.findall(rb"HOSTCHECK-WIPE [^\r\n]*", after)[:20]],
              sep="\n", file=sys.stderr)
        journal = re.findall(rb"HOSTCHECK-WIPE journal: ([^\r\n]*)", after)
        self.assertTrue([j for j in journal if re.search(rb"find: .*/run/hostcheck-no-such-dir.*No such file", j)],
                        journal)
        # The record is "$SERVICE_RESULT $EXIT_CODE $EXIT_STATUS". The unit has no main process (no ExecStart=), and
        # systemd sets EXIT_CODE and EXIT_STATUS for the main process only, so on the first image run (#6130) the
        # record held "exit-code" and two empty words. Any record other than success is what wipenote.go reads.
        self.assertRegex(after, rb"HOSTCHECK-WIPE record: exit-code *\r?\n")
        # The clear rests not on the wipe's result but on the directories it empties, which no setup filled
        # here: MOR is cleared and the host is as it was.
        report = self.report("wipefail")
        self.assertEqual(rc, 0, [dict(x, snapshot=None) for x in report["phases"]])


    def test_an_isolate_keeps_mor_set(self):
        # MOR-emergency-isolate (#5947, HW-8): a boot that isolates emergency.target and then rescue.target,
        # each followed by "systemctl default", then powers off; then a fresh QEMU process on the same drive.
        # Both targets run agentos-fallback first (mkosi.conf's drop-ins), which reboots while the boot entry
        # still counts tries (the first boot of a release; an orderly stop that clears MOR). So the probe
        # reboots once the first boot is blessed, and isolates on the blessed boot, where the fallback stays
        # up: the box the issue's failure path is about. The probe has no default dependencies: sysinit.target
        # conflicts with emergency.target, so its stop stops every unit that requires it (the secret holders),
        # whatever their IgnoreOnIsolate=. MOR-pageca-emergency (#6178): the page authority's staging and the
        # wipe have none either, so both stay active and the staged authority stays the one a card printed
        # before the isolates names. After each step it prints MOR's value, the three units' states, the
        # staged certificate's hash, and whether the sealed pair is the one before it (its bytes stay in the
        # guest). agentos-mor.service stays active and MOR stays set throughout, so the holders that come back
        # are covered; its clear runs only at the shutdown, after the staging unit's stop has emptied
        # /run/agentos-setup (the clear refuses while that holds a file), and the next boot's responder prints
        # its last line from the journal. MOR-soft-reboot (#6182): last, the probe runs "systemctl soft-reboot" and
        # isolates soft-reboot.target; the image has no systemd-soft-reboot.service, so each fails before any unit
        # stops (the isolate bypasses logind, so an inhibitor cannot explain its failure), and MOR stays set.
        # MOR-kexec-class (#6311): then "systemctl kexec" (no loader, so no kernel to load) and an isolate of
        # kexec.target (no systemd-kexec.service); each fails the same way. MOR-kexec-class-fu (#6345): before the
        # isolates and after the kexec steps it prints kernel.kexec_load_disabled (1: no process may load a kernel),
        # its value after root writes 0 to it (still 1: the sysctl takes only 1), and /sys/kernel/kexec_loaded (0: nothing is
        # loaded, so logind's reboot never turns into a kexec); #6826: kernel.unprivileged_bpf_disabled the same way.
        # IMG-usermode-helper-pins (#6897): the same two times it prints each usermode helper's target: the built-in
        # sysctls, whether kernel.hotplug or /sys/kernel/uevent_helper exists (neither: CONFIG_UEVENT_HELPER is
        # off), /sbin's link, for each module the image blocks for its helper whether it is loaded after a
        # modprobe of it, modprobe's dry run of one (its install line: the control that modprobe ran), and whether
        # the command line carries cgroup_no_v1=all,named and a named cgroup v1 mount is refused.
        d = self.dir / "isolate-in"
        d.mkdir(exist_ok=True)
        # IMG-seccomp-at-boot (#6881): the probe waits for the responder's seccomp check, which a stop would fail,
        # before it reboots or isolates, and after each "systemctl default", which starts the responder again.
        (d / "isolate.sh").write_text(
            "settle() { i=0; until [ -e /run/hostcheck-seccomp.done ] || [ $i -ge 300 ]; do sleep 1; i=$((i + 1)); done\n"
            "\trm -f /run/hostcheck-seccomp.done; }\n"
            "settle\n"
            "if [ -e /sys/firmware/efi/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f ]; then\n"
            "\techo HOSTCHECK-ISOLATE counted; exec systemctl --no-block reboot\nfi\n"
            "MOR=/sys/firmware/efi/efivars/MemoryOverwriteRequestControl-e20939be-32d4-41be-a150-897f85d49829\n"
            "pair() { sha256sum 2>/dev/null </run/agentos-setup/page-ca | cut -c1-64; }\n"
            "say() { c=$(sha256sum 2>/dev/null </run/agentos-page-ca/authority.der | cut -c1-64); p=$(pair)\n"
            "\techo \"HOSTCHECK-ISOLATE $1 mor $(od -An -tu1 -j4 -v $MOR 2>&1 | tr -d ' \\n') cert ${c:-none}"
            " pair $([ -n \"$p\" ] && [ \"$p\" = \"$last\" ] && echo same || echo other)"
            " $(systemctl show -p Id -p ActiveState --value agentos-mor.service agentos-keeper-pageca.service"
            " agentos-keeper-wipe.service | tr -s '\\n' ' ')\"\n"
            "\tlast=$p; }\n"
            "kx() { echo \"HOSTCHECK-KEXEC $1 disabled $(cat /proc/sys/kernel/kexec_load_disabled 2>&1)"
            " reset $( (echo 0 >/proc/sys/kernel/kexec_load_disabled) 2>/dev/null; cat /proc/sys/kernel/kexec_load_disabled 2>&1)"
            " loaded $(cat /sys/kernel/kexec_loaded 2>&1)"
            " bpf $(cat /proc/sys/kernel/unprivileged_bpf_disabled 2>&1)"
            " bpfreset $( (echo 0 >/proc/sys/kernel/unprivileged_bpf_disabled) 2>/dev/null;"
            " cat /proc/sys/kernel/unprivileged_bpf_disabled 2>&1)\"\n"
            "\techo \"HOSTCHECK-UMH $1 modprobe $(cat /proc/sys/kernel/modprobe 2>&1)"
            " poweroff $(cat /proc/sys/kernel/poweroff_cmd 2>&1) core $(cat /proc/sys/kernel/core_pattern 2>&1)"
            " hotplug $(ls -d /proc/sys/kernel/hotplug /sys/kernel/uevent_helper 2>/dev/null | wc -l)"
            " sbin $(readlink /sbin) mods $(for m in drbd nfsd ocfs2_stackglue uvesafb binfmt_misc; do"
            " /usr/sbin/modprobe -q $m 2>/dev/null; [ -e /sys/module/$m ] && printf L || printf -; done)"
            " dry $(/usr/sbin/modprobe -n -v binfmt_misc 2>&1 | grep -c '^install /bin/false')"
            " cgv1 $(grep -c 'cgroup_no_v1=all,named' /proc/cmdline) $(mkdir -p /run/agentos-cgv1 &&"
            " mount -t cgroup -o none,name=agentos cgroup /run/agentos-cgv1 2>/dev/null &&"
            " { umount /run/agentos-cgv1; echo mounted; } || echo refused)\"; }\n"
            "say before\n"
            "kx before\n"
            "for t in emergency rescue; do\n"
            "\ttimeout 300 systemctl isolate \"$t.target\"; r=$?; say \"$t rc=$r\"\n"
            "\ttimeout 300 systemctl default; r=$?; say \"default rc=$r\"; settle\n"
            "done\n"
            "timeout 300 systemctl soft-reboot; r=$?; say \"soft-reboot rc=$r\"\n"
            "timeout 300 systemctl isolate soft-reboot.target; r=$?; say \"soft-isolate rc=$r\"\n"
            "timeout 300 systemctl kexec; r=$?; say \"kexec rc=$r\"\n"
            "timeout 300 systemctl isolate kexec.target; r=$?; say \"kexec-isolate rc=$r\"\n"
            "kx after\n"
            "echo HOSTCHECK-ISOLATE done\n"
            "exec systemctl --no-block poweroff\n")
        (d / "probe.service").write_text(
            "[Unit]\nDescription=hostcheck isolate probe (QEMU host check only)\nDefaultDependencies=no\n"
            "After=agentos-keeper-pageca.service multi-user.target boot-complete.target systemd-bless-boot.service\n"
            "Conflicts=shutdown.target\nBefore=shutdown.target\nIgnoreOnIsolate=yes\n"
            "[Service]\nType=exec\nImportCredential=hostcheck.isolate\n"
            "StandardOutput=journal+console\nStandardError=journal+console\n"
            "ExecStart=/bin/sh -c 'exec /bin/sh \"$$CREDENTIALS_DIRECTORY/hostcheck.isolate\"'\n")
        (d / "responder.conf").write_text("[Unit]\nWants=hostcheck-isolate.service\n")
        phases = d / "phases.json"
        phases.write_text(json.dumps({"isolate": [[OS_START, "os"], ["HOSTCHECK-ISOLATE counted", None],
                                                  [OS_START, "os"], ["HOSTCHECK-ISOLATE done", None]],
                                      "after": [[OS_START, "os"], ["HOSTCHECK-READY", "serial:poweroff\n"]]}))
        argv = self.argv("isolate", "isolate,after", phases) + [
            "--credential", f"hostcheck.isolate={d / 'isolate.sh'}",
            "--credential", f"systemd.extra-unit.hostcheck-isolate.service={d / 'probe.service'}",
            "--credential", f"systemd.unit-dropin.{RESPONDER}={d / 'responder.conf'}"]
        rc = hostcheck.main(argv)
        console = (self.dir / "isolate" / "console-isolate.log").read_bytes()
        seen = re.findall(rb"[^\r\n]*(?:HOSTCHECK|agentos-fallback|emergency|rescue|Reached target|sulogin)[^\r\n]*", console)
        print(*[ln.decode(errors="replace")[:240] for ln in seen[-60:]], sep="\n", file=sys.stderr)
        steps = re.findall(rb"HOSTCHECK-ISOLATE (.*?) mor (\S+) cert (\S+) pair (\S+) (.*?) *\r?\n", console)
        self.assertEqual([x[0] for x in steps[:5]], [b"before", b"emergency rc=0", b"default rc=0",
                                                     b"rescue rc=0", b"default rc=0"], steps)
        # MOR-soft-reboot (#6182): the image has no systemd-soft-reboot.service, so an orderly soft reboot and an
        # isolate of soft-reboot.target fail before any unit stops; the box stays in this userspace, so the probe
        # prints both steps, and MOR and every unit below are as before.
        self.assertEqual([x[0].split(b" rc=")[0] for x in steps[5:]], [b"soft-reboot", b"soft-isolate", b"kexec",
                                                                  b"kexec-isolate"], steps)
        self.assertNotIn(b"rc=0", b" ".join(x[0] for x in steps[5:]), steps)
        # MOR-kexec-class-fu (#6345): the sysctl held from before the isolates to after the kexec steps, root could not
        # set it back, and no kernel was ever loaded.
        kx = re.findall(rb"HOSTCHECK-KEXEC ([^\r\n]*?) *\r?\n", console)
        # IMG-core-bpf-refuse (#6826): unprivileged bpf() is refused throughout, and root could not allow it again.
        self.assertEqual(kx, [b"before disabled 1 reset 1 loaded 0 bpf 1 bpfreset 1",
                              b"after disabled 1 reset 1 loaded 0 bpf 1 bpfreset 1"])
        # IMG-usermode-helper-pins (#6897): each helper target held from before the isolates to after the kexec
        # steps, and no blocked module loaded.
        umh = re.findall(rb"HOSTCHECK-UMH ([^\r\n]*?) *\r?\n", console)
        self.assertEqual(umh, [b"%s modprobe /usr/sbin/modprobe poweroff /usr/sbin/poweroff core |/usr/bin/false"
                               b" hotplug 0 sbin usr/sbin mods ----- dry 1 cgv1 1 refused" % w for w in (b"before", b"after")])
        # MOR is set before the isolates and stays set through every step: the clear's unit is never stopped.
        self.assertNotEqual(steps[0][1], b"0", steps)
        self.assertEqual({x[1] for x in steps}, {steps[0][1]}, steps)
        self.assertEqual([x[4].split()[:2] for x in steps], [[b"agentos-mor.service", b"active"]] * 9, steps)
        # Neither isolate stops the staging or the wipe (#6178), so the authority staged before them, its
        # certificate and its sealed pair, is the one after each step.
        self.assertEqual([x[4].split()[2:] for x in steps], [[b"agentos-keeper-pageca.service", b"active",
                                                             b"agentos-keeper-wipe.service", b"active"]] * 9, steps)
        self.assertRegex(steps[0][2], rb"^[0-9a-f]{64}$")
        self.assertEqual({x[2] for x in steps}, {steps[0][2]}, steps)
        self.assertEqual([x[3] for x in steps[1:]], [b"same"] * 8, steps)
        after = (self.dir / "isolate" / "console-after.log").read_bytes()
        last = re.findall(rb"HOSTCHECK-DIAG start journal -1: (agentos-mor: [^\r\n]*)", after)
        self.assertEqual(last[-1:], [b"agentos-mor: mor=cleared"], last)
        report = self.report("isolate")
        self.assertEqual(rc, 0, [dict(x, snapshot=None) for x in report["phases"]])
        self.assertFalse([x for x in report["phases"] if "mor" in [d["change_id"] for d in x["disclosed"]]])

if __name__ == "__main__":
    unittest.main()
