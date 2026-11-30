// Command lockdownprobe is the CI probe for the core box's kernel lockdown
// (image/ci_boot.sh, IMG-core-lockdown-integrity, #6919). ci_boot.sh boots the
// image's own kernel and initrds twice in QEMU with this binary as rdinit=,
// once with the command line's lockdown=integrity and once without it, and no
// Secure Boot either time, so only the parameter differs. As PID 1, before any
// sysctl.d file could apply, it tries each thing integrity mode refuses and
// prints one line per try:
//
//   - a module loaded without its signature: the image's own Debian-signed
//     dummy.ko.xz through finit_module(2) with MODULE_INIT_IGNORE_VERMAGIC,
//     which makes the kernel skip the signature, so it loads as an unsigned
//     module would;
//   - the same module with its signature (the control: signed modules load);
//   - /dev/mem opened for writing;
//   - hibernation (/sys/power/disk reads [disabled] when the kernel refuses it);
//   - kexec_load(2), whose segments are never signed;
//   - kexec_file_load(2) of the image's kernel with its PE signature cut off.
//
// Then it prints the kernel's own "Lockdown:" lines (from /dev/kmsg; the console
// carries only its own lines, so no kernel message cuts one) and powers the
// machine off. A try that is refused prints
// "refused (EPERM)"; one the kernel allowed prints "allowed", and the probe
// undoes it (unloads the module or the kexec image).
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tag = "agentos-lockdownprobe: "
	// The image's kernel, as ci_boot.sh puts it in the probe's archive.
	kernelPath = "/lockdown-linux"
	// A module the core never loads, from the image's kernel-modules initrd.
	module     = "dummy"
	modulePath = "/usr/lib/modules/%s/kernel/drivers/net/dummy.ko.xz"
	// include/uapi/linux/module.h
	initIgnoreVermagic = 2
	initCompressedFile = 4
	// A one-page segment in low physical memory for kexec_load(2).
	segmentAddr = 0x1000000
	pageSize    = 4096
)

var out io.Writer = os.Stdout

func say(format string, a ...any) {
	fmt.Fprintf(out, tag+format+"\n", a...)
}

// result names what the kernel did with one try.
func result(err error) string {
	switch {
	case err == nil:
		return "allowed"
	case errors.Is(err, unix.EPERM):
		return "refused (EPERM)"
	default:
		return fmt.Sprintf("FAIL error (%v)", err)
	}
}

func main() {
	setup()
	say("start")
	b, err := os.ReadFile("/sys/kernel/security/lockdown")
	if err != nil {
		say("FAIL lockdown unreadable (%v)", err)
	} else {
		say("mode %s", strings.TrimSpace(string(b)))
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		say("FAIL uname (%v)", err)
	}
	modules(unix.ByteSliceToString(u.Release[:]))
	devmem()
	hibernation()
	kexecLoad()
	kexecFileLoad()
	kernelSaid()
	say("done")
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}

// setup mounts what the tries read and sends output to the console.
func setup() {
	for _, m := range []struct{ src, dir, fs string }{
		{"proc", "/proc", "proc"}, {"sysfs", "/sys", "sysfs"},
		{"securityfs", "/sys/kernel/security", "securityfs"}, {"devtmpfs", "/dev", "devtmpfs"},
	} {
		_ = os.MkdirAll(m.dir, 0o755)
		if err := unix.Mount(m.src, m.dir, m.fs, 0, ""); err != nil && !errors.Is(err, unix.EBUSY) {
			fmt.Fprintf(os.Stderr, "%smount %s: %v\n", tag, m.dir, err)
		}
	}
	if c, err := os.OpenFile("/dev/console", os.O_WRONLY, 0); err == nil {
		out = c
	}
	// syslog(2) SYSLOG_ACTION_CONSOLE_LEVEL 1: the kernel prints only emergencies on
	// the console, so its notices never land inside one of the probe's lines.
	if _, _, e := unix.Syscall(unix.SYS_SYSLOG, 8, 0, 1); e != 0 {
		say("FAIL console log level: %v", e)
	}
}

// kernelSaid prints each "Lockdown:" record in the kernel's log, without its
// prefix (the kernel names the refused reason).
func kernelSaid() {
	// Raw syscalls: an *os.File would wait in Go's poller on EAGAIN, at the log's end.
	fd, err := unix.Open("/dev/kmsg", unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		say("FAIL kernel log: %v", err)
		return
	}
	defer unix.Close(fd)
	buf := make([]byte, 8192)
	for {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EPIPE) {
			continue // records overwritten since the last read; the next read resumes
		}
		if err != nil || n <= 0 {
			if err != nil && !errors.Is(err, unix.EAGAIN) {
				say("FAIL kernel log: %v", err)
			}
			return
		}
		rec := string(buf[:n])
		if i := strings.IndexByte(rec, ';'); i >= 0 {
			rec = rec[i+1:]
		}
		rec, _, _ = strings.Cut(rec, "\n")
		if i := strings.Index(rec, "Lockdown: "); i >= 0 {
			say("kernel: %s", rec[i:])
		}
	}
}

func modules(release string) {
	path := fmt.Sprintf(modulePath, release)
	for _, try := range []struct {
		name  string
		flags int
	}{
		{"unsigned module", initCompressedFile | initIgnoreVermagic},
		{"signed module", initCompressedFile},
	} {
		f, err := os.Open(path)
		if err != nil {
			say("FAIL %s: %v", try.name, err)
			continue
		}
		err = unix.FinitModule(int(f.Fd()), "", try.flags)
		f.Close()
		say("%s %s", try.name, result(err))
		if err == nil {
			if err := unix.DeleteModule(module, unix.O_NONBLOCK); err != nil {
				say("FAIL %s unload: %v", try.name, err)
			}
		}
	}
}

func devmem() {
	f, err := os.OpenFile("/dev/mem", os.O_RDWR, 0)
	if err == nil {
		f.Close()
	}
	say("/dev/mem write %s", result(err))
}

// hibernation reads the kernel's own answer: /sys/power/disk prints [disabled]
// exactly when hibernation_available() is false, which hibernate() checks
// before anything else. Writing "disk" here could suspend the probe's machine.
func hibernation() {
	b, err := os.ReadFile("/sys/power/disk")
	switch {
	case err != nil:
		say("FAIL hibernation unreadable (%v)", err)
	case strings.TrimSpace(string(b)) == "[disabled]":
		say("hibernation refused ([disabled])")
	default:
		say("hibernation allowed (%s)", strings.TrimSpace(string(b)))
	}
}

// kexecSegment is struct kexec_segment (include/uapi/linux/kexec.h).
type kexecSegment struct {
	buf   uintptr
	bufsz uintptr
	mem   uintptr
	memsz uintptr
}

func kexecLoad() {
	page := make([]byte, pageSize)
	seg := kexecSegment{uintptr(unsafe.Pointer(&page[0])), pageSize, segmentAddr, pageSize}
	_, _, e := unix.Syscall6(unix.SYS_KEXEC_LOAD, segmentAddr, 1, uintptr(unsafe.Pointer(&seg)), 0, 0, 0)
	var err error
	if e != 0 {
		err = e
	}
	say("unsigned kexec_load %s", result(err))
	if err == nil {
		if _, _, e := unix.Syscall6(unix.SYS_KEXEC_LOAD, 0, 0, 0, 0, 0, 0); e != 0 {
			say("FAIL kexec_load unload: %v", e)
		}
	}
}

func kexecFileLoad() {
	img, err := os.ReadFile(kernelPath)
	if err != nil {
		say("FAIL unsigned kexec_file_load: %v", err)
		return
	}
	unsigned, err := stripPESignature(img)
	if err != nil {
		say("FAIL unsigned kexec_file_load: %v", err)
		return
	}
	const p = "/lockdown-linux-unsigned"
	if err := os.WriteFile(p, unsigned, 0o600); err != nil {
		say("FAIL unsigned kexec_file_load: %v", err)
		return
	}
	f, err := os.Open(p)
	if err != nil {
		say("FAIL unsigned kexec_file_load: %v", err)
		return
	}
	defer f.Close()
	err = unix.KexecFileLoad(int(f.Fd()), -1, "", unix.KEXEC_FILE_NO_INITRAMFS)
	say("unsigned kexec_file_load %s (signature of %d bytes cut)", result(err), len(img)-len(unsigned))
	if err == nil {
		if err := unix.KexecFileLoad(-1, -1, "", unix.KEXEC_FILE_UNLOAD); err != nil {
			say("FAIL kexec_file_load unload: %v", err)
		}
	}
}

// stripPESignature returns IMG, a PE32+ image, without its Authenticode
// signature: the security data directory is zeroed and the certificate table
// it named, which signing tools append at the end, is cut off.
func stripPESignature(img []byte) ([]byte, error) {
	if len(img) < 0x40 || !bytes.Equal(img[:2], []byte("MZ")) {
		return nil, errors.New("not a PE image")
	}
	pe := int(binary.LittleEndian.Uint32(img[0x3c:]))
	opt := pe + 24
	if pe < 0 || opt+2 > len(img) || !bytes.Equal(img[pe:pe+4], []byte("PE\x00\x00")) {
		return nil, errors.New("no PE header")
	}
	if binary.LittleEndian.Uint16(img[opt:]) != 0x20b {
		return nil, errors.New("not PE32+")
	}
	dir := opt + 112 + 4*8 // IMAGE_DIRECTORY_ENTRY_SECURITY
	if dir+8 > len(img) {
		return nil, errors.New("no security directory")
	}
	off := int(binary.LittleEndian.Uint32(img[dir:]))
	size := int(binary.LittleEndian.Uint32(img[dir+4:]))
	if size == 0 || off <= dir+8 || off+size != len(img) {
		return nil, fmt.Errorf("no certificate table at the end (offset %d, size %d)", off, size)
	}
	unsigned := append([]byte(nil), img[:off]...)
	binary.LittleEndian.PutUint64(unsigned[dir:], 0)
	return unsigned, nil
}
