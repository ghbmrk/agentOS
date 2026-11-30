// Package swtpm runs a software TPM (swtpm) for tests: no real hardware in
// CI (P2-4b). Each TPM keeps its state in its own directory, so Reboot is a
// power cycle that keeps the TPM's seeds and resets its PCRs, as a PC
// restart does.
package swtpm

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ghbmrk/agentos/broker/childproc"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
)

// TPM is one running swtpm.
type TPM struct {
	t   testing.TB
	dir string
	cmd *childproc.Cmd
	tpm transport.TPMCloser
	log []byte // the events LogEvent extended since the last power cycle
}

// Start runs a fresh TPM for the test. Without swtpm installed the test is
// skipped, unless AGENTOS_REQUIRE_SWTPM is set (CI), where it fails.
func Start(t testing.TB) *TPM {
	t.Helper()
	if _, err := childproc.LookPath("swtpm"); err != nil {
		if os.Getenv("AGENTOS_REQUIRE_SWTPM") != "" {
			t.Fatal("swtpm is required (AGENTOS_REQUIRE_SWTPM) but not installed")
		}
		t.Skip("swtpm not installed")
	}
	// Socket paths must stay short (108 bytes), so not t.TempDir.
	dir, err := os.MkdirTemp("", "swtpm")
	if err != nil {
		t.Fatal(err)
	}
	s := &TPM{t: t, dir: dir}
	t.Cleanup(func() {
		s.stop()
		if t.Failed() {
			if b, err := os.ReadFile(filepath.Join(dir, "log")); err == nil {
				t.Logf("swtpm log:\n%s", b)
			}
		}
		os.RemoveAll(dir)
	})
	s.start()
	return s
}

func (s *TPM) sock() string { return filepath.Join(s.dir, "sock") }

func (s *TPM) start() {
	s.t.Helper()
	os.Remove(s.sock())
	logf, err := os.OpenFile(filepath.Join(s.dir, "log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.t.Fatal(err)
	}
	defer logf.Close()
	s.cmd = command("swtpm", childproc.Options{Stdout: logf, Stderr: logf}, "socket", "--tpm2",
		"--tpmstate", "dir="+s.dir,
		"--server", "type=unixio,path="+s.sock(),
		"--flags", "not-need-init,startup-clear")
	if err := s.cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	// The socket file appears before swtpm listens on it, so wait until a
	// connection is accepted, not merely until the file exists.
	for i := 0; ; i++ {
		if c, err := net.Dial("unix", s.sock()); err == nil {
			c.Close()
			break
		}
		if i == 500 {
			s.t.Fatal("swtpm did not accept connections on its socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
	tpm, err := linuxudstpm.Open(s.sock())
	if err != nil {
		s.t.Fatal(err)
	}
	s.tpm = tpm
}

func (s *TPM) stop() {
	if s.tpm != nil {
		s.tpm.Close()
		s.tpm = nil
	}
	if s.cmd != nil && s.cmd.Pid() > 0 {
		s.cmd.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { s.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			s.cmd.Kill()
			<-done
		}
		s.cmd = nil
	}
}

// Open returns a new connection to the running TPM, as a process opening
// /dev/tpmrm0 would.
func (s *TPM) Open() (transport.TPMCloser, error) { return linuxudstpm.Open(s.sock()) }

// Socket is the running TPM's socket, for a process the test starts.
func (s *TPM) Socket() string { return s.sock() }

// TPM is the transport to the running TPM.
func (s *TPM) TPM() transport.TPM { return s.tpm }

// Reboot power-cycles the TPM: seeds and NV stay, PCRs reset.
func (s *TPM) Reboot() {
	s.t.Helper()
	s.stop()
	s.log = nil
	s.start()
}

// LogEvent extends pcr with the SHA-256 digest of measured and records the
// event, with data as its event data, in EventLog: what firmware's
// HashLogExtendEvent does.
func (s *TPM) LogEvent(pcr, typ uint32, measured, data []byte) {
	s.t.Helper()
	d := sha256.Sum256(measured)
	s.extend(uint(pcr), d[:])
	s.log = event(s.log, pcr, typ, d[:], data)
}

// event appends one crypto-agile event, with its SHA-256 digest d, to log.
func event(log []byte, pcr, typ uint32, d, data []byte) []byte {
	e := binary.LittleEndian.AppendUint32(nil, pcr)
	e = binary.LittleEndian.AppendUint32(e, typ)
	e = binary.LittleEndian.AppendUint32(e, 1)
	e = binary.LittleEndian.AppendUint16(e, 0x000b)
	e = append(e, d...)
	e = binary.LittleEndian.AppendUint32(e, uint32(len(data)))
	return append(log, append(e, data...)...)
}

// EventLog is this power cycle's TCG2 event log in the crypto-agile format:
// the Spec ID event (SHA-1 and SHA-256 banks), then each LogEvent.
func (s *TPM) EventLog() []byte { return withSpecID(s.log) }

func withSpecID(events []byte) []byte {
	spec := append([]byte("Spec ID Event03\x00"), make([]byte, 8)...)
	spec = binary.LittleEndian.AppendUint32(spec, 2)
	spec = append(spec, 0x04, 0, 20, 0, 0x0b, 0, 32, 0, 0)
	h := binary.LittleEndian.AppendUint32(make([]byte, 4), 0x3)
	h = append(h, make([]byte, 20)...)
	h = binary.LittleEndian.AppendUint32(h, uint32(len(spec)))
	return append(append(h, spec...), events...)
}

// UTF16 is s as systemd-boot passes load options: UTF-16LE with a NUL.
func UTF16(s string) []byte {
	var b []byte
	for _, u := range append(utf16.Encode([]rune(s)), 0) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// Tagged is a TCG_PCClientTaggedEvent, as the Linux EFI stub logs.
func Tagged(id uint32, data string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, id)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)+1))
	return append(append(b, data...), 0)
}

// Variable is a UEFI_VARIABLE_DATA of EFI_GLOBAL_VARIABLE name, as the
// firmware logs a Secure Boot variable into PCR 7.
func Variable(name string, data []byte) []byte {
	b := []byte{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
	n := utf16.Encode([]rune(name))
	b = binary.LittleEndian.AppendUint64(b, uint64(len(n)))
	b = binary.LittleEndian.AppendUint64(b, uint64(len(data)))
	for _, u := range n {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return append(b, data...)
}

// MeasureBoot measures and logs a Type #1 boot as the box's stack does:
// shim and systemd-boot measure the loader and kernel into PCR 4 and the
// firmware the Secure Boot state, on, into 7; the kernel's EFI stub measures its
// load options and then the initrd into 9; systemd-boot measures the
// command line it passes into 12.
func (s *TPM) MeasureBoot(cmdline, initrd string) {
	s.t.Helper()
	bootEvents(cmdline, initrd, 1, s.LogEvent)
}

// BootLog is the event log of MeasureBoot's boot with Secure Boot sb (1 on,
// 0 off), made without a TPM.
func BootLog(cmdline, initrd string, sb byte) []byte {
	var log []byte
	bootEvents(cmdline, initrd, sb, func(pcr, typ uint32, measured, data []byte) {
		d := sha256.Sum256(measured)
		log = event(log, pcr, typ, d[:], data)
	})
	return withSpecID(log)
}

func bootEvents(cmdline, initrd string, sb byte, add func(pcr, typ uint32, measured, data []byte)) {
	opts := UTF16(cmdline)
	add(4, 0x80000003, []byte("systemd-boot and vmlinuz"), nil)
	v := Variable("SecureBoot", []byte{sb})
	add(7, 0x80000001, v, v)
	add(12, 0xd, opts, opts)
	add(9, 0x6, opts, Tagged(0x8f3b22ed, "LOADED_IMAGE::LoadOptions"))
	add(9, 0x6, []byte(initrd), Tagged(0x8f3b22ec, "Linux initrd"))
}

// PredictBoot is what BootPCRs read (index order) after MeasureBoot.
func PredictBoot(cmdline, initrd string) [][]byte {
	opts := string(UTF16(cmdline))
	return [][]byte{Predict("systemd-boot and vmlinuz"), Predict(string(Variable("SecureBoot", []byte{1}))), Predict(opts, initrd), Predict(opts)}
}

// Measure extends pcr (SHA-256 bank) with the digest of data, as a boot
// stage measuring the next one.
func (s *TPM) Measure(pcr uint, data string) {
	s.t.Helper()
	d := sha256.Sum256([]byte(data))
	s.extend(pcr, d[:])
}

func (s *TPM) extend(pcr uint, d []byte) {
	s.t.Helper()
	_, err := tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Auth: tpm2.PasswordAuth(nil)},
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256,
			Digest:  d,
		}}},
	}.Execute(s.tpm)
	if err != nil {
		s.t.Fatalf("extend PCR %d: %v", pcr, err)
	}
}

// Predict computes in software the value pcr will read after a boot that
// measures each of data in turn from reset: what an updater computes for
// a release before rebooting into it.
func Predict(data ...string) []byte {
	v := make([]byte, sha256.Size)
	for _, d := range data {
		m := sha256.Sum256([]byte(d))
		h := sha256.New()
		h.Write(v)
		h.Write(m[:])
		v = h.Sum(nil)
	}
	return v
}

// ThiefLockReset sends TPM2_DictionaryAttackLockReset with an empty
// lockout password, as someone holding the PC would to reset the PIN
// guess counter. It returns the TPM's answer.
func (s *TPM) ThiefLockReset() error {
	cmd := []byte{
		0x80, 0x02, 0, 0, 0, 27, 0, 0, 0x01, 0x39, // sessions, size, DictionaryAttackLockReset
		0x40, 0, 0, 0x0a, // TPM_RH_LOCKOUT
		0, 0, 0, 9, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0, // password session, empty
	}
	rsp, err := s.tpm.Send(cmd)
	if err != nil {
		return err
	}
	if rc := binary.BigEndian.Uint32(rsp[6:10]); rc != 0 {
		return tpm2.TPMRC(rc)
	}
	return nil
}

func (s *TPM) String() string { return fmt.Sprintf("swtpm(%s)", s.dir) }

// toolPath is all of swtpm's environment (P3-4b-3r-env-r8b).
const toolPath = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"

func command(name string, o childproc.Options, args ...string) *childproc.Cmd {
	return childproc.Command(context.Background(), childproc.NewEnv(toolPath), o, name, args...)
}
