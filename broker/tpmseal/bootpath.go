package tpmseal

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/google/go-tpm/tpm2/transport"
)

// Boot inputs (#6908, HW-5a, image ASSUMPTIONS I1): Secure Boot covers
// neither the ESP entry's command line nor its initrd, so the seal must.
// An approved boot path selects every PCR a boot input reaches (BootPCRs),
// and the box approves the boot it runs only once the event log shows
// Secure Boot on and the image's own command line: an edited one never
// unseals, and no approval takes it in.

// BootPCRs are the PCRs the boot inputs are measured into: 4 the boot
// loader and kernel binaries (firmware and shim), 7 the Secure Boot state,
// 9 the initrd and the kernel's own measure of its command line (Linux EFI
// stub), 12 the command line systemd-boot passes (tpm_log_load_options).
// Every boot path SignBoot approves selects all four.
var BootPCRs = []uint{4, 7, 9, 12}

const (
	secureBootPCR  = 7
	initrdPCR      = 9
	cmdlinePCR     = 12
	evNoAction     = 0x3
	evEventTag     = 0x6
	evIPL          = 0xd
	tagInitrd      = 0x8f3b22ec
	tagLoadOptions = 0x8f3b22ed
	algSHA256      = 0x000b
)

// ErrBootPath: the running boot's measured inputs are not the image's, or
// the event log does not account for the PCRs that measured them.
var ErrBootPath = errors.New("tpmseal: this boot's measured inputs are not the image's")

// ErrSecureBootOff is the ErrBootPath of a boot with Secure Boot off: the
// one an owner can fix in the firmware's settings.
var ErrSecureBootOff = fmt.Errorf("%w: Secure Boot was not on", ErrBootPath)

// Boot is what SignBoot checks the running boot against.
type Boot struct {
	Log     []byte // the firmware's TCG2 event log, crypto-agile format
	Cmdline string // the image's command line, from the verified /usr
}

// The box's boot inputs: the image's command line, which mkosi.postinst
// writes from mkosi.conf onto the verified /usr, and the kernel's copy of
// the firmware's event log.
const (
	BootCmdlineFile = "/usr/lib/agentos/boot-cmdline"
	EventLogFile    = "/sys/kernel/security/tpm0/binary_bios_measurements"
)

// ReadBoot reads a Boot from the command line and event log files. Both
// are the kernel's or the verified /usr's, which no unit on the box writes.
func ReadBoot(cmdline, eventLog string) (Boot, error) {
	c, err := os.ReadFile(cmdline)
	if err != nil {
		return Boot{}, err
	}
	l, err := os.ReadFile(eventLog)
	if err != nil {
		return Boot{}, err
	}
	return Boot{Cmdline: string(c), Log: l}, nil
}

// event is one event-log entry with its SHA-256 digest.
type event struct {
	pcr, typ uint32
	digest   []byte
	data     []byte
}

// parseLog reads a crypto-agile event log: a Spec ID event in the SHA-1
// format, naming each bank's digest size, then events carrying one digest
// per bank. It keeps the SHA-256 digest of each event.
func parseLog(b []byte) ([]event, error) {
	r := reader{b: b}
	// TCG_PCR_EVENT: pcr, type, a SHA-1 digest, the Spec ID event.
	r.u32()
	typ := r.u32()
	r.take(20)
	spec := reader{b: r.take(int(r.u32()))}
	if r.err != nil {
		return nil, r.err
	}
	if typ != evNoAction || !bytes.Equal(spec.take(16), []byte("Spec ID Event03\x00")) {
		return nil, errors.New("tpmseal: the event log is not in the crypto-agile format")
	}
	spec.take(8) // platform class, spec version, errata, uintn size
	sizes := map[uint16]int{}
	for n := spec.u32(); n > 0 && spec.err == nil; n-- {
		alg := spec.u16()
		sizes[alg] = int(spec.u16())
	}
	if spec.err != nil || sizes[algSHA256] != sha256.Size {
		return nil, errors.New("tpmseal: the event log has no SHA-256 bank")
	}
	var out []event
	for r.err == nil && len(r.b) > 0 {
		e := event{pcr: r.u32(), typ: r.u32()}
		for n := r.u32(); n > 0 && r.err == nil; n-- {
			alg := r.u16()
			size, ok := sizes[alg]
			if !ok {
				r.err = fmt.Errorf("tpmseal: the event log names an unknown hash %#x", alg)
			}
			if d := r.take(size); alg == algSHA256 {
				e.digest = d
			}
		}
		e.data = r.take(int(r.u32()))
		if r.err == nil && e.digest == nil {
			r.err = errors.New("tpmseal: an event has no SHA-256 digest")
		}
		out = append(out, e)
	}
	return out, r.err
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil || n < 0 || n > len(r.b) {
		if r.err == nil {
			r.err = errors.New("tpmseal: the event log is cut short")
		}
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u16() uint16 {
	if v := r.take(2); v != nil {
		return binary.LittleEndian.Uint16(v)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if v := r.take(4); v != nil {
		return binary.LittleEndian.Uint32(v)
	}
	return 0
}

// replay is the value pcr reads after the log's events for it.
func replay(evs []event, pcr uint32) []byte {
	v := make([]byte, sha256.Size)
	for _, e := range evs {
		if e.pcr == pcr && e.typ != evNoAction {
			h := sha256.Sum256(append(v, e.digest...))
			v = h[:]
		}
	}
	return v
}

var (
	usrhashWord = regexp.MustCompile(`^usrhash=[0-9a-f]{64}$`)
	initrdWord  = regexp.MustCompile(`^initrd=[A-Za-z0-9_.+\\/-]+$`)
)

// secureBootVar is the UEFI_VARIABLE_DATA the firmware measures into PCR 7
// for the SecureBoot variable, less its one byte of value (1 on, 0 off):
// EFI_GLOBAL_VARIABLE's GUID, the name's length (10 characters) and the
// value's (1), and the name in UTF-16LE.
var secureBootVar = []byte{
	0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
	10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
	'S', 0, 'e', 0, 'c', 0, 'u', 0, 'r', 0, 'e', 0, 'B', 0, 'o', 0, 'o', 0, 't', 0,
}

// secureBootOn reports whether PCR 7 measured the SecureBoot variable as
// 1, once, and never as 0: the firmware then checked every binary PCR 4
// measured (shim, systemd-boot, the kernel) against db and dbx. It goes by
// digests alone, which the replay ties to the PCR: with Secure Boot off,
// any kernel could have run and written any log, but not taken the
// firmware's "off" out of PCR 7.
func secureBootOn(evs []event) bool {
	on := sha256.Sum256(append(slices.Clip(secureBootVar), 1))
	off := sha256.Sum256(append(slices.Clip(secureBootVar), 0))
	n := 0
	for _, e := range evs {
		if e.pcr != secureBootPCR || e.typ == evNoAction {
			continue
		}
		if bytes.Equal(e.digest, off[:]) {
			return false
		}
		if bytes.Equal(e.digest, on[:]) {
			n++
		}
	}
	return n == 1
}

// checkBoot finds in evs, which must account for values (PCRs 7, 9 and
// 12; nil reads the log alone), Secure Boot on, exactly the image's
// command line and one initrd measured, and nothing else in PCRs 9 and 12.
func checkBoot(evs []event, values map[uint32][]byte, want string) error {
	for _, p := range []uint32{secureBootPCR, initrdPCR, cmdlinePCR} {
		if values != nil && !bytes.Equal(replay(evs, p), values[p]) {
			return fmt.Errorf("%w: the event log does not account for PCR %d", ErrBootPath, p)
		}
	}
	if !secureBootOn(evs) {
		return ErrSecureBootOff
	}
	var line []byte
	var kernel [][]byte // the kernel's digests of the load options it was passed
	initrds := 0
	for _, e := range evs {
		switch {
		case e.typ == evNoAction || (e.pcr != initrdPCR && e.pcr != cmdlinePCR):
		case e.pcr == cmdlinePCR && e.typ == evIPL && line == nil:
			// systemd-boot logs the load options it hashed as the event.
			line = e.data
			if h := sha256.Sum256(line); !bytes.Equal(h[:], e.digest) {
				return fmt.Errorf("%w: the logged command line is not what PCR 12 measured", ErrBootPath)
			}
		case e.pcr == initrdPCR && e.typ == evEventTag && tag(e.data) == tagInitrd:
			initrds++
		case e.pcr == initrdPCR && e.typ == evEventTag && tag(e.data) == tagLoadOptions:
			kernel = append(kernel, e.digest)
		default:
			return fmt.Errorf("%w: PCR %d measured an input the image does not name (event type %#x)", ErrBootPath, e.pcr, e.typ)
		}
	}
	if line == nil || initrds != 1 || len(kernel) != 1 {
		return fmt.Errorf("%w: want one command line, one initrd and the kernel's measure of its command line, got %d initrds and %d", ErrBootPath, initrds, len(kernel))
	}
	if h := sha256.Sum256(line); !bytes.Equal(h[:], kernel[0]) {
		return fmt.Errorf("%w: the kernel was passed another command line than PCR 12 measured", ErrBootPath)
	}
	got, err := cmdline(line)
	if err != nil {
		return err
	}
	return cmdlineWords(got, want)
}

// tag is a TCG_PCClientTaggedEvent's ID.
func tag(data []byte) uint32 {
	if len(data) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint32(data)
}

// cmdline decodes systemd-boot's load options: NUL-terminated UTF-16LE,
// printable ASCII only, with no quote, so the kernel and systemd split it
// on spaces exactly as strings.Fields does.
func cmdline(b []byte) (string, error) {
	if len(b) < 2 || len(b)%2 != 0 {
		return "", fmt.Errorf("%w: the command line is not UTF-16", ErrBootPath)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	if u[len(u)-1] != 0 {
		return "", fmt.Errorf("%w: the command line is not NUL-terminated", ErrBootPath)
	}
	s := string(utf16.Decode(u[:len(u)-1]))
	for _, c := range s {
		if c < ' ' || c > '~' || c == '"' {
			return "", fmt.Errorf("%w: the command line holds %q", ErrBootPath, c)
		}
	}
	return s, nil
}

// cmdlineWords requires got to be want's words in want's order, with one
// usrhash= and one initrd= word anywhere among them.
func cmdlineWords(got, want string) error {
	w := strings.Fields(want)
	if len(w) == 0 {
		return fmt.Errorf("%w: the image names no command line", ErrBootPath)
	}
	var rest []string
	usr, initrd := 0, 0
	for _, g := range strings.Fields(got) {
		switch {
		case usrhashWord.MatchString(g):
			usr++
		case initrdWord.MatchString(g):
			initrd++
		default:
			rest = append(rest, g)
		}
	}
	if usr != 1 || initrd != 1 {
		return fmt.Errorf("%w: want one usrhash= and one initrd=, got %d and %d", ErrBootPath, usr, initrd)
	}
	if !slices.Equal(rest, w) {
		return fmt.Errorf("%w: the command line is not the image's words in order", ErrBootPath)
	}
	return nil
}

// CheckBoot reads b's log alone, as SignBoot does but without the TPM's
// PCRs to replay it against: a check before setup takes the Owner Card's
// factors, which SignBoot repeats in full at enrollment.
func CheckBoot(b Boot) error {
	evs, err := parseLog(b.Log)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBootPath, err)
	}
	return checkBoot(evs, nil, b.Cmdline)
}

// SignBoot approves the boot path this PC is running now. The selection
// must hold BootPCRs, and the event log must show Secure Boot on, the
// image's command line and one initrd measured (ErrBootPath otherwise).
func SignBoot(t transport.TPM, key *ecdsa.PrivateKey, pcrs []uint, b Boot) (Policy, error) {
	pcrs, err := normPCRs(pcrs)
	if err != nil {
		return Policy{}, err
	}
	for _, p := range BootPCRs {
		if !slices.Contains(pcrs, p) {
			return Policy{}, fmt.Errorf("tpmseal: the selection %v leaves out PCR %d, which measures a boot input", pcrs, p)
		}
	}
	vals, err := ReadPCRs(t, pcrs)
	if err != nil {
		return Policy{}, err
	}
	evs, err := parseLog(b.Log)
	if err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrBootPath, err)
	}
	byPCR := map[uint32][]byte{}
	for i, p := range pcrs {
		byPCR[uint32(p)] = vals[i]
	}
	if err := checkBoot(evs, byPCR, b.Cmdline); err != nil {
		return Policy{}, err
	}
	return Sign(key, pcrs, vals)
}
