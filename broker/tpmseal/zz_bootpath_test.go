package tpmseal_test

// REQ: HW-5a, A8

import (
	"bytes"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/tpmseal"
	"github.com/ghbmrk/agentos/broker/tpmseal/swtpm"
)

// The image's command line (IMG-boot-inputs-signed, #6908): every word is
// one the boot must pass. systemd-boot passes it with usrhash= and initrd=
// added.
const (
	imageCmdline = "rw panic=10 rootflags=prjquota,noexec init_on_free=1 cgroup_no_v1=all,named"
	usrhash      = "usrhash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	initrdWord   = `initrd=\agentos\initrd_6.12-amd64`
	bootedLine   = imageCmdline + " " + usrhash + " " + initrdWord
)

// Event types and the Linux EFI stub's tags, as the firmware logs them.
const (
	evNoAction   = 0x3
	evEventTag   = 0x6
	evIPL        = 0xd
	tagInitrd    = 0x8f3b22ec
	tagLoadOpts  = 0x8f3b22ed
	evBootApp    = 0x80000003
	evDriverConf = 0x80000001
)

func imageBoot(s *swtpm.TPM) tpmseal.Boot {
	return tpmseal.Boot{Cmdline: imageCmdline + "\n", Log: s.EventLog()}
}

// bootWith power-cycles into a boot that measured line and initrd as the
// box's stack does.
func bootWith(s *swtpm.TPM, line, initrd string) {
	s.Reboot()
	s.MeasureBoot(line, initrd)
}

func signBoot(t *testing.T, s *swtpm.TPM) (tpmseal.Policy, error) {
	t.Helper()
	return tpmseal.SignBoot(s.TPM(), newKey(t), tpmseal.BootPCRs, imageBoot(s))
}

// refused requires the boot's approval refused with ErrBootPath for the
// reason named by msg.
func refused(t *testing.T, s *swtpm.TPM, why, msg string) {
	t.Helper()
	if _, err := signBoot(t, s); !errors.Is(err, tpmseal.ErrBootPath) || !strings.Contains(err.Error(), msg) {
		t.Fatalf("%s: got %v, want ErrBootPath: %s", why, err, msg)
	}
}

// secureBootOn logs Secure Boot on into PCR 7, as the firmware does.
func secureBootOn(s *swtpm.TPM) {
	sb := swtpm.Variable("SecureBoot", []byte{1})
	s.LogEvent(7, evDriverConf, sb, sb)
}

// The image's own boot is approved, and the approval opens the seal on
// that boot; a boot whose command line drops or adds any word measures
// another PCR 12, so it never unseals, and the box refuses to approve it.
func TestOnlyTheImagesCommandLineIsApproved(t *testing.T) {
	s := swtpm.Start(t)
	key := newKey(t)
	bootWith(s, bootedLine, "initrd-A")
	sec := randKey(t)
	sealed, err := tpmseal.Seal(s.TPM(), sec, &key.PublicKey, "", "Test PC")
	if err != nil {
		t.Fatal(err)
	}
	p, err := tpmseal.SignBoot(s.TPM(), key, []uint{12, 9, 7, 4, 14}[:4], imageBoot(s))
	if err != nil {
		t.Fatalf("the image's boot: %v", err)
	}
	if !bytes.Equal(p.Digest, mustDigest(t, s)) {
		t.Fatal("the approval is not of the PCRs this boot reads")
	}
	if got, err := tpmseal.Unseal(s.TPM(), sealed, []tpmseal.Policy{p}, ""); err != nil || !bytes.Equal(got, sec) {
		t.Fatalf("the approved boot: %v", err)
	}
	words := strings.Fields(imageCmdline)
	for i := range words {
		dropped := strings.Join(append(append([]string{}, words[:i]...), words[i+1:]...), " ")
		bootWith(s, dropped+" "+usrhash+" "+initrdWord, "initrd-A")
		if _, err := tpmseal.Unseal(s.TPM(), sealed, []tpmseal.Policy{p}, ""); !errors.Is(err, tpmseal.ErrNoPolicy) {
			t.Fatalf("without %s: unseal got %v, want ErrNoPolicy", words[i], err)
		}
		refused(t, s, "without "+words[i], "words in order")
	}
	for _, extra := range []string{"init=/bin/sh", "rootflags=prjquota", "sysctl.net.ipv4.ip_forward=1", "rw", "usrhash=01"} {
		bootWith(s, bootedLine+" "+extra, "initrd-A")
		refused(t, s, "with "+extra, "words in order")
	}
	bootWith(s, bootedLine+" "+usrhash, "initrd-A")
	refused(t, s, "with a second usrhash=", "want one usrhash= and an initrd=")
	bootWith(s, bootedLine+" initrd=\\a b", "initrd-A")
	refused(t, s, "with a word after an initrd=", "words in order")
	for _, missing := range []string{imageCmdline + " " + initrdWord, imageCmdline + " " + usrhash} {
		bootWith(s, missing, "initrd-A")
		refused(t, s, "without usrhash= or initrd=: "+missing, "want one usrhash= and an initrd=")
	}
	// The image's entry names two initrds (mkosi's and its kernel-modules
	// one): systemd-boot adds an initrd= word for each and passes the kernel
	// one measured initrd holding both.
	bootWith(s, bootedLine+` initrd=\agentos\kernel-modules-initrd`, "initrd-A")
	if _, err := signBoot(t, s); err != nil {
		t.Fatalf("two initrd= words: %v", err)
	}
	// Spacing is not a word, and usrhash= and initrd= may stand anywhere,
	// but the image's words keep their order.
	bootWith(s, "  "+initrdWord+"  "+usrhash+"  "+imageCmdline+" ", "initrd-A")
	if _, err := signBoot(t, s); err != nil {
		t.Fatalf("the image's words, spaced: %v", err)
	}
	ws := strings.Fields(imageCmdline)
	ws[0], ws[1] = ws[1], ws[0]
	bootWith(s, strings.Join(ws, " ")+" "+usrhash+" "+initrdWord, "initrd-A")
	refused(t, s, "two words swapped", "words in order")
}

func mustDigest(t *testing.T, s *swtpm.TPM) []byte {
	t.Helper()
	p, err := tpmseal.SignCurrent(s.TPM(), newKey(t), tpmseal.BootPCRs)
	if err != nil {
		t.Fatal(err)
	}
	return p.Digest
}

// The selection must hold every PCR a boot input is measured into.
func TestSelectionHoldsEveryBootPCR(t *testing.T) {
	s := swtpm.Start(t)
	bootWith(s, bootedLine, "initrd-A")
	s.Measure(14, "MokList")
	if _, err := tpmseal.SignBoot(s.TPM(), newKey(t), []uint{4, 7, 9, 12, 14}, imageBoot(s)); err != nil {
		t.Fatalf("a wider selection: %v", err)
	}
	for _, sel := range [][]uint{{7, 9, 12}, {4, 9, 12}, {4, 7, 12}, {4, 7, 9}} {
		if _, err := tpmseal.SignBoot(s.TPM(), newKey(t), sel, imageBoot(s)); err == nil || !strings.Contains(err.Error(), "measures a boot input") {
			t.Fatalf("selection %v: got %v", sel, err)
		}
	}
	if _, err := tpmseal.SignBoot(s.TPM(), newKey(t), nil, imageBoot(s)); err == nil || errors.Is(err, tpmseal.ErrBootPath) {
		t.Fatalf("no selection: got %v", err)
	}
	if want := []uint{4, 7, 9, 12}; !equalUints(tpmseal.BootPCRs, want) {
		t.Fatalf("BootPCRs %v, want %v", tpmseal.BootPCRs, want)
	}
}

func equalUints(a, b []uint) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The log must account for PCRs 9 and 12: an extension it does not log
// (the unlock step's cap, or anything after boot) is refused, as is a log
// of another boot.
func TestTheLogMustAccountForTheCommandLinePCRs(t *testing.T) {
	s := swtpm.Start(t)
	for _, pcr := range []uint{7, 9, 12} {
		bootWith(s, bootedLine, "initrd-A")
		s.Measure(pcr, "unlogged")
		refused(t, s, "an unlogged extension", "does not account")
	}
	bootWith(s, bootedLine, "initrd-A")
	other := s.EventLog()
	bootWith(s, bootedLine, "initrd-B")
	if _, err := tpmseal.SignBoot(s.TPM(), newKey(t), tpmseal.BootPCRs, tpmseal.Boot{Cmdline: imageCmdline, Log: other}); !errors.Is(err, tpmseal.ErrBootPath) {
		t.Fatalf("another boot's log: got %v", err)
	}
	// Events in PCRs outside 9 and 12, and EV_NO_ACTION events, are not
	// checked: they extend nothing the check reads.
	s.Reboot()
	s.LogEvent(9, evNoAction, nil, nil)
	s.MeasureBoot(bootedLine, "initrd-A")
	if _, err := signBoot(t, s); err == nil {
		t.Fatal("an EV_NO_ACTION event that extended PCR 9 was taken")
	}
}

// Exactly one command line and one initrd are measured, and nothing else
// in PCRs 9 and 12.
func TestOnlyTheNamedInputsAreMeasured(t *testing.T) {
	s := swtpm.Start(t)
	opts := swtpm.UTF16(bootedLine)
	loadOpts := swtpm.Tagged(tagLoadOpts, "LOADED_IMAGE::LoadOptions")
	initrd := swtpm.Tagged(tagInitrd, "Linux initrd")
	cases := map[string]func(){
		"no initrd (initrd= from the command line, which the kernel does not measure)|got 0 initrds": func() {
			secureBootOn(s)
			s.LogEvent(12, evIPL, opts, opts)
			s.LogEvent(9, evEventTag, opts, loadOpts)
		},
		"two initrds|got 2 initrds": func() {
			s.MeasureBoot(bootedLine, "initrd-A")
			s.LogEvent(9, evEventTag, []byte("initrd-B"), initrd)
		},
		"no command line|want one command line": func() {
			secureBootOn(s)
			s.LogEvent(9, evEventTag, []byte("initrd-A"), initrd)
		},
		"two command lines|event type 0xd": func() {
			s.MeasureBoot(bootedLine, "initrd-A")
			s.LogEvent(12, evIPL, opts, opts)
		},
		"another event type in PCR 12|PCR 12 measured an input": func() {
			s.MeasureBoot(bootedLine, "initrd-A")
			s.LogEvent(12, evEventTag, opts, loadOpts)
		},
		"another event type in PCR 9|PCR 9 measured an input": func() {
			s.MeasureBoot(bootedLine, "initrd-A")
			s.LogEvent(9, evIPL, []byte("x"), []byte("x"))
		},
		"another tag in PCR 9|PCR 9 measured an input": func() {
			s.MeasureBoot(bootedLine, "initrd-A")
			s.LogEvent(9, evEventTag, []byte("x"), swtpm.Tagged(tagInitrd+2, "x"))
		},
		"a short tag in PCR 9|PCR 9 measured an input": func() {
			s.MeasureBoot(bootedLine, "initrd-A")
			s.LogEvent(9, evEventTag, []byte("x"), []byte{0xec, 0x22, 0x3b, 0x8f, 0, 0, 0})
		},
		"a command line in PCR 9's slot for PCR 12|PCR 9 measured an input": func() {
			secureBootOn(s)
			s.LogEvent(9, evIPL, opts, opts)
			s.LogEvent(9, evEventTag, []byte("initrd-A"), initrd)
		},
		"the logged command line differs|not what PCR 12 measured": func() {
			secureBootOn(s)
			s.LogEvent(12, evIPL, swtpm.UTF16(bootedLine+" init=/bin/sh"), opts)
			s.LogEvent(9, evEventTag, []byte("initrd-A"), initrd)
		},
		"the kernel was passed another command line|kernel was passed another": func() {
			secureBootOn(s)
			s.LogEvent(12, evIPL, opts, opts)
			s.LogEvent(9, evEventTag, swtpm.UTF16(bootedLine+" init=/bin/sh"), loadOpts)
			s.LogEvent(9, evEventTag, []byte("initrd-A"), initrd)
		},
	}
	for name, measure := range cases {
		s.Reboot()
		measure()
		why, msg, _ := strings.Cut(name, "|")
		refused(t, s, why, msg)
	}
	// The kernel's own measure of its command line must be there, once.
	s.Reboot()
	s.LogEvent(4, evBootApp, []byte("vmlinuz"), nil)
	secureBootOn(s)
	s.LogEvent(12, evIPL, opts, opts)
	s.LogEvent(9, evEventTag, []byte("initrd-A"), initrd)
	refused(t, s, "no load-options event from the kernel", "got 1 initrds and 0")
	s.LogEvent(9, evEventTag, opts, loadOpts)
	s.LogEvent(9, evEventTag, opts, loadOpts)
	refused(t, s, "two load-options events", "got 1 initrds and 2")
}

// The command line is NUL-terminated UTF-16LE of printable ASCII, with no
// quote, so the kernel splits it on spaces as the check does.
func TestCommandLineEncoding(t *testing.T) {
	s := swtpm.Start(t)
	initrd := swtpm.Tagged(tagInitrd, "Linux initrd")
	for name, raw := range map[string][]byte{
		"no NUL":      swtpm.UTF16(bootedLine)[:len(swtpm.UTF16(bootedLine))-2],
		"odd length":  append(swtpm.UTF16(bootedLine), 0),
		"empty":       {},
		"one byte":    {0},
		"a quote":     swtpm.UTF16(bootedLine + ` "init=/bin/sh"`),
		"a tab":       swtpm.UTF16(strings.Replace(bootedLine, " ", "\t", 1)),
		"a newline":   swtpm.UTF16(bootedLine + "\ninit=/bin/sh"),
		"a NUL":       swtpm.UTF16(bootedLine + "\x00init=/bin/sh"),
		"non-ASCII":   swtpm.UTF16(bootedLine + " ñ"),
		"a delete":    swtpm.UTF16(bootedLine + " \x7f"),
		"a no-break":  swtpm.UTF16(strings.Replace(bootedLine, " ", " ", 1)),
		"a surrogate": append(swtpm.UTF16(bootedLine)[:len(swtpm.UTF16(bootedLine))-2], 0x00, 0xd8, 0, 0),
	} {
		s.Reboot()
		secureBootOn(s)
		s.LogEvent(12, evIPL, raw, raw)
		s.LogEvent(9, evEventTag, raw, swtpm.Tagged(tagLoadOpts, "LOADED_IMAGE::LoadOptions"))
		s.LogEvent(9, evEventTag, []byte("initrd-A"), initrd)
		refused(t, s, name, "the command line")
	}
	// The printable ends are taken: a word may hold ' '+1 and '~'.
	line := bootedLine + " !~"
	s.Reboot()
	s.MeasureBoot(line, "initrd-A")
	if _, err := tpmseal.SignBoot(s.TPM(), newKey(t), tpmseal.BootPCRs, tpmseal.Boot{Cmdline: imageCmdline + " !~", Log: s.EventLog()}); err != nil {
		t.Fatalf("printable ends: %v", err)
	}
	bootWith(s, bootedLine, "initrd-A")
	if _, err := tpmseal.SignBoot(s.TPM(), newKey(t), tpmseal.BootPCRs, tpmseal.Boot{Cmdline: " \n", Log: s.EventLog()}); !errors.Is(err, tpmseal.ErrBootPath) {
		t.Fatalf("an image with no command line: got %v", err)
	}
}

// specEvent is a crypto-agile log's first event, naming banks (alg, size).
func specEvent(typ uint32, sig string, banks ...[2]uint16) []byte {
	spec := append([]byte(sig), make([]byte, 8)...)
	spec = binary.LittleEndian.AppendUint32(spec, uint32(len(banks)))
	for _, b := range banks {
		spec = binary.LittleEndian.AppendUint16(spec, b[0])
		spec = binary.LittleEndian.AppendUint16(spec, b[1])
	}
	spec = append(spec, 0)
	h := binary.LittleEndian.AppendUint32(make([]byte, 4), typ)
	h = append(h, make([]byte, 20)...)
	h = binary.LittleEndian.AppendUint32(h, uint32(len(spec)))
	return append(h, spec...)
}

// A log the check cannot read is refused, never read in part.
func TestUnreadableLogsAreRefused(t *testing.T) {
	s := swtpm.Start(t)
	bootWith(s, bootedLine, "initrd-A")
	good := s.EventLog()
	head := len(specEvent(evNoAction, "Spec ID Event03\x00", [2]uint16{4, 20}, [2]uint16{0x0b, 32}))
	if !bytes.Equal(good[:head], specEvent(evNoAction, "Spec ID Event03\x00", [2]uint16{4, 20}, [2]uint16{0x0b, 32})) {
		t.Fatal("the test's Spec ID event is not swtpm's")
	}
	events := good[head:]
	sha384 := specEvent(evNoAction, "Spec ID Event03\x00", [2]uint16{4, 20}, [2]uint16{0x0b, 32}, [2]uint16{0x0c, 48})
	sm3 := specEvent(evNoAction, "Spec ID Event03\x00", [2]uint16{0x0b, 32}, [2]uint16{0x12, 32})
	for name, log := range map[string][]byte{
		"empty|cut short":                      {},
		"cut in the header|cut short":          good[:10],
		"cut in the Spec ID|cut short":         good[:head-1],
		"cut in an event|cut short":            good[:len(good)-1],
		"not crypto-agile|crypto-agile":        append(specEvent(evNoAction, "Spec ID Event02\x00", [2]uint16{0x0b, 32}), events...),
		"not EV_NO_ACTION|crypto-agile":        append(specEvent(0x1, "Spec ID Event03\x00", [2]uint16{0x0b, 32}), events...),
		"no SHA-256 bank|no SHA-256 bank":      append(specEvent(evNoAction, "Spec ID Event03\x00", [2]uint16{4, 20}), events...),
		"a short SHA-256 bank|no SHA-256 bank": append(specEvent(evNoAction, "Spec ID Event03\x00", [2]uint16{0x0b, 20}), events...),
		"a cut bank list|no SHA-256 bank":      append(cutBanks(), events...),
		"an unnamed hash|unknown hash":         append(bytes.Clone(good[:head]), withAlg(events, 0x0c)...),
		"no SHA-256 digest|no SHA-256 digest":  append(sm3, withAlg(events, 0x12)...),
	} {
		why, msg, _ := strings.Cut(name, "|")
		if _, err := tpmseal.SignBoot(s.TPM(), newKey(t), tpmseal.BootPCRs, tpmseal.Boot{Cmdline: imageCmdline, Log: log}); !errors.Is(err, tpmseal.ErrBootPath) || !strings.Contains(err.Error(), msg) {
			t.Fatalf("%s: got %v, want ErrBootPath: %s", why, err, msg)
		}
	}
	// A bank the log names besides SHA-256 is skipped by its size.
	if _, err := tpmseal.SignBoot(s.TPM(), newKey(t), tpmseal.BootPCRs, tpmseal.Boot{Cmdline: imageCmdline, Log: append(sha384, withSHA384(events)...)}); err != nil {
		t.Fatalf("a SHA-384 bank beside SHA-256: %v", err)
	}
}

// cutBanks is a Spec ID event whose bank count names more banks than it
// holds.
func cutBanks() []byte {
	b := specEvent(evNoAction, "Spec ID Event03\x00", [2]uint16{0x0b, 32})
	binary.LittleEndian.PutUint32(b[56:], 3)
	return b
}

// eachEvent rewrites every event of swtpm's log body (one SHA-256 digest
// each) with f(pcr and type, digest, size and data).
func eachEvent(b []byte, f func(head, digest, rest []byte) []byte) []byte {
	var out []byte
	for len(b) > 0 {
		head, digest := b[:12], b[14:46]
		n := binary.LittleEndian.Uint32(b[46:])
		rest := b[46 : 50+n]
		out = append(out, f(head, digest, rest)...)
		b = b[50+n:]
	}
	return out
}

// withAlg relabels each event's digest as hash alg.
func withAlg(b []byte, alg uint16) []byte {
	return eachEvent(b, func(head, digest, rest []byte) []byte {
		e := binary.LittleEndian.AppendUint16(append([]byte{}, head...), alg)
		return append(append(e, digest...), rest...)
	})
}

// withSHA384 puts a SHA-384 digest before each event's SHA-256 one.
func withSHA384(b []byte) []byte {
	return eachEvent(b, func(head, digest, rest []byte) []byte {
		e := append([]byte{}, head[:8]...)
		e = binary.LittleEndian.AppendUint32(e, 2)
		e = binary.LittleEndian.AppendUint16(e, 0x0c)
		e = append(e, make([]byte, 48)...)
		e = binary.LittleEndian.AppendUint16(e, 0x0b)
		return append(append(e, digest...), rest...)
	})
}

// TestApprovalsReadTheBoot: outside tpmseal, no shipped code approves a
// boot path without reading it. Sign and SignCurrent sign whatever values
// they are given or the PCRs read; SignBoot checks the event log first.
func TestApprovalsReadTheBoot(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "vendor" || d.Name() == "testdata" || p == filepath.Join("..", "tpmseal")) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		for _, u := range unreadApprovals(f) {
			t.Errorf("%s: %s approves a boot path it did not read; use tpmseal.SignBoot", fset.Position(u.Pos()), u.name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The scan follows the name each file imports tpmseal under.
	for src, want := range map[string]int{
		"package p\nimport ts \"" + tpmsealPath + "\"\nvar _ = ts.Sign\nvar _ = ts.SignCurrent\n": 2,
		"package p\nimport . \"" + tpmsealPath + "\"\nvar _ = SignBoot\n":                         1,
		"package p\nimport \"" + tpmsealPath + "\"\nvar _ = tpmseal.Sign\n":                       1,
		"package p\nimport \"" + tpmsealPath + "\"\nvar _ = tpmseal.SignBoot\n":                   0,
		"package p\nimport tpmseal \"example.com/other\"\nvar _ = tpmseal.Sign\n":                 0,
		"package p\nimport _ \"" + tpmsealPath + "\"\n":                                           0,
	} {
		f, err := parser.ParseFile(token.NewFileSet(), "p.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(unreadApprovals(f)); got != want {
			t.Errorf("%q: %d found, want %d", src, got, want)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

const tpmsealPath = "github.com/ghbmrk/agentos/broker/tpmseal"

type unread struct {
	ast.Node
	name string
}

// unreadApprovals finds f's uses of tpmseal.Sign and tpmseal.SignCurrent
// under whatever name f imports tpmseal as. A dot import is one by itself:
// its uses cannot be told from the file's own names.
func unreadApprovals(f *ast.File) []unread {
	var out []unread
	names := map[string]bool{}
	for _, im := range f.Imports {
		if path, _ := strconv.Unquote(im.Path.Value); path != tpmsealPath {
			continue
		}
		switch {
		case im.Name == nil:
			names["tpmseal"] = true
		case im.Name.Name == ".":
			out = append(out, unread{im, "a dot import of tpmseal"})
		case im.Name.Name != "_":
			names[im.Name.Name] = true
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := s.X.(*ast.Ident); ok && names[x.Name] && (s.Sel.Name == "Sign" || s.Sel.Name == "SignCurrent") {
				out = append(out, unread{s, "tpmseal." + s.Sel.Name})
			}
		}
		return true
	})
	return out
}

// Approval needs Secure Boot on: PCR 7 measured the SecureBoot variable
// as 1, once, and never as 0, whatever the log's event data says. With it
// off any kernel could have run with the image's command line.
func TestSecureBootMustBeOn(t *testing.T) {
	s := swtpm.Start(t)
	opts := swtpm.UTF16(bootedLine)
	sb := func(data []byte) []byte { return swtpm.Variable("SecureBoot", data) }
	other := sb([]byte{1})
	copy(other, []byte{0x62}) // another vendor GUID: not the global SecureBoot
	cases := map[string]func(){
		"no SecureBoot event": func() {},
		"Secure Boot off":     func() { s.LogEvent(7, evDriverConf, sb([]byte{0}), sb([]byte{0})) },
		"a long value":        func() { s.LogEvent(7, evDriverConf, sb([]byte{1, 0}), sb([]byte{1, 0})) },
		"no value":            func() { s.LogEvent(7, evDriverConf, sb(nil), sb(nil)) },
		"logged on, measured off": func() {
			s.LogEvent(7, evDriverConf, sb([]byte{0}), sb([]byte{1}))
		},
		"twice": func() {
			s.LogEvent(7, evDriverConf, sb([]byte{1}), sb([]byte{1}))
			s.LogEvent(7, evDriverConf, sb([]byte{1}), sb([]byte{1}))
		},
		"another vendor's SecureBoot": func() { s.LogEvent(7, evDriverConf, other, other) },
		"another variable": func() {
			v := swtpm.Variable("SecureBooT", []byte{1})
			s.LogEvent(7, evDriverConf, v, v)
		},
		"off, then a forged on": func() {
			s.LogEvent(7, evDriverConf, sb([]byte{0}), sb([]byte{0}))
			s.LogEvent(7, evDriverConf, sb([]byte{1}), sb([]byte{1}))
		},
		"off, disguised, then a forged on": func() {
			s.LogEvent(7, evDriverConf, sb([]byte{0}), other)
			s.LogEvent(7, evDriverConf, sb([]byte{1}), sb([]byte{1}))
		},
		"on, then off": func() {
			s.LogEvent(7, evDriverConf, sb([]byte{1}), sb([]byte{1}))
			s.LogEvent(7, evDriverConf, sb([]byte{0}), sb([]byte{0}))
		},
		"in another PCR": func() { s.LogEvent(1, evDriverConf, sb([]byte{1}), sb([]byte{1})) },
		"cut short":      func() { s.LogEvent(7, evDriverConf, sb([]byte{1})[:41], sb([]byte{1})[:41]) },
		"a length past the data": func() {
			v := sb([]byte{1})
			binary.LittleEndian.PutUint64(v[24:], 1<<63)
			s.LogEvent(7, evDriverConf, v, v)
		},
	}
	for name, measure := range cases {
		s.Reboot()
		measure()
		s.LogEvent(12, evIPL, opts, opts)
		s.LogEvent(9, evEventTag, []byte("initrd-A"), swtpm.Tagged(tagInitrd, "Linux initrd"))
		refused(t, s, name, "Secure Boot was not on")
	}
	// Other PCR 7 events (db, the separator) and a SecureBoot event beside
	// them are taken.
	s.Reboot()
	db := swtpm.Variable("db", []byte("certs"))
	s.LogEvent(7, evDriverConf, db, db)
	s.LogEvent(7, evDriverConf, other, other)
	s.LogEvent(7, 0x4, []byte{0, 0, 0, 0}, []byte{0, 0, 0, 0})
	s.MeasureBoot(bootedLine, "initrd-A")
	if _, err := signBoot(t, s); err != nil {
		t.Fatalf("Secure Boot on beside other PCR 7 events: %v", err)
	}
}

// ReadBoot reads both files whole, and fails on either one missing.
func TestReadBoot(t *testing.T) {
	dir := t.TempDir()
	c, l := filepath.Join(dir, "cmdline"), filepath.Join(dir, "log")
	if err := os.WriteFile(c, []byte(imageCmdline+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tpmseal.ReadBoot(c, l); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no log: %v", err)
	}
	if err := os.WriteFile(l, []byte{1, 2, 3}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tpmseal.ReadBoot(filepath.Join(dir, "none"), l); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no command line: %v", err)
	}
	b, err := tpmseal.ReadBoot(c, l)
	if err != nil || b.Cmdline != imageCmdline+"\n" || !bytes.Equal(b.Log, []byte{1, 2, 3}) {
		t.Fatalf("ReadBoot: %+v, %v", b, err)
	}
	if tpmseal.BootCmdlineFile != "/usr/lib/agentos/boot-cmdline" || tpmseal.EventLogFile != "/sys/kernel/security/tpm0/binary_bios_measurements" {
		t.Fatal("the box's boot input paths moved")
	}
}
