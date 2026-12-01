package main

// REQ: NET-2, STO-4

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/devsecret"
	"github.com/ghbmrk/agentos/broker/enforcer/pairseal"
	"github.com/ghbmrk/agentos/broker/enforcer/radio"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/ble"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/confine"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/thread"
	"github.com/ghbmrk/agentos/broker/enforcer/wire"
)

// noRadio is a radio host that refuses every command, for the tests that
// drive no device.
type noRadio struct{}

func (noRadio) Do(string, wire.Verb, uint8) error { return errors.New("no radio host") }
func (noRadio) State(string) ([]byte, error)      { return nil, errors.New("no radio host") }

// testRadios is a box with both stacks: a BLE front lock (synthetic
// address and characteristic) and the Thread network.
func testRadios() RadioConfig {
	return RadioConfig{
		BLE: &BLEStack{UID: 2001, GID: 2001, Adapter: "hci0", Devices: []ble.Device{{Name: "front", Address: "AA:BB:CC:DD:EE:FF",
			Chars: map[string]string{"bolt": "00002a9f-0000-1000-8000-00805f9b34fb", "battery": "00002a19-0000-1000-8000-00805f9b34fb",
				"alarm": "00002a06-0000-1000-8000-00805f9b34fb", "clock": "00002a2b-0000-1000-8000-00805f9b34fb"}}}},
		Thread: &ThreadStack{UID: 2002, GID: 2002, Daemon: "/usr/sbin/ot-daemon", RCP: "/dev/ttyACM0", Baud: 460800,
			State: "/var/lib/agentos-enforcer/thread", Run: "/run/agentos-enforcer/thread"},
	}
}

// TestRadioConfigChecked: a stack as root, two stacks sharing a user, a
// relative path or a bulb no stack serves fails the start. Catches a
// config that hands two stacks one user, so a secret released to one
// reaches the other.
func TestRadioConfigChecked(t *testing.T) {
	defer func(f func() (uint32, uint32)) { enforcerIDs = f }(enforcerIDs)
	enforcerIDs = func() (uint32, uint32) { return 4241, 4240 }
	if err := testRadios().check(); err != nil {
		t.Fatal(err)
	}
	if err := (RadioConfig{}).check(); err != nil {
		t.Fatalf("no radios refused: %v", err)
	}
	for name, edit := range map[string]func(*RadioConfig){
		"ble root":       func(r *RadioConfig) { r.BLE.UID = 0 },
		"thread root":    func(r *RadioConfig) { r.Thread.GID = 0 },
		"shared user":    func(r *RadioConfig) { r.Thread.UID = r.BLE.UID },
		"relative rcp":   func(r *RadioConfig) { r.Thread.RCP = "dev/ttyACM0" },
		"run is state":   func(r *RadioConfig) { r.Thread.Run = r.Thread.State },
		"no baud":        func(r *RadioConfig) { r.Thread.Baud = 0 },
		"bad address":    func(r *RadioConfig) { r.BLE.Devices[0].Address = "nope" },
		"unknown bulb":   func(r *RadioConfig) { r.Bulb = "lamp" },
		"name twice":     func(r *RadioConfig) { r.BLE.Devices[0].Name = thread.Network },
		"run in state":   func(r *RadioConfig) { r.Thread.Run = r.Thread.State + "/x/run" },
		"state in run":   func(r *RadioConfig) { r.Thread.State = r.Thread.Run + "/state" },
		"enforcer user":  func(r *RadioConfig) { r.BLE.UID = 4241 },
		"enforcer group": func(r *RadioConfig) { r.Thread.GID = 4240 },
		"bulb on thread": func(r *RadioConfig) { r.Bulb = "front"; r.BLE = nil },
	} {
		r := testRadios()
		edit(&r)
		if err := r.check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := testRadios()
	r.Bulb = "front"
	if err := r.check(); err != nil {
		t.Errorf("a served bulb refused: %v", err)
	}
}

// TestSecretProcessIsItsStack: a device's secret goes to its own stack's
// user and no other; a device no stack serves has no process.
func TestSecretProcessIsItsStack(t *testing.T) {
	r := testRadios()
	for dev, want := range map[string]uint32{"front": 2001, thread.Network: 2002} {
		if p, ok := r.process(dev); !ok || p != (devsecret.Peer{UID: want}) {
			t.Errorf("%s: %v %v, want user %d", dev, p, ok, want)
		}
	}
	if _, ok := r.process("lamp"); ok {
		t.Error("an unserved device has a process")
	}
	if ds := r.devices(); len(ds) != 2 || ds[0].Stack != radio.StackBLE || !slices.Equal(ds[0].Chars, []string{"alarm", "battery", "bolt", "clock"}) ||
		ds[1].Name != thread.Network || ds[1].Stack != radio.StackThread || ds[1].Chars != nil {
		t.Errorf("host devices %+v", ds)
	}
}

// TestStackDirsEmptiedOnlyByConfine: before each start the run directory
// is emptied through confine.Empty: a link planted in it is removed, not
// followed, the directory keeps its inode, and a run directory swapped
// for a link is refused, not followed or replaced. The state directory is
// never emptied. The radio is started by its real path. Catches an
// os.RemoveAll path (radio ENF-k2-mnt-d).
func TestStackDirsEmptiedOnlyByConfine(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(outside, "keep")
	os.WriteFile(keep, []byte("x"), 0o600)
	dev := filepath.Join(root, "ttyACM0")
	os.WriteFile(dev, nil, 0o600)
	byID := filepath.Join(root, "by-id")
	os.Symlink(dev, byID)
	tr := &ThreadStack{UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Daemon: "/usr/sbin/ot-daemon", RCP: byID, Baud: 460800,
		State: filepath.Join(root, "state"), Run: filepath.Join(root, "run")}
	var specs []confine.Spec
	s := &stacks{cfg: RadioConfig{Thread: tr}, self: "/proc/self/exe", logf: func(string) {}, logs: map[string]io.Writer{},
		start: func(sp confine.Spec) (stackProcess, *os.File, error) {
			specs = append(specs, sp)
			return nil, nil, errors.New("not started in this test")
		}}
	if _, _, err := s.startThread(); err == nil {
		t.Fatal("started")
	}
	for d, mode := range map[string]os.FileMode{tr.State: 0o700, tr.Run: 0o770} {
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() || fi.Mode().Perm() != mode {
			t.Fatalf("%s not laid out %o: %v %v", d, mode, fi, err)
		}
	}
	if len(specs) != 1 || !slices.ContainsFunc(specs[0].Profile.View, func(e confine.Entry) bool { return e.Path == dev }) ||
		!strings.Contains(strings.Join(specs[0].Args, " "), dev) {
		t.Fatalf("ot-daemon not started on the radio's real path %s: %+v", dev, specs)
	}

	// The stack plants a link and a socket; the next start empties both
	// and follows neither.
	os.Symlink(outside, filepath.Join(tr.Run, "planted"))
	os.Symlink(keep, filepath.Join(tr.Run, "planted-file"))
	os.WriteFile(filepath.Join(tr.Run, thread.Socket), nil, 0o600)
	os.WriteFile(filepath.Join(tr.State, "dataset"), []byte("keys"), 0o600)
	// Held open, so a removed directory's inode cannot be handed to a new
	// one and pass for it.
	held, err := os.Open(tr.Run)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	before, _ := held.Stat()
	s.startThread()
	if es, _ := os.ReadDir(tr.Run); len(es) != 0 {
		t.Fatalf("run directory not emptied: %v", es)
	}
	if after, _ := os.Stat(tr.Run); !os.SameFile(before, after) {
		t.Fatal("run directory replaced, not emptied: a view binds its inode")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("a planted link was followed")
	}
	if _, err := os.Stat(filepath.Join(tr.State, "dataset")); err != nil {
		t.Fatal("the state directory was emptied")
	}

	// The run directory swapped for a link: refused, and nothing behind
	// it touched.
	os.Remove(tr.Run)
	os.Symlink(outside, tr.Run)
	n := len(specs)
	if _, _, err := s.startThread(); err == nil || len(specs) != n {
		t.Fatalf("a linked run directory was used: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("the link's target was emptied")
	}
	if fi, _ := os.Lstat(tr.Run); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced")
	}
}

// TestStackStderrNeverBlocks: a stack that writes without end, while the
// log does not drain, never blocks its writer; whole lines are cut to a
// bound (radio ENF-k-11).
func TestStackStderrNeverBlocks(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	var got atomic.Value
	w := newDropLog("ble", func(s string) { got.CompareAndSwap(nil, s); <-hold })
	done := make(chan struct{})
	go func() {
		defer close(done)
		line := strings.Repeat("x", 4*dropLogLine) + "\n"
		for range 10 * dropLogLines {
			if n, err := w.Write([]byte(line)); n != len(line) || err != nil {
				t.Errorf("write %d %v", n, err)
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a stack's stderr blocked")
	}
	for got.Load() == nil {
		time.Sleep(time.Millisecond)
	}
	if s := got.Load().(string); !strings.HasPrefix(s, `radio: ble: "x`) || len(s) > dropLogLine+len(`radio: ble: ""`) {
		t.Fatalf("line %d bytes: %.40q", len(s), s)
	}
}

// enforcerCaps is the capability set ENF-l-24 names for the enforcer's
// user, in setpriv's form.
const enforcerCaps = "+setuid,+setgid,+sys_admin,+chown"

// layoutChild is set in the child TestLayoutUnderEnforcerCaps starts: the
// directory under which it lays out Thread's state and run.
const layoutChild = "AGENTOS_ENFORCER_LAYOUT_CHILD"

// TestLayoutUnderEnforcerCaps lays out and empties Thread's directories as
// a non-root user holding exactly ENF-l-24's capabilities: the first start
// (mode and owner set) and a restart that empties run, with a file and a
// link the Thread user left there, and nothing more (no CAP_FOWNER, no
// CAP_DAC_OVERRIDE). Catches a layout that works only as root, or as the
// stack's own user (Security fix-list item 1 on #6955).
func TestLayoutUnderEnforcerCaps(t *testing.T) {
	if root := os.Getenv(layoutChild); root != "" {
		tr := layoutThread(root)
		if err := layoutDir(tr.State, tr.UID, tr.GID, 0o700, false); err != nil {
			t.Fatal(err)
		}
		if err := layoutDir(tr.Run, tr.UID, uint32(os.Getegid()), 0o770, true); err != nil {
			t.Fatal(err)
		}
		return
	}
	setpriv, err := exec.LookPath("setpriv")
	if os.Geteuid() != 0 || err != nil {
		t.Skip("needs root and setpriv to start a child with the enforcer's capabilities")
	}
	const enforcer = 4241
	root, err := os.MkdirTemp("", "layout-caps-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chown(root, enforcer, enforcer); err != nil {
		t.Fatal(err)
	}
	os.Chmod(root, 0o700)
	child := func(what string) {
		t.Helper()
		cmd := exec.Command(setpriv, "--reuid", strconv.Itoa(enforcer), "--regid", strconv.Itoa(enforcer), "--clear-groups",
			"--inh-caps", enforcerCaps, "--ambient-caps", enforcerCaps, "--bounding-set", "-all,"+enforcerCaps,
			os.Args[0], "-test.run", "^TestLayoutUnderEnforcerCaps$", "-test.count", "1")
		cmd.Env = []string{layoutChild + "=" + root}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s as the enforcer's user: %v\n%s", what, err, out)
		}
	}
	tr := layoutThread(root)
	child("first start")
	for d, want := range map[string][3]uint32{tr.State: {tr.UID, tr.GID, 0o700}, tr.Run: {tr.UID, enforcer, 0o770}} {
		var st syscall.Stat_t
		if err := syscall.Lstat(d, &st); err != nil || st.Uid != want[0] || st.Gid != want[1] || st.Mode&0o7777 != want[2] {
			t.Fatalf("%s: %d:%d %o, want %v", d, st.Uid, st.Gid, st.Mode&0o7777, want)
		}
	}
	// The Thread user's leftovers: its socket and a link out.
	sock := filepath.Join(tr.Run, thread.Socket)
	os.WriteFile(sock, nil, 0o600)
	os.Lchown(sock, int(tr.UID), int(tr.GID))
	planted := filepath.Join(tr.Run, "planted")
	os.Symlink(tr.State, planted)
	os.Lchown(planted, int(tr.UID), int(tr.GID))
	os.WriteFile(filepath.Join(tr.State, "dataset"), nil, 0o600)
	child("restart")
	if es, _ := os.ReadDir(tr.Run); len(es) != 0 {
		t.Fatalf("run not emptied: %v", es)
	}
	if _, err := os.Stat(filepath.Join(tr.State, "dataset")); err != nil {
		t.Fatal("state touched through the planted link")
	}
}

// layoutThread is the Thread stack TestLayoutUnderEnforcerCaps lays out.
func layoutThread(root string) ThreadStack {
	return ThreadStack{UID: 4242, GID: 4242, State: filepath.Join(root, "state"), Run: filepath.Join(root, "run")}
}

// fakeStack is a started stack that exits when told.
type fakeStack struct {
	exited chan struct{}
	up     func() // run when the loop starts waiting on it: its time up
}

func (f *fakeStack) Pid() int    { return 1 }
func (f *fakeStack) Stop() error { return nil }
func (f *fakeStack) Exited() <-chan struct{} {
	if f.up != nil {
		f.up()
	}
	return f.exited
}

// TestStackRestartBacksOff: a stack that exits as soon as it starts, or
// fails to start, is tried again at doubling intervals up to a minute;
// only one that stayed up stackStable starts the backoff again. Catches a
// backoff reset on every start, which restarts a crashing stack, and logs
// it, once a second for ever (UX fix-list on #6955).
func TestStackRestartBacksOff(t *testing.T) {
	var (
		mu    sync.Mutex
		now   = time.Unix(0, 0)
		waits []time.Duration
		runs  int
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	s := &stacks{logf: func(string) {}, now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		attach: func(radio.Stack, radio.Proc, radio.Conn) error { return nil },
		sleep: func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			defer mu.Unlock()
			waits = append(waits, d)
			now = now.Add(d)
			if len(waits) == 12 {
				close(done)
				return false
			}
			return true
		}}
	start := func() (stackProc, *os.File, error) {
		mu.Lock()
		defer mu.Unlock()
		runs++
		if runs == 3 {
			return nil, nil, errors.New("no radio")
		}
		// Each crash comes just short of a stable spell, which pins the
		// threshold; run 8 stays up exactly one.
		up := stackStable - time.Nanosecond
		if runs == 8 {
			up = stackStable
		}
		f := &fakeStack{exited: make(chan struct{}), up: func() { mu.Lock(); now = now.Add(up); mu.Unlock() }}
		close(f.exited)
		return f, nil, nil
	}
	s.run(ctx, radio.StackThread, start)
	<-done
	s.wg.Wait()
	sec := time.Second
	want := []time.Duration{sec, 2 * sec, 4 * sec, 8 * sec, 16 * sec, 32 * sec, 60 * sec, sec, 2 * sec, 4 * sec, 8 * sec, 16 * sec}
	if !slices.Equal(waits, want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
}

// fakeProc is a started process: Wait returns once it exits or is
// stopped; Stop counts.
type fakeProc struct {
	pid   int
	once  sync.Once
	gone  chan struct{}
	stops atomic.Int32
}

func newFakeProc(pid int) *fakeProc { return &fakeProc{pid: pid, gone: make(chan struct{})} }

func (p *fakeProc) Pid() int     { return p.pid }
func (p *fakeProc) Wait() error  { <-p.gone; return nil }
func (p *fakeProc) exit()        { p.once.Do(func() { close(p.gone) }) }
func (p *fakeProc) Stop() error  { p.stops.Add(1); p.exit(); return nil }
func (p *fakeProc) stopped() int { return int(p.stops.Load()) }

// fakeStarts is a start seam: each start gets the next process and one
// end of a socket pair, unless fail names its call (1-based).
type fakeStarts struct {
	mu     sync.Mutex
	specs  []confine.Spec
	procs  []*fakeProc
	conns  []*os.File
	theirs []*os.File
	fail   map[int]bool
}

func (f *fakeStarts) start(sp confine.Spec) (stackProcess, *os.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.specs = append(f.specs, sp)
	if f.fail[len(f.specs)] {
		return nil, nil, errors.New("start refused")
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	ours := os.NewFile(uintptr(fds[0]), "ours")
	f.theirs = append(f.theirs, os.NewFile(uintptr(fds[1]), "theirs")) // the stack's end, held open
	p := newFakeProc(100 + len(f.specs))
	f.procs, f.conns = append(f.procs, p), append(f.conns, ours)
	return p, ours, nil
}

// threadIn is testRadios' Thread stack laid out under root, as the
// test's own user, with a real radio device file.
func threadIn(t *testing.T, root string) *ThreadStack {
	t.Helper()
	rcp := filepath.Join(root, "ttyACM0")
	if err := os.WriteFile(rcp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return &ThreadStack{UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Daemon: "/usr/sbin/ot-daemon", RCP: rcp, Baud: 460800,
		State: filepath.Join(root, "state"), Run: filepath.Join(root, "run")}
}

func newTestStacks(cfg RadioConfig, f *fakeStarts) *stacks {
	return &stacks{cfg: cfg, self: "/usr/libexec/agentos-enforcer", logf: func(string) {}, logs: map[string]io.Writer{}, start: f.start}
}

// TestStacksStartAsDeclared: BLE starts the daemon's own binary as
// bleArg with its configuration, under confine.BLE; Thread starts
// ot-daemon, closes the end of its interface the host does not use, then
// the adapter (the daemon's binary as thread.AdapterArg, in run), whose
// interface the host attaches. Each process's stderr is one bounded log
// per name across restarts. Thread's set answers for the adapter, exits
// when either process does, and stops both. A start that fails part way
// stops what it started.
func TestStacksStartAsDeclared(t *testing.T) {
	cfg := testRadios()
	cfg.Thread = threadIn(t, t.TempDir())
	f := &fakeStarts{}
	s := newTestStacks(cfg, f)

	p, conn, err := s.startBLE()
	if err != nil || conn != f.conns[0] || p.Pid() != 101 {
		t.Fatalf("ble: %v %v %v", p, conn, err)
	}
	sp := f.specs[0]
	want := confine.BLE(cfg.BLE.UID, cfg.BLE.GID)
	if sp.Profile.Name != want.Name || sp.Profile.UID != 2001 || sp.Profile.GID != 2001 || !slices.Equal(sp.Profile.Families, want.Families) ||
		sp.Path != s.self || sp.Self != s.self || len(sp.Args) != 2 || sp.Args[0] != bleArg || sp.Stderr != s.stderr("ble") {
		t.Fatalf("ble spec %+v", sp)
	}
	if bc, err := ble.ParseConfig(sp.Args[1]); err != nil || bc.Adapter != "hci0" || len(bc.Devices) != 1 || bc.Devices[0].Name != "front" {
		t.Fatalf("ble config %+v %v", bc, err)
	}

	p, conn, err = s.startThread()
	if err != nil || len(f.specs) != 3 || conn != f.conns[2] || p.Pid() != 103 {
		t.Fatalf("thread: %v %v %v, %d starts", p, conn, err, len(f.specs))
	}
	d, a := f.specs[1], f.specs[2]
	if d.Path != cfg.Thread.Daemon || d.Self != s.self || d.Stderr != s.stderr("ot-daemon") || d.Profile.Name != "thread" {
		t.Fatalf("ot-daemon spec %+v", d)
	}
	if a.Profile.Name != "thread-adapter" || a.Path != s.self || a.Self != s.self || !slices.Equal(a.Args, []string{thread.AdapterArg}) ||
		a.Dir != cfg.Thread.Run || a.Stderr != s.stderr("thread-adapter") {
		t.Fatalf("adapter spec %+v", a)
	}
	if _, err := f.conns[1].Write([]byte{0}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("ot-daemon's interface left open: %v", err)
	}
	select {
	case <-p.Exited():
		t.Fatal("exited before either process did")
	default:
	}
	f.procs[1].exit() // ot-daemon dies: the set has exited
	select {
	case <-p.Exited():
	case <-time.After(10 * time.Second):
		t.Fatal("ot-daemon's exit not seen")
	}
	p.Stop()
	if f.procs[1].stopped() != 1 || f.procs[2].stopped() != 1 {
		t.Fatal("stop did not stop both of Thread's processes")
	}

	// The adapter refused: ot-daemon, started, is stopped.
	f.fail = map[int]bool{5: true}
	if _, _, err := s.startThread(); err == nil || f.procs[3].stopped() != 1 {
		t.Fatalf("a failed adapter start left ot-daemon running: %v", err)
	}
	// ot-daemon refused: nothing more is started.
	f.fail = map[int]bool{6: true}
	if _, _, err := s.startThread(); err == nil || len(f.specs) != 6 {
		t.Fatalf("after a refused ot-daemon: %v, %d starts", err, len(f.specs))
	}
	f.fail = map[int]bool{7: true}
	if _, _, err := s.startBLE(); err == nil {
		t.Fatal("a refused BLE start answered nil")
	}
	n := len(f.specs)
	for name, edit := range map[string]func(*RadioConfig){
		"ble config":      func(r *RadioConfig) { r.BLE.Adapter = "eth0" },
		"state unmade":    func(r *RadioConfig) { r.Thread.State = filepath.Join(r.Thread.State, "no", "such") },
		"run unmade":      func(r *RadioConfig) { r.Thread.Run = filepath.Join(r.Thread.Run, "no", "such") },
		"radio missing":   func(r *RadioConfig) { r.Thread.RCP += "-gone" },
		"radio path name": func(r *RadioConfig) { os.WriteFile(r.Thread.RCP+"?x", nil, 0o600); r.Thread.RCP += "?x" },
	} {
		c := testRadios()
		th := *cfg.Thread
		c.Thread = &th
		edit(&c)
		s := newTestStacks(c, f)
		var err error
		if name == "ble config" {
			_, _, err = s.startBLE()
		} else {
			_, _, err = s.startThread()
		}
		if err == nil || len(f.specs) != n {
			t.Errorf("%s: %v, %d starts", name, err, len(f.specs)-n)
		}
	}
}

// TestStacksRunAttachAndClose: startStacks runs each configured stack and
// attaches it to the host; a refused attach stops the process and is
// logged, as is each exit; close stops the running stack and returns once
// its loop has.
func TestStacksRunAttachAndClose(t *testing.T) {
	cfg := testRadios()
	cfg.Thread = threadIn(t, t.TempDir())
	host, err := newRadioHost(cfg, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var lines []string
	logf := func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }
	f := &fakeStarts{}
	if s, err := startStacks(RadioConfig{}, host, logf, f.start); err != nil {
		t.Fatal(err)
	} else {
		s.close()
	}
	if len(f.specs) != 0 {
		t.Fatal("no stack configured, yet one started")
	}
	s, err := startStacks(cfg, host, logf, f.start)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.procs) >= 3 })
	s.close()
	(*stacks)(nil).close()
	mu.Lock()
	if strings.Contains(strings.Join(lines, "\n"), "exited") {
		t.Fatalf("a close was logged as a stack's exit: %q", lines)
	}
	mu.Unlock()
	f.mu.Lock()
	for i, p := range f.procs {
		if p.stopped() == 0 {
			t.Errorf("process %d not stopped at close", i)
		}
	}
	if len(f.procs) != 3 {
		t.Errorf("%d starts: a running stack was started again", len(f.procs))
	}
	f.mu.Unlock()
	if _, _, err := confineStart(confine.Spec{Profile: confine.Profile{Name: "x"}}); !errors.Is(err, confine.ErrRoot) {
		t.Fatalf("confineStart of a root profile: %v", err)
	}

	// A refused attach stops the process and logs it; an exit is logged
	// with its wait, and the process stopped.
	p := newFakeProc(1)
	var sleeps atomic.Int32
	s2 := &stacks{logf: logf, now: time.Now,
		attach: func(radio.Stack, radio.Proc, radio.Conn) error { return errors.New("attach refused") },
		sleep:  func(context.Context, time.Duration) bool { return sleeps.Add(1) < 2 }}
	runs := 0
	var q *fakeProc
	s2.run(context.Background(), radio.StackBLE, func() (stackProc, *os.File, error) {
		runs++
		if runs == 1 {
			return newProcSet(p), nil, nil
		}
		s2.attach = func(radio.Stack, radio.Proc, radio.Conn) error { return nil }
		q = newFakeProc(2)
		q.exit()
		return newProcSet(q), nil, nil
	})
	s2.wg.Wait()
	mu.Lock()
	all := strings.Join(lines, "\n")
	mu.Unlock()
	if p.stopped() == 0 || q.stopped() == 0 || !strings.Contains(all, "radio: ble stack did not start: attach refused") ||
		!strings.Contains(all, "radio: ble stack exited; starting it again in 2s") {
		t.Fatalf("stopped %d, log:\n%s", p.stopped(), all)
	}
	if !sleep(context.Background(), time.Millisecond) {
		t.Fatal("sleep cut short")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleep(ctx, time.Hour) {
		t.Fatal("sleep outlived its context")
	}
}

// TestHostLogsNotificationsByName: a stack's notification is logged by
// device and characteristic only, never its bytes, which are the device's.
func TestHostLogsNotificationsByName(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	host, err := newRadioHost(testRadios(), func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	fds, _ := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	ours, theirs := os.NewFile(uintptr(fds[0]), "ours"), os.NewFile(uintptr(fds[1]), "theirs")
	defer theirs.Close()
	if err := host.Attach(radio.StackBLE, newFakeProc(1), ours); err != nil {
		t.Fatal(err)
	}
	if err := radio.NewServer(radio.StackBLE, theirs).Notify("front", "bolt", []byte("SYNTHETIC-READING")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(lines) > 0 })
	mu.Lock()
	defer mu.Unlock()
	if lines[0] != "radio: notification from front bolt" {
		t.Fatalf("logged %q", lines[0])
	}
}

// TestLayoutDirRefusesAndRepairs: a directory with the wrong mode is set
// right; a path through a link is refused with ELOOP and nothing changed;
// a directory whose parent is missing is not made; as root, a wrong owner
// is set right.
func TestLayoutDirRefusesAndRepairs(t *testing.T) {
	root := t.TempDir()
	d := filepath.Join(root, "d")
	os.Mkdir(d, 0o755)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if err := layoutDir(d, uid, gid, 0o700, false); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(d); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %o not set right", fi.Mode().Perm())
	}
	os.Symlink(root, filepath.Join(root, "via"))
	if err := layoutDir(filepath.Join(root, "via", "d"), uid, gid, 0o750, false); !errors.Is(err, syscall.ELOOP) ||
		!strings.HasPrefix(err.Error(), "radio: ") {
		t.Fatalf("a path through a link: %v", err)
	}
	if fi, _ := os.Stat(d); fi.Mode().Perm() != 0o700 {
		t.Fatal("changed through a link")
	}
	if err := layoutDir(filepath.Join(root, "none", "d"), uid, gid, 0o700, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing parent: %v", err)
	}
	// A directory that will not take the mode or the owner (procfs, even
	// for root) fails rather than being used as it is.
	if err := layoutDir("/proc/sys", uid, gid, 0o700, false); err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("a mode refused: %v", err)
	}
	if err := layoutDir("/proc/sys", 4242, 4242, 0o555, false); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Fatalf("an owner refused: %v", err)
	}
	if os.Geteuid() == 0 {
		if err := layoutDir(d, 4242, 4243, 0o700, false); err != nil {
			t.Fatal(err)
		}
		var st syscall.Stat_t
		if syscall.Stat(d, &st); st.Uid != 4242 || st.Gid != 4243 {
			t.Fatalf("owner %d:%d not set right", st.Uid, st.Gid)
		}
	}
}

// TestStackStderrWholeLines: a line split across writes is logged whole,
// once its end comes, and a partial line past the bound is cut.
func TestStackStderrWholeLines(t *testing.T) {
	got := make(chan string, 8)
	w := newDropLog("ble", func(s string) { got <- s })
	w.Write([]byte("half "))
	w.Write([]byte("a line\nnext"))
	if s := <-got; s != `radio: ble: "half a line"` {
		t.Fatalf("logged %q", s)
	}
	w.Write([]byte(strings.Repeat("y", 2*dropLogLine)))
	w.Write([]byte("\n"))
	if s := <-got; s != `radio: ble: "next`+strings.Repeat("y", dropLogLine-4)+`"` {
		t.Fatalf("a long partial line: %d bytes", len(s))
	}
}

// TestPairingKeyAndBox: the pairing key is made once and read back the
// same; a key file that does not decode, or decodes to the wrong length,
// or a random source that fails, refuses; the box opens only what it
// sealed, unchanged.
func TestPairingKeyAndBox(t *testing.T) {
	dir := t.TempDir()
	st := fileStore{path: filepath.Join(dir, filePairKey)}
	k, err := pairingKey(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := pairingKey(st, strings.NewReader(""))
	if err != nil || !bytes.Equal(k.Seed(), k2.Seed()) {
		t.Fatalf("read back another key: %v", err)
	}
	if _, err := pairingKey(fileStore{path: filepath.Join(dir, "new.key")}, strings.NewReader("short")); err == nil {
		t.Fatal("a failed random source made a key")
	}
	if _, err := pairingKey(fileStore{path: filepath.Join(dir, "nodir", "x.key")}, nil); err == nil {
		t.Fatal("an unsaved key was used")
	}
	for _, bad := range []string{"not base64!\n", "AAAA\n"} {
		os.WriteFile(st.path, []byte(bad), 0o600)
		if _, err := pairingKey(st, nil); !errors.Is(err, errKeyFile) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	os.Mkdir(filepath.Join(dir, "adir"), 0o700)
	if _, err := pairingKey(fileStore{path: filepath.Join(dir, "adir")}, nil); err == nil {
		t.Fatal("an unreadable key file read")
	}
	box, _ := newSecretBox(k)
	other, _ := newSecretBox(must(pairseal.NewKey()))
	sealed, err := box.Seal([]byte("state"))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := box.Open(sealed); err != nil || string(p) != "state" {
		t.Fatalf("open: %q %v", p, err)
	}
	if _, err := other.Open(sealed); err == nil {
		t.Fatal("another box's state opened")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := box.Open(sealed); err == nil {
		t.Fatal("changed state opened")
	}
	if _, err := box.Open(sealed[:5]); err == nil {
		t.Fatal("short state opened")
	}
	if s2, _ := box.Seal([]byte("state")); bytes.Equal(s2[:12], sealed[:12]) {
		t.Fatal("a nonce repeated")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestStackMainDispatch: the daemon's binary runs a Go stack only for its
// exact arguments; anything else is the daemon.
func TestStackMainDispatch(t *testing.T) {
	if stackMain([]string{bleArg, "{}"}) == nil || stackMain([]string{thread.AdapterArg}) == nil {
		t.Fatal("a stack's arguments did not run the stack")
	}
	if err := stackMain([]string{bleArg, "{}"})(); err == nil {
		t.Fatal("a bad BLE config ran")
	}
	for _, a := range [][]string{nil, {"-state", "x"}, {thread.AdapterArg, "x"}, {"x", bleArg}} {
		if stackMain(a) != nil {
			t.Errorf("%q ran a stack", a)
		}
	}
}

// TestRunRadiosAndPairPub: a configuration whose radios do not check is
// refused before anything starts; -pair-pub prints the key the daemon
// made, and only reads: before the daemon's first start it refuses and
// writes nothing.
func TestRunRadiosAndPairPub(t *testing.T) {
	c := testConfig(t)
	c.Radios = testRadios()
	c.Radios.Bulb = "lamp"
	b, _ := json.Marshal(c)
	if _, err := parseConfig(b); err == nil || !strings.Contains(err.Error(), "radios: bulb") {
		t.Fatalf("a bad radios section: %v", err)
	}
	defer func(g func() int) { getuid = g }(getuid)
	getuid = func() int { return 4241 }
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	if err := run([]string{"-state", dir, "-pair-pub"}); err == nil || !strings.Contains(err.Error(), "no pairing key yet") {
		t.Fatalf("-pair-pub before the first start: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, filePairKey)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("-pair-pub wrote the key")
	}
	k, err := pairingKey(fileStore{path: filepath.Join(dir, filePairKey)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, w, _ := os.Pipe()
	defer func(o *os.File) { os.Stdout = o }(os.Stdout)
	os.Stdout = w
	err = run([]string{"-state", dir, "-pair-pub"})
	w.Close()
	out, _ := io.ReadAll(r)
	if err != nil || strings.TrimSpace(string(out)) != base64.StdEncoding.EncodeToString(k.Recipient().Bytes()) {
		t.Fatalf("-pair-pub: %v %q", err, out)
	}
	os.WriteFile(filepath.Join(dir, filePairKey), []byte("bad\n"), 0o600)
	if err := run([]string{"-state", dir, "-pair-pub"}); !errors.Is(err, errKeyFile) {
		t.Fatalf("-pair-pub of a bad key: %v", err)
	}
}
