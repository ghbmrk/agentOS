package main

// REQ: NET-2, STO-4

import (
	"context"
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
			Chars: map[string]string{"bolt": "00002a9f-0000-1000-8000-00805f9b34fb"}}}},
		Thread: &ThreadStack{UID: 2002, GID: 2002, Daemon: "/usr/sbin/ot-daemon", RCP: "/dev/ttyACM0", Baud: 460800,
			State: "/var/lib/agentos-enforcer/thread", Run: "/run/agentos-enforcer/thread"},
	}
}

// TestRadioConfigChecked: a stack as root, two stacks sharing a user, a
// relative path or a bulb no stack serves fails the start. Catches a
// config that hands two stacks one user, so a secret released to one
// reaches the other.
func TestRadioConfigChecked(t *testing.T) {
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
		"run in state":   func(r *RadioConfig) { r.Thread.Run = r.Thread.State + "/x/run" },
		"state in run":   func(r *RadioConfig) { r.Thread.State = r.Thread.Run + "/state" },
		"enforcer user":  func(r *RadioConfig) { r.BLE.UID = uint32(os.Geteuid()) },
		"enforcer group": func(r *RadioConfig) { r.Thread.GID = uint32(os.Getegid()) },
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
	if ds := r.devices(); len(ds) != 2 || ds[0].Stack != radio.StackBLE || !slices.Equal(ds[0].Chars, []string{"bolt"}) ||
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
		start: func(sp confine.Spec) (*confine.Proc, *os.File, error) {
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
