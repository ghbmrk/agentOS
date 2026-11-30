package main

// REQ: NET-2, STO-4

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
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
	for _, d := range []string{tr.State, tr.Run} {
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s not laid out 0700: %v %v", d, fi, err)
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
	before, _ := os.Stat(tr.Run)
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
	if s := got.Load().(string); !strings.HasPrefix(s, "radio: ble: x") || len(s) > dropLogLine+len("radio: ble: ") {
		t.Fatalf("line %d bytes: %.40q", len(s), s)
	}
}
