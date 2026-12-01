package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ghbmrk/agentos/broker/enforcer/devsecret"
	"github.com/ghbmrk/agentos/broker/enforcer/pairseal"
	"github.com/ghbmrk/agentos/broker/enforcer/radio"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/ble"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/confine"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/thread"
)

// The radio stacks (ENF-l-b2 part b; NET-2 Confined radio stacks). The
// daemon is the radio host (radio.Host): every stack runs as its own
// user under package confine and is reached only through its command
// interface. The daemon's binary is also each stack's Go process: after
// confine.Trampoline, main hands bleArg to ble.Main and thread.AdapterArg
// to thread.Adapter. ot-daemon is the image's own binary. The Matter
// controller starts once ENF-t's Matter piece declares its stack
// (briefs/ENF-t-matter.md), and then restarts with Thread (ENF-t-2).

// bleArg is the argument the BLE stack's process is started with, before
// its configuration (ble.Main).
const bleArg = "agentos-ble-stack"

// RadioConfig is the box's radio stacks and the devices each serves, from
// the image and set-up, never the core (Config). A stack left out is not
// started, and a command for its devices fails closed (radio.ErrUnknownDevice).
type RadioConfig struct {
	BLE    *BLEStack    `json:"ble"`
	Thread *ThreadStack `json:"thread"`
	// Bulb is the enforcer-only bulb's device name, one a stack serves;
	// empty sends the light only to the log (light.go).
	Bulb string `json:"bulb"`
}

// BLEStack is the Bluetooth stack: its own user and group, BlueZ's
// adapter, and the devices it serves, each with its address and
// characteristics (ble.Device).
type BLEStack struct {
	UID     uint32       `json:"uid"`
	GID     uint32       `json:"gid"`
	Adapter string       `json:"adapter"`
	Devices []ble.Device `json:"devices"`
}

// ThreadStack is OpenThread's ot-daemon and its adapter, both as the
// Thread user. State holds the network's dataset and keys and is never
// emptied; Run holds ot-daemon's command socket and is emptied before
// every start, only through confine.Empty (radio ENF-k2-mnt-d). RCP is
// the radio's serial device, which may be a /dev/serial/by-id link: it is
// resolved at each start, since the view binds only a real path
// (radio ENF-k2-mnt-2).
type ThreadStack struct {
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Daemon string `json:"daemon"`
	RCP    string `json:"rcp"`
	Baud   int    `json:"baud"`
	State  string `json:"state"`
	Run    string `json:"run"`
}

func (r RadioConfig) check() error {
	if b := r.BLE; b != nil {
		if b.UID == 0 || b.GID == 0 {
			return errors.New("ble: the stack's user and group are its own, never root's")
		}
		if _, err := (ble.Config{Adapter: b.Adapter, Devices: b.Devices}).Arg(); err != nil {
			return err
		}
	}
	if t := r.Thread; t != nil {
		if t.UID == 0 || t.GID == 0 {
			return errors.New("thread: the stack's user and group are its own, never root's")
		}
		for _, p := range []string{t.Daemon, t.RCP, t.State, t.Run} {
			if !filepath.IsAbs(p) || filepath.Clean(p) != p {
				return fmt.Errorf("thread: %q is not an absolute clean path", p)
			}
		}
		if t.State == t.Run || t.Baud <= 0 {
			return errors.New("thread: state and run must differ, and baud be set")
		}
		if within(t.State, t.Run) || within(t.Run, t.State) {
			return errors.New("thread: state and run may not be one inside the other")
		}
		if r.BLE != nil && r.BLE.UID == t.UID {
			return errors.New("thread and ble share a user: each stack has its own")
		}
	}
	// No stack runs as the enforcer's own user or group: its secret would
	// then be released to the enforcer, and it would own the enforcer's
	// files.
	uid, gid := enforcerIDs()
	for _, ids := range r.ids() {
		if ids[0] == uid || ids[1] == gid {
			return errors.New("a stack's user or group is the enforcer's own")
		}
	}
	if _, err := radio.NewHost(radio.Config{Devices: r.devices(), Notify: func(radio.Notification) {}, Log: func(string) {}}); err != nil {
		return err
	}
	if r.Bulb != "" && !slices.ContainsFunc(r.devices(), func(d radio.Device) bool { return d.Name == r.Bulb }) {
		return fmt.Errorf("bulb %q is no stack's device", r.Bulb)
	}
	return nil
}

// enforcerIDs is the daemon's own user and group; a test replaces it.
var enforcerIDs = func() (uid, gid uint32) { return uint32(os.Geteuid()), uint32(os.Getegid()) }

// ids is each configured stack's user and group.
func (r RadioConfig) ids() [][2]uint32 {
	var ids [][2]uint32
	if r.BLE != nil {
		ids = append(ids, [2]uint32{r.BLE.UID, r.BLE.GID})
	}
	if r.Thread != nil {
		ids = append(ids, [2]uint32{r.Thread.UID, r.Thread.GID})
	}
	return ids
}

// within reports whether path is inside dir.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../") && rel != "."
}

// devices is what the radio host serves: each BLE device with its
// characteristics, and Thread's one device, its network.
func (r RadioConfig) devices() []radio.Device {
	var ds []radio.Device
	if r.BLE != nil {
		for _, d := range r.BLE.Devices {
			chars := make([]string, 0, len(d.Chars))
			for c := range d.Chars {
				chars = append(chars, c)
			}
			slices.Sort(chars)
			ds = append(ds, radio.Device{Name: d.Name, Stack: radio.StackBLE, Chars: chars})
		}
	}
	if r.Thread != nil {
		ds = append(ds, radio.Device{Name: thread.Network, Stack: radio.StackThread})
	}
	return ds
}

// process is the process that drives device, for the device-secret store
// (devsecret.Config.Process): its stack's own user. A device no stack
// serves has none, so its secret goes to nobody.
func (r RadioConfig) process(device string) (devsecret.Peer, bool) {
	if r.BLE != nil && slices.ContainsFunc(r.BLE.Devices, func(d ble.Device) bool { return d.Name == device }) {
		return devsecret.Peer{UID: r.BLE.UID}, true
	}
	if r.Thread != nil && device == thread.Network {
		return devsecret.Peer{UID: r.Thread.UID}, true
	}
	return devsecret.Peer{}, false
}

// newRadioHost is the radio host for cfg's devices. A notification is
// logged by device and characteristic only: its bytes are the device's.
func newRadioHost(r RadioConfig, logf func(string)) (*radio.Host, error) {
	return radio.NewHost(radio.Config{Devices: r.devices(), Log: logf,
		Notify: func(n radio.Notification) { logf("radio: notification from " + n.Device + " " + n.Char) }})
}

// stacks starts each configured stack, attaches it to the host, and
// starts it again when it exits, until closed.
type stacks struct {
	cfg   RadioConfig
	host  *radio.Host
	self  string // the daemon's binary, each Go stack's process
	logf  func(string)
	start func(confine.Spec) (stackProcess, *os.File, error)
	// The loop's seams: host.Attach, time.Now and sleep in production.
	attach func(radio.Stack, radio.Proc, radio.Conn) error
	now    func() time.Time
	sleep  func(context.Context, time.Duration) bool

	lmu  sync.Mutex
	logs map[string]io.Writer // each process's stderr, kept across restarts

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// Restart backoff: a stack that keeps failing is tried again at most
// once a minute, and every try is logged.
const (
	stackRetryMin = time.Second
	stackRetryMax = time.Minute
	stackStable   = time.Minute // up this long, a stack's backoff starts again
)

// stackProcess is one started process (*confine.Proc).
type stackProcess interface {
	Pid() int
	Stop() error
	Wait() error
}

// confineStart is confine.Start, holding its process as a stackProcess.
func confineStart(sp confine.Spec) (stackProcess, *os.File, error) {
	p, f, err := confine.Start(sp)
	if err != nil {
		return nil, nil, err
	}
	return p, f, nil
}

// startStacks starts every configured stack under host, each process
// through start (confineStart).
func startStacks(r RadioConfig, host *radio.Host, logf func(string), start func(confine.Spec) (stackProcess, *os.File, error)) (*stacks, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &stacks{cfg: r, host: host, self: self, logf: logf, start: start, cancel: cancel, logs: map[string]io.Writer{},
		attach: host.Attach, now: time.Now, sleep: sleep}
	if r.BLE != nil {
		s.run(ctx, radio.StackBLE, s.startBLE)
	}
	if r.Thread != nil {
		s.run(ctx, radio.StackThread, s.startThread)
	}
	return s, nil
}

// run keeps stack st running: start it, attach its interface, wait for it
// to exit, and start it again after a backoff. The backoff doubles from
// stackRetryMin to stackRetryMax on every start that fails or exits, and
// goes back to stackRetryMin only after a stack stayed up stackStable, so
// a stack that crashes as soon as it starts (bad radio settings, or input
// from anyone in radio range) is retried at most once a minute, not
// flooding the log (UX fix-list on #6955).
func (s *stacks) run(ctx context.Context, st radio.Stack, start func() (stackProc, *os.File, error)) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		wait := stackRetryMin
		for ctx.Err() == nil {
			p, conn, err := start()
			if err == nil {
				if err = s.attach(st, p, conn); err != nil {
					p.Stop()
				}
			}
			if err != nil {
				s.logf(fmt.Sprintf("radio: %s stack did not start: %v", st, err))
			} else {
				up := s.now()
				select {
				case <-p.Exited():
				case <-ctx.Done():
					p.Stop()
					return
				}
				p.Stop()
				if s.now().Sub(up) >= stackStable {
					wait = stackRetryMin
				}
				s.logf(fmt.Sprintf("radio: %s stack exited; starting it again in %v", st, wait))
			}
			if !s.sleep(ctx, wait) {
				return
			}
			wait = min(2*wait, stackRetryMax)
		}
	}()
}

// stackProc is a started stack as run holds it (*procSet).
type stackProc interface {
	radio.Proc
	Exited() <-chan struct{}
}

// sleep waits d, or until ctx ends (false).
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// close stops every stack and returns once each has been reaped.
func (s *stacks) close() {
	if s == nil {
		return
	}
	s.cancel()
	s.wg.Wait()
}

// stderr is the named process's standard error, one per name for the
// daemon's lifetime, so a restart starts no new drain.
func (s *stacks) stderr(name string) io.Writer {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	if s.logs[name] == nil {
		s.logs[name] = newDropLog(name, s.logf)
	}
	return s.logs[name]
}

func (s *stacks) startBLE() (stackProc, *os.File, error) {
	b := s.cfg.BLE
	arg, err := (ble.Config{Adapter: b.Adapter, Devices: b.Devices}).Arg()
	if err != nil {
		return nil, nil, err
	}
	p, conn, err := s.start(confine.Spec{Profile: confine.BLE(b.UID, b.GID), Path: s.self,
		Args: []string{bleArg, arg}, Stderr: s.stderr("ble"), Self: s.self})
	if err != nil {
		return nil, nil, err
	}
	return newProcSet(p), conn, nil
}

// startThread lays out Thread's directories, then starts ot-daemon and
// its adapter, whose interface is the stack's link; the set stops both.
func (s *stacks) startThread() (stackProc, *os.File, error) {
	t := s.cfg.Thread
	// State is the Thread user's alone. Run is the Thread user's with the
	// enforcer's group, 0770, so the enforcer empties it through its group
	// rather than CAP_DAC_OVERRIDE (ENF-l-25).
	if err := layoutDir(t.State, t.UID, t.GID, 0o700, false); err != nil {
		return nil, nil, err
	}
	if err := layoutDir(t.Run, t.UID, uint32(os.Getegid()), 0o770, true); err != nil {
		return nil, nil, err
	}
	rcp, err := filepath.EvalSymlinks(t.RCP)
	if err != nil {
		return nil, nil, err
	}
	spec, err := confine.Thread(t.UID, t.GID, t.State, t.Run, rcp, t.Daemon, thread.DaemonArgs(t.Baud, false))
	if err != nil {
		return nil, nil, err
	}
	spec.Stderr, spec.Self = s.stderr("ot-daemon"), s.self
	d, dconn, err := s.start(spec)
	if err != nil {
		return nil, nil, err
	}
	dconn.Close() // ot-daemon speaks to its adapter, not to the host
	a, conn, err := s.start(confine.Spec{Profile: confine.ThreadAdapter(t.UID, t.GID, t.Run), Path: s.self,
		Args: []string{thread.AdapterArg}, Dir: t.Run, Stderr: s.stderr("thread-adapter"), Self: s.self})
	if err != nil {
		d.Stop()
		return nil, nil, err
	}
	return newProcSet(a, d), conn, nil
}

// procSet is one stack's processes as the host holds them (radio.Proc):
// the first is the one whose interface the host attaches, and Stop stops
// every one. exited closes once any of them has exited, so the stack is
// started again whole.
type procSet struct {
	procs  []stackProcess
	exited chan struct{}
}

func newProcSet(ps ...stackProcess) *procSet {
	s := &procSet{procs: ps, exited: make(chan struct{})}
	var once sync.Once
	for _, p := range ps {
		go func() { p.Wait(); once.Do(func() { close(s.exited) }) }()
	}
	return s
}

func (s *procSet) Pid() int { return s.procs[0].Pid() }

func (s *procSet) Exited() <-chan struct{} { return s.exited }

func (s *procSet) Stop() error {
	var errs []error
	for _, p := range s.procs {
		errs = append(errs, p.Stop())
	}
	return errors.Join(errs...)
}

// layoutDir makes a stack's directory with mode, owner and group, and,
// with empty, removes everything in it through confine.Empty, which
// follows no link and keeps the directory's inode. The directory is
// opened with no link in any component (openat2 RESOLVE_NO_SYMLINKS), so
// a path that is or passes through a link is refused rather than followed
// or replaced (radio ENF-k2-mnt-d). It changes mode, then owner, and only
// when they differ, so it needs CAP_CHOWN alone: never CAP_FOWNER, which
// a mode change on a directory the stack already owns would take, nor
// CAP_DAC_OVERRIDE (ENF-l-24).
func layoutDir(dir string, uid, gid uint32, mode uint32, empty bool) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{
		// O_PATH: the stack's own directory may be unreadable to the
		// enforcer (state, 0700), which needs only its inode here.
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return fmt.Errorf("radio: %s: %w", dir, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&0o7777 != mode {
		// fchmod refuses an O_PATH descriptor; its /proc link names this
		// very inode, whatever the path now holds.
		if err := unix.Chmod("/proc/self/fd/"+strconv.Itoa(fd), mode); err != nil {
			return fmt.Errorf("radio: %s: mode: %w", dir, err)
		}
	}
	if st.Uid != uid || st.Gid != gid {
		if err := unix.Fchownat(fd, "", int(uid), int(gid), unix.AT_EMPTY_PATH); err != nil {
			return fmt.Errorf("radio: %s: owner: %w", dir, err)
		}
	}
	if empty {
		return confine.Empty(dir)
	}
	return nil
}

// dropLog is a stack's standard error: whole lines to the daemon's log,
// through a bounded queue that drops when full, so a stack that writes
// without end never blocks its own reap (radio ENF-k-11).
type dropLog struct {
	name string
	q    chan string
	mu   sync.Mutex
	part []byte
}

const (
	dropLogLines = 64
	dropLogLine  = 512 // a longer line is cut
)

func newDropLog(name string, logf func(string)) io.Writer {
	l := &dropLog{name: name, q: make(chan string, dropLogLines)}
	go func() {
		for s := range l.q {
			logf(s)
		}
	}()
	return l
}

func (l *dropLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(b)
	for len(b) > 0 {
		i := slices.Index(b, '\n')
		if i < 0 {
			l.part = append(l.part, b[:min(len(b), dropLogLine-len(l.part))]...)
			break
		}
		line := append(l.part, b[:min(i, dropLogLine-len(l.part))]...)
		l.part, b = nil, b[i+1:]
		select {
		// Quoted: the stack is untrusted, so no control byte of its
		// reaches the log as itself.
		case l.q <- "radio: " + l.name + ": " + strconv.Quote(string(line)):
		default: // full: dropped
		}
	}
	return n, nil
}

// The device secrets' state files (ENF-l-b2 part b).
const (
	filePairKey = "pairing.key"    // the pairing key safety-list devices' secrets are sealed to (pairseal)
	fileSecrets = "secrets.sealed" // devsecret.Store's state, sealed (secretBox)
)

// pairingKey is the enforcer's pairing key (pairseal.Key), which a
// safety-list device's secret is sealed to: made on first start and kept
// in the state directory (mode 0600), as the channel key is.
func pairingKey(store fileStore, r io.Reader) (*pairseal.Key, error) {
	b, err := store.Load()
	if err != nil {
		return nil, err
	}
	if b != nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, errKeyFile
		}
		k, err := pairseal.KeyFromSeed(seed)
		if err != nil {
			return nil, errKeyFile
		}
		return k, nil
	}
	if r == nil {
		r = rand.Reader
	}
	seed := make([]byte, pairseal.SeedLen)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, err
	}
	k, err := pairseal.KeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	if err := store.Save([]byte(base64.StdEncoding.EncodeToString(k.Seed()) + "\n")); err != nil {
		return nil, err
	}
	return k, nil
}

// secretBox seals the device-secret store's state (devsecret.Box) with
// AES-256-GCM under a key derived from the pairing key's seed, so a state
// file changed, or another box's, does not open (devsecret ENF-r-9). It
// guards the file's integrity, not its secrecy from root: the state
// directory is the enforcer's sealed store (ENF-l-3).
type secretBox struct{ aead cipher.AEAD }

func newSecretBox(k *pairseal.Key) (secretBox, error) {
	seed := k.Seed()
	defer clear(seed)
	h := sha256.Sum256(append([]byte("agentos-enforcer devsecret box v1\x00"), seed...))
	defer clear(h[:])
	b, err := aes.NewCipher(h[:])
	if err != nil {
		return secretBox{}, err
	}
	g, err := cipher.NewGCM(b)
	return secretBox{g}, err
}

func (b secretBox) Seal(plain []byte) ([]byte, error) {
	n := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return b.aead.Seal(n, n, plain, nil), nil
}

func (b secretBox) Open(sealed []byte) ([]byte, error) {
	ns := b.aead.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("sealed state too short")
	}
	return b.aead.Open(nil, sealed[:ns], sealed[ns:], nil)
}
