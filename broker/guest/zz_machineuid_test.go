package guest

// REQ: IMG-guest-sockets-machine-range

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ghbmrk/agentos/broker/machineuid"
	"golang.org/x/sys/unix"
)

// wantACL fails t unless path holds exactly the access ACL
// machineuid.Chmod(path, mode, perm) sets.
func wantACL(t *testing.T, path string, mode os.FileMode, perm uint16) {
	t.Helper()
	b := make([]byte, 256)
	n, err := unix.Lgetxattr(path, "system.posix_acl_access", b)
	if err != nil || !bytes.Equal(b[:n], machineuid.ACL(mode, perm)) {
		t.Fatalf("%s: ACL % x, %v; want machineuid.Chmod's for %#o, %o", path, b[:max(n, 0)], err, mode, perm)
	}
}

// connectAs connects to path with uid as its file system uid and gid, as
// a machine's gofer would, on a thread that ends with it.
func connectAs(path string, uid int) error {
	out := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends here
		unix.Setfsgid(uid)
		unix.Setfsuid(uid)
		c, err := net.Dial("unix", path)
		if err == nil {
			c.Close()
		}
		out <- err
	}()
	return <-out
}

// onlyTheMachineUIDConnects fails t unless the machine uid connects to
// sock and other unprivileged uids are refused. It needs root.
func onlyTheMachineUIDConnects(t *testing.T, sock string) {
	t.Helper()
	if err := connectAs(sock, machineuid.UID); err != nil {
		t.Fatalf("machine uid: %v", err)
	}
	for _, uid := range []int{machineuid.UID + 1, 65534} {
		if err := connectAs(sock, uid); !errors.Is(err, unix.EACCES) {
			t.Fatalf("uid %d: %v, want EACCES", uid, err)
		}
	}
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("connecting as another uid needs root")
	}
}

func openMachineSocket(t *testing.T, top string) (*Plane, string, string) {
	t.Helper()
	p, err := New(Config{Dir: filepath.Join(top, "guests"), Machines: newMachines()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Shutdown)
	dir, err := p.Open("m1")
	if err != nil {
		t.Fatal(err)
	}
	return p, dir, filepath.Join(dir, Socket)
}

// The plane's directory lets the machine uid pass, the machine's own
// directory lets it list, and its socket lets it connect; owner and modes
// are root's 0700 and 0600, so no other uid or group gains anything.
func TestThePlaneGrantsTheMachineUIDItsSocketAlone(t *testing.T) {
	top := t.TempDir()
	_, dir, sock := openMachineSocket(t, top)
	wantACL(t, filepath.Join(top, "guests"), 0o700, machineuid.Traverse)
	wantACL(t, dir, 0o700, machineuid.Read)
	wantACL(t, sock, 0o600, machineuid.Connect)
}

// A grant that fails closes the machine's socket and opens nothing; the
// next Open serves.
func TestAFailedGrantOpensNoSocket(t *testing.T) {
	p, err := New(Config{Dir: filepath.Join(t.TempDir(), "guests"), Machines: newMachines()})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Shutdown()
	defer func(g func(string, os.FileMode, uint16) error) { grant = g }(grant)
	grant = func(path string, mode os.FileMode, perm uint16) error {
		if filepath.Base(path) == Socket {
			return errors.New("no ACL here")
		}
		return machineuid.Chmod(path, mode, perm)
	}
	dir, err := p.Open("m1")
	if err == nil || dir != "" {
		t.Fatalf("Open with a failed grant: %q, %v", dir, err)
	}
	if _, err := os.Lstat(filepath.Join(p.cfg.Dir, "m1", Socket)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the failed Open left its socket: %v", err)
	}
	grant = machineuid.Chmod
	if _, err := p.Open("m1"); err != nil {
		t.Fatal(err)
	}
	if c, err := net.Dial("unix", filepath.Join(p.cfg.Dir, "m1", Socket)); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
}

// As root: the machine uid connects to the plane's socket; another
// unprivileged uid does not.
func TestOnlyTheMachineUIDConnectsToThePlane(t *testing.T) {
	needRoot(t)
	top, err := os.MkdirTemp("", "gp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(top) })
	if err := os.Chmod(top, 0o711); err != nil {
		t.Fatal(err)
	}
	_, _, sock := openMachineSocket(t, top)
	onlyTheMachineUIDConnects(t, sock)
}
