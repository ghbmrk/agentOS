package machineuid_test

// REQ: IMG-guest-sockets-machine-range

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ghbmrk/agentos/broker/machineuid"
	"golang.org/x/sys/unix"
)

// granted decodes path's access ACL on its own: the mode it gives the
// owner, the owning group (through the mask) and others, and what it
// grants the machine uid. Any other named entry is an error.
func granted(path string) (os.FileMode, uint16, error) {
	b := make([]byte, 256)
	n, err := unix.Lgetxattr(path, "system.posix_acl_access", b)
	if err != nil {
		return 0, 0, err
	}
	var own, grp, oth, msk, perm uint16
	named := 0
	for e := b[4:n]; len(e) > 0; e = e[8:] {
		tag, p, id := binary.LittleEndian.Uint16(e), binary.LittleEndian.Uint16(e[2:]), binary.LittleEndian.Uint32(e[4:])
		switch {
		case tag == 0x01:
			own = p
		case tag == 0x04:
			grp = p
		case tag == 0x10:
			msk = p
		case tag == 0x20:
			oth = p
		case tag == 0x02 && id == machineuid.UID:
			perm, named = p, named+1
		default:
			return 0, 0, fmt.Errorf("ACL names tag %#x id %d", tag, id)
		}
	}
	if named != 1 || binary.LittleEndian.Uint32(b) != 2 {
		return 0, 0, fmt.Errorf("ACL % x names the machine uid %d times", b[:n], named)
	}
	return os.FileMode(own<<6 | (grp&msk)<<3 | oth), perm & msk, nil
}

// connectAs connects to path with uid as its file system uid and gid, on
// a thread that ends with it.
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

// Chmod sets exactly the mode asked and one entry for the machine uid, on
// a directory and on a socket, replacing what the path had.
func TestChmodGrantsTheMachineUIDAndKeepsTheMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mode os.FileMode
		perm uint16
	}{{0o700, machineuid.Read}, {0o751, machineuid.Traverse}, {0o640, machineuid.Connect}, {0o700, machineuid.Traverse}} {
		if err := machineuid.Chmod(dir, c.mode, c.perm); err != nil {
			t.Fatal(err)
		}
		if m, p, err := granted(dir); err != nil || m != c.mode || p != c.perm {
			t.Fatalf("%#o %o: granted %#o %o %v", c.mode, c.perm, m, p, err)
		}
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		// The mode bits' group is the ACL's mask: the group's bits with
		// the machine uid's.
		if want := c.mode | os.FileMode(c.perm)<<3; fi.Mode().Perm() != want {
			t.Fatalf("mode bits %#o, want %#o", fi.Mode().Perm(), want)
		}
	}
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := machineuid.Chmod(sock, 0o600, machineuid.Connect); err != nil {
		t.Fatal(err)
	}
	if m, p, err := granted(sock); err != nil || m != 0o600 || p != machineuid.Connect {
		t.Fatalf("socket: granted %#o %o %v", m, p, err)
	}
}

// Chmod does not follow a link: the link's target keeps no ACL.
func TestChmodFollowsNoLink(t *testing.T) {
	d := t.TempDir()
	target, link := filepath.Join(d, "t"), filepath.Join(d, "l")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := machineuid.Chmod(link, 0o700, machineuid.Read); err == nil {
		t.Fatal("Chmod set an ACL through a link")
	}
	if _, _, err := granted(target); err == nil {
		t.Fatal("the link's target got an ACL")
	}
}

// As root: the machine uid connects to a socket Chmod granted it, in a
// directory granted Read under one granted Traverse, and another
// unprivileged uid does not; neither does the machine uid without them.
func TestOnlyTheMachineUIDConnects(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("connecting as another uid needs root")
	}
	top, err := os.MkdirTemp("", "mu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(top) })
	dir := filepath.Join(top, "m")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		path string
		mode os.FileMode
		perm uint16
	}{{top, 0o700, machineuid.Traverse}, {dir, 0o700, machineuid.Read}, {sock, 0o600, machineuid.Connect}} {
		if err := connectAs(sock, machineuid.UID); !errors.Is(err, unix.EACCES) {
			t.Fatalf("machine uid before %s's grant: %v, want EACCES", step.path, err)
		}
		if err := machineuid.Chmod(step.path, step.mode, step.perm); err != nil {
			t.Fatal(err)
		}
	}
	if err := connectAs(sock, machineuid.UID); err != nil {
		t.Fatalf("machine uid: %v", err)
	}
	for _, uid := range []int{machineuid.UID + 1, 65534, 1000} {
		if err := connectAs(sock, uid); !errors.Is(err, unix.EACCES) {
			t.Fatalf("uid %d: %v, want EACCES", uid, err)
		}
	}
	if err := connectAs(sock, 0); err != nil {
		t.Fatalf("root: %v", err)
	}
}
