package main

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

// machineUIDReachesTheEndpoint fails t unless, through route, the machine
// uid connects to an endpoint served 0666 as the clerk serves it (its peer
// check names whom it serves) and no other unprivileged uid reaches it.
// It needs root.
func machineUIDReachesTheEndpoint(t *testing.T, route string) {
	t.Helper()
	// t.TempDir's own parent is 0700.
	if err := os.Chmod(filepath.Dir(filepath.Dir(filepath.Dir(route))), 0o711); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(route, "s") // short: a socket path is at most 107 bytes
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	onlyTheMachineUIDConnects(t, sock)
}
