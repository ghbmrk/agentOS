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

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("connecting as another uid needs root")
	}
}

// A sign-in route stays the clerk's 0700 and lets the machine uid, which
// the sign-in machine's gofer connects as, list it and reach the clerk's
// endpoint in it, and still passes its check.
func TestASignInRouteGrantsTheMachineUIDAlone(t *testing.T) {
	h := newSignInHost(t, newSignInBox(func(string) string { return "" }), nil)
	route, err := h.Route("g1")
	if err != nil {
		t.Fatal(err)
	}
	wantACL(t, route, 0o700, machineuid.Read)
	if err := checkRoute(route, h.UID); err != nil {
		t.Fatalf("a granted route fails its check: %v", err)
	}
}

// As root: through the route agentosd made, the machine uid connects to
// an endpoint the clerk serves 0666 (its peer check names whom it serves);
// another unprivileged uid does not reach it.
func TestOnlyTheMachineUIDReachesTheSignInEndpoint(t *testing.T) {
	needRoot(t)
	h := newSignInHost(t, newSignInBox(func(string) string { return "" }), nil)
	// t.TempDir's own parent is 0700.
	if err := os.Chmod(filepath.Dir(filepath.Dir(h.Routes)), 0o711); err != nil {
		t.Fatal(err)
	}
	route, err := h.Route("g1")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(route, "route.sock")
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
