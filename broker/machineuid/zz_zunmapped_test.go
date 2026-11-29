package machineuid

// REQ: IMG-guest-sockets-machine-range

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Where the kernel refuses the ACL as it does for an unmapped uid, Chmod
// sets the mode alone through its handle, and adds no ACL.
func TestARefusedACLSetsTheModeAlone(t *testing.T) {
	defer func(f func(string, string, []byte, int) error) { setxattr = f }(setxattr)
	setxattr = func(string, string, []byte, int) error { return syscall.EINVAL }
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := Chmod(dir, 0o710, Read); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o710 {
		t.Fatalf("mode %#o, want 0710", fi.Mode().Perm())
	}
	if _, err := syscall.Getxattr(dir, "system.posix_acl_access", make([]byte, 64)); err == nil {
		t.Fatal("an ACL was set although the kernel refused it")
	}
}
