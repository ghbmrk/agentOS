package machineuid

// REQ: IMG-guest-sockets-machine-range, IMG-machines-rootless

import (
	"errors"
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
	defer func(f func(uint32) bool) { mapped = f }(mapped)
	mapped = func(uint32) bool { return false }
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

// Where this namespace maps the machine uid, the kernel's EINVAL is a real
// failure and Chmod returns it: a fallback there would drop every grant in
// silence under a later PrivateUsers= (Security on #6838). Every other
// errno fails whether or not the uid is mapped.
func TestARefusedACLFailsWhereTheMachineUIDIsMapped(t *testing.T) {
	defer func(f func(string, string, []byte, int) error) { setxattr = f }(setxattr)
	defer func(f func(uint32) bool) { mapped = f }(mapped)
	for _, c := range []struct {
		errno  syscall.Errno
		mapped bool
	}{{syscall.EINVAL, true}, {syscall.EPERM, false}, {syscall.EOPNOTSUPP, false}, {syscall.EPERM, true}} {
		setxattr = func(string, string, []byte, int) error { return c.errno }
		mapped = func(uint32) bool { return c.mapped }
		dir := filepath.Join(t.TempDir(), "d")
		if err := os.Mkdir(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		err := Chmod(dir, 0o710, Read)
		if !errors.Is(err, c.errno) {
			t.Fatalf("%v, mapped %v: Chmod returned %v", c.errno, c.mapped, err)
		}
		if fi, _ := os.Lstat(dir); fi.Mode().Perm() == 0o710 {
			t.Fatalf("%v, mapped %v: the mode was set alone", c.errno, c.mapped)
		}
	}
}

// covers reads a uid_map's outside ranges, ends exclusive.
func TestCoversReadsTheUIDMap(t *testing.T) {
	for _, c := range []struct {
		m    string
		id   uint32
		want bool
	}{
		{"         0          0 4294967295\n", UID, true},
		{"0 0 1\n", UID, false},
		{"0 1000 1\n", UID, false},
		{"0 536870912 1\n", UID, true},
		{"0 536870911 1\n", UID, false},
		{"0 536870913 5\n", UID, false},
		{"0 0 536870912\n", UID, false},
		{"0 0 536870913\n", UID, true},
		{"0 0 1\n1 536870912 1\n", UID, true},
		{"", UID, false},
		{"garbage line\n", UID, false},
	} {
		if got := covers(c.m, c.id); got != c.want {
			t.Errorf("covers(%q, %#x) = %v, want %v", c.m, c.id, got, c.want)
		}
	}
	if !mapped(uint32(os.Getuid())) {
		t.Error("this process's own uid reads as unmapped")
	}
}

// IDMap maps inside 0 to the base, and the machine block clears every id
// below it and fits in 32 bits.
func TestIDMapIsTheMachineBlock(t *testing.T) {
	m := IDMap(UID, Size)
	if len(m) != 1 || m[0].ContainerID != 0 || m[0].HostID != UID || m[0].Size != Size {
		t.Fatalf("IDMap(UID, Size) = %+v", m)
	}
	if UID < 0x80000 || uint64(UID)+Size > 0x6fffffff+1 {
		t.Fatalf("machine block %#x+%#x leaves systemd's container range", UID, Size)
	}
}
