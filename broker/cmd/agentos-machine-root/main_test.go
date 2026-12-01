package main

// REQ: IMG-machines-rootless

import (
	"errors"
	"fmt"
	"slices"
	"syscall"
	"testing"
)

type call struct {
	source, target, fstype string
	flags                  uintptr
	data                   string
}

// The helper makes every mount private, then mounts the overlay nosuid and
// nodev at the root, then execs runsc with its arguments, in that order.
func TestTheHelperMountsPrivatelyThenExecsRunsc(t *testing.T) {
	var calls []call
	var argv0 string
	var argv []string
	errExec := errors.New("exec")
	err := run([]string{"/m/root", "lowerdir=/l,userxattr", "/usr/bin/runsc", "--root", "/s", "run", "m1_"},
		func(s, tg, f string, fl uintptr, d string) error {
			calls = append(calls, call{s, tg, f, fl, d})
			return nil
		},
		func(a0 string, a []string) error { argv0, argv = a0, a; return errExec })
	if !errors.Is(err, errExec) {
		t.Fatalf("run = %v", err)
	}
	want := []call{
		{"", "/", "", syscall.MS_REC | syscall.MS_PRIVATE, ""},
		{"overlay", "/m/root", "overlay", syscall.MS_NOSUID | syscall.MS_NODEV, "lowerdir=/l,userxattr"},
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("mounts %+v, want %+v", calls, want)
	}
	if argv0 != "/usr/bin/runsc" || !slices.Equal(argv, []string{"/usr/bin/runsc", "--root", "/s", "run", "m1_"}) {
		t.Fatalf("exec %q %q", argv0, argv)
	}
	if !slices.Equal(runscEnv, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}) {
		t.Fatalf("runsc's environment %q, want the fixed PATH alone", runscEnv)
	}
}

// A failed mount execs nothing: runsc never serves a root that is not the
// machine's overlay, and no mount leaks out of a namespace left shared.
func TestAFailedMountExecsNothing(t *testing.T) {
	for fail := 0; fail < 2; fail++ {
		n := 0
		execd := false
		err := run([]string{"/r", "o", "/runsc"},
			func(string, string, string, uintptr, string) error {
				n++
				if n-1 == fail {
					return syscall.EPERM
				}
				return nil
			},
			func(string, []string) error { execd = true; return nil })
		if !errors.Is(err, syscall.EPERM) || execd || n != fail+1 {
			t.Fatalf("mount %d failed: run = %v, exec'd %v after %d mounts", fail, err, execd, n)
		}
	}
}

// Missing or empty arguments are refused before any mount.
func TestTheHelperRefusesShortArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"/r"}, {"/r", "o"}, {"", "o", "/runsc"}, {"/r", "", "/runsc"}, {"/r", "o", ""}} {
		err := run(args,
			func(string, string, string, uintptr, string) error { return fmt.Errorf("mounted with %q", args) },
			func(string, []string) error { return fmt.Errorf("exec'd with %q", args) })
		if err == nil || err.Error()[:6] != "usage:" {
			t.Errorf("%q: %v", args, err)
		}
	}
}
