// Command agentos-machine-root mounts a machine's root and execs runsc,
// inside the machine's own user and mount namespaces (#6827 design §2.2).
// agentosd starts it for runsc's run and restore only, in a fresh user
// namespace mapped to the machine id block (machineuid) and a fresh mount
// namespace, as that namespace's root:
//
//	agentos-machine-root ROOT OVERLAY-OPTIONS RUNSC [RUNSC-ARGS...]
//
// It makes every mount in its namespace private, so nothing it mounts
// reaches agentosd's namespace or any other; mounts OVERLAY-OPTIONS
// (overlay.MountOptions, userxattr among them) at ROOT, nosuid and nodev;
// and execs RUNSC with RUNSC-ARGS and a fixed PATH as its whole
// environment. Its capability
// is its user namespace's alone, so the mount cannot pass the machine's
// disk quota (RES-4) and an escapee lands as the machine uid, not as root.
// It reads nothing else and keeps no state.
package main

import (
	"fmt"
	"os"
	"syscall"
)

func main() {
	if err := run(os.Args[1:], mount, execRunsc); err != nil {
		fmt.Fprintln(os.Stderr, "agentos-machine-root:", err)
		os.Exit(1)
	}
}

// execRunsc replaces the helper with runsc, with runscEnv alone.
func execRunsc(argv0 string, argv []string) error { return syscall.Exec(argv0, argv, runscEnv) }

// mount is syscall.Mount; a test records the calls.
var mount = syscall.Mount

// run makes the mounts and execs runsc; it returns only on failure.
func run(args []string, mount func(source, target, fstype string, flags uintptr, data string) error, exec func(argv0 string, argv []string) error) error {
	if len(args) < 3 || args[0] == "" || args[1] == "" || args[2] == "" {
		return fmt.Errorf("usage: agentos-machine-root ROOT OVERLAY-OPTIONS RUNSC [RUNSC-ARGS...]")
	}
	root, opts, runsc := args[0], args[1], args[2]
	if err := mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make / private: %w", err)
	}
	if err := mount("overlay", root, "overlay", syscall.MS_NOSUID|syscall.MS_NODEV, opts); err != nil {
		return fmt.Errorf("mount %s: %w", root, err)
	}
	return fmt.Errorf("exec %s: %w", runsc, exec(runsc, args[2:]))
}

// runscEnv is all of runsc's environment, as gvisor gives runsc directly:
// a fixed PATH, and nothing of agentosd's.
var runscEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
