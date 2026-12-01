package gvisor

// REQ: IMG-machines-rootless
//
// Under IDMap every runsc call runs in a fresh user namespace mapped to
// the machine id block, as its root, and run and restore go through the
// mount helper, which mounts the machine's root inside a mount namespace
// of its own (#6827 design §2.1, §2.2). A stand-in runsc reports what it
// runs as and what it sees. Needs root (to write a multi-id map), as the
// CI unit job runs it.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/ghbmrk/agentos/broker/machineuid"
	"github.com/ghbmrk/agentos/broker/vm"
	"golang.org/x/sys/unix"
)

// rootlessRig is a Runtime under IDMap with the built helper and a stand-in
// runsc that appends, per call, its argv[1..], uid_map, mount namespace,
// effective capabilities and its view of the machine root's mount.
func rootlessRig(t *testing.T) (*Runtime, vm.Launch, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("writing a multi-id map needs root (CI unit job)")
	}
	base := t.TempDir()
	// The machine uid reaches only what is opened to it: the rig's own
	// directories, as the machine tree will be (#6827 A2b).
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(filepath.Dir(base), 0o711)) // t.TempDir's own parent
	must(os.Chmod(base, 0o711))
	helper := filepath.Join(base, "agentos-machine-root")
	if out, err := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", helper, "github.com/ghbmrk/agentos/broker/cmd/agentos-machine-root").CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v\n%s", err, out)
	}
	m := filepath.Join(base, "m1")
	for _, d := range []string{m, m + "/lower", m + "/upper", m + "/work", m + "/root", m + "/state", m + "/report"} {
		must(os.Mkdir(d, 0o700))
		must(os.Chown(d, machineuid.UID, machineuid.UID))
	}
	must(os.WriteFile(m+"/lower/base", []byte("image"), 0o644))
	report := m + "/report/calls"
	runsc := filepath.Join(base, "runsc")
	sh := `#!/bin/sh
{ echo "argv $*"; echo "uid $(id -u)"; echo "map $(awk '{print $1, $2, $3}' /proc/self/uid_map)"
  echo "mnt $(readlink /proc/self/ns/mnt)"; grep '^CapEff' /proc/self/status
  grep " ` + m + `/root " /proc/self/mountinfo | sed 's/^/mount /'
  test -e ` + m + `/root/base && echo "sees base"; echo; } >> ` + report + "\n"
	must(os.WriteFile(runsc, []byte(sh), 0o755))
	r := &Runtime{Bin: runsc, StateDir: m + "/state", Helper: helper, IDMap: machineuid.IDMap(machineuid.UID, machineuid.Size)}
	l := vm.Launch{ID: "m1", Dir: m, Root: m + "/root", Lower: m + "/lower", Upper: m + "/upper", Work: m + "/work"}
	return r, l, report
}

func reported(t *testing.T, report string) []string {
	t.Helper()
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n\n"), "\n\n")
}

// run and restore exec runsc through the helper: as the machine block's
// root, with the overlay (userxattr, nosuid, nodev) mounted at the
// machine's root in its own mount namespace and nowhere in agentosd's. A
// later runsc call for the machine runs in the same id map with no mount
// namespace of its own.
func TestRootlessLaunchMountsInTheMachineNamespaces(t *testing.T) {
	r, l, report := rootlessRig(t)
	self, _ := os.Readlink("/proc/self/ns/mnt")
	if err := r.Start(context.Background(), l); err != nil {
		t.Fatalf("Start: %v (console %s)", err, readFile(l.Dir+"/console.log"))
	}
	if err := r.Restore(context.Background(), l, l.Dir+"/image"); err != nil {
		t.Fatal(err)
	}
	if err := r.Pause(context.Background(), l.ID); err != nil {
		t.Fatal(err)
	}
	got := reported(t, report)
	if len(got) != 3 {
		t.Fatalf("%d runsc calls, want 3:\n%s", len(got), strings.Join(got, "\n--\n"))
	}
	wantMap := "map 0 536870912 1073741824"
	for i, c := range got {
		verb := []string{" run ", " restore ", " pause "}[i]
		if !strings.Contains(c, verb) || !strings.Contains(c, "uid 0\n") || !strings.Contains(c, wantMap) {
			t.Fatalf("call %d is not runsc%sas the machine block's root:\n%s", i, verb, c)
		}
		if strings.Contains(c, "CapEff:\t0000000000000000") {
			t.Fatalf("call %d has no capability in its namespace:\n%s", i, c)
		}
		launch := i < 2
		if launch != strings.Contains(c, "mount ") || launch != strings.Contains(c, "sees base") {
			t.Fatalf("call %d: launch %v, but the root's mount is:\n%s", i, launch, c)
		}
		if launch {
			if !strings.Contains(c, " overlay overlay ") || !strings.Contains(c, "userxattr") ||
				!strings.Contains(c, "nosuid") || !strings.Contains(c, "nodev") {
				t.Fatalf("call %d: root mounted as\n%s", i, c)
			}
			if strings.Contains(c, "mnt "+self+"\n") {
				t.Fatalf("call %d ran in agentosd's mount namespace", i)
			}
		} else if !strings.Contains(c, "mnt "+self+"\n") {
			t.Fatalf("call %d has a mount namespace of its own:\n%s", i, c)
		}
	}
	if mi := readFile("/proc/self/mountinfo"); strings.Contains(mi, " "+l.Root+" ") {
		t.Fatal("the machine's root is mounted in agentosd's namespace")
	}
}

// The launch works from a process with no_new_privs set, as systemd sets
// it on a service that lacks CAP_SYS_ADMIN (#6896's filter): the id maps
// are written by the parent's CAP_SETUID and CAP_SETGID, and nothing
// rests on a setuid newuidmap or a file capability (Lens on #6896).
func TestRootlessLaunchWorksUnderNoNewPrivs(t *testing.T) {
	r, l, report := rootlessRig(t)
	done := make(chan error, 1)
	go func() {
		// The thread ends with the goroutine, so no_new_privs stays on it.
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			done <- err
			return
		}
		done <- r.Start(context.Background(), l)
	}()
	if err := <-done; err != nil {
		t.Fatalf("Start under no_new_privs: %v (console %s)", err, readFile(l.Dir+"/console.log"))
	}
	if c := reported(t, report); len(c) != 1 || !strings.Contains(c[0], "sees base") || !strings.Contains(c[0], "uid 0\n") {
		t.Fatalf("runsc under no_new_privs:\n%s", strings.Join(c, "\n--\n"))
	}
}

// IDMap keeps a caller's cgroup placement and adds the namespace; unset,
// nothing changes.
func TestInNamespaceKeepsTheCgroupFD(t *testing.T) {
	a := &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 7}
	if got := (&Runtime{}).inNamespace(a, 0); got != a {
		t.Fatal("no IDMap, yet the attributes changed")
	}
	r := &Runtime{IDMap: machineuid.IDMap(machineuid.UID, machineuid.Size)}
	got := r.inNamespace(a, syscall.CLONE_NEWNS)
	if !got.UseCgroupFD || got.CgroupFD != 7 || got.Cloneflags != syscall.CLONE_NEWUSER|syscall.CLONE_NEWNS ||
		len(got.UidMappings) != 1 || got.UidMappings[0] != r.IDMap[0] || len(got.GidMappings) != 1 || got.GidMappings[0] != r.IDMap[0] ||
		got.Credential == nil || got.Credential.Uid != 0 || got.Credential.Gid != 0 || !got.GidMappingsEnableSetgroups {
		t.Fatalf("inNamespace = %+v", got)
	}
	if a.Cloneflags != 0 || a.UidMappings != nil {
		t.Fatal("inNamespace changed its caller's attributes")
	}
	if got := r.inNamespace(nil, 0); got.Cloneflags != syscall.CLONE_NEWUSER || got.UseCgroupFD {
		t.Fatalf("inNamespace(nil) = %+v", got)
	}
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}
