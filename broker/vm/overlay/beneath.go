package overlay

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"syscall"
)

// A machine escapee may own its layer and swap any directory in it for a
// symlink while the broker works there (IMG-layer-ops-beneath, #6834). So
// every operation on a layer resolves paths from a handle on the layer,
// one component at a time with O_NOFOLLOW, and acts through directory
// handles (*at calls, or a handle's /proc/self/fd name, which resolves to
// the handle's own entry whatever its path now is). That is the effect of
// openat2's RESOLVE_BENEATH and RESOLVE_NO_SYMLINKS with the standard
// library alone (ARC-2). os.Root is not used: it follows a symlink that
// stays inside the root, and has no xattr or mknod calls.

// atSymlinkNoFollow is AT_SYMLINK_NOFOLLOW, which package syscall does not
// name on Linux.
const atSymlinkNoFollow = 0x100

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

// fdPath names entry name in the directory behind handle fd, or with
// name "" the handle's own entry.
func fdPath(fd int, name string) string {
	p := "/proc/self/fd/" + strconv.Itoa(fd)
	if name != "" {
		p += "/" + name
	}
	return p
}

// missing reports an error that means a component is not there as a
// directory: absent, a symlink, or another kind.
func missing(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR)
}

// beneath opens the directory parts names beneath directory handle root.
// ok is false when a component is missing, a symlink or not a directory.
func beneath(root int, parts []string) (fd int, ok bool, err error) {
	cur, err := syscall.Openat(root, ".", dirFlags, 0)
	if err != nil {
		return -1, false, err
	}
	for _, c := range parts {
		next, err := syscall.Openat(cur, c, dirFlags, 0)
		syscall.Close(cur)
		if missing(err) {
			return -1, false, nil
		}
		if err != nil {
			return -1, false, err
		}
		cur = next
	}
	return cur, true, nil
}

// parentOf opens the directory holding rel beneath layer root and returns
// it with rel's last name. ok is false when root or a parent is missing,
// a symlink or not a directory.
func parentOf(root, rel string) (dir int, name string, ok bool, err error) {
	parts, err := split(rel)
	if err != nil {
		return -1, "", false, err
	}
	rfd, err := syscall.Open(root, dirFlags, 0)
	if missing(err) {
		return -1, "", false, nil
	}
	if err != nil {
		return -1, "", false, err
	}
	defer syscall.Close(rfd)
	dir, ok, err = beneath(rfd, parts[:len(parts)-1])
	return dir, parts[len(parts)-1], ok, err
}

// mustParent is parentOf for an operation that cannot go on without the
// parent: a missing one is ErrUnsafe.
func mustParent(root, rel string) (int, string, error) {
	dir, name, ok, err := parentOf(root, rel)
	if err == nil && !ok {
		err = fmt.Errorf("%w: a parent of %q is not a directory in the layer", ErrUnsafe, rel)
	}
	return dir, name, err
}

// handleAt is an O_PATH handle on entry name in dir itself (a symlink's
// handle is the link) and what it is.
func handleAt(dir int, name string) (int, syscall.Stat_t, error) {
	var st syscall.Stat_t
	h, err := syscall.Openat(dir, name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	if err := syscall.Fstat(h, &st); err != nil {
		syscall.Close(h)
		return -1, st, err
	}
	return h, st, nil
}

// fileMode is the permission and special bits of st.
func fileMode(st *syscall.Stat_t) fs.FileMode {
	m := fs.FileMode(st.Mode & 0o777)
	if st.Mode&syscall.S_ISUID != 0 {
		m |= fs.ModeSetuid
	}
	if st.Mode&syscall.S_ISGID != 0 {
		m |= fs.ModeSetgid
	}
	if st.Mode&syscall.S_ISVTX != 0 {
		m |= fs.ModeSticky
	}
	return m
}

// atEmptyPath is AT_EMPTY_PATH: an *at call on the handle itself.
const atEmptyPath = 0x1000

// made opens a handle (with flags) on entry name the broker just made in
// dir and checks it is still that entry: of kind typ and owned by the
// broker. An escapee that owns dir may rename its own entry over the
// name between the create and this open; that one is refused (#6837).
func made(dir int, name string, typ uint32, flags int) (int, error) {
	fd, err := syscall.Openat(dir, name, flags, 0)
	if err != nil {
		return -1, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if st.Mode&syscall.S_IFMT != typ || int(st.Uid) != os.Geteuid() {
		syscall.Close(fd)
		return -1, fmt.Errorf("%w: %s was replaced while it was made", ErrUnsafe, name)
	}
	return fd, nil
}

// chownFd sets the owner of the entry behind handle fd itself (an O_PATH
// handle on a link is the link).
func chownFd(fd int, uid, gid uint32) error {
	return syscall.Fchownat(fd, "", int(uid), int(gid), atEmptyPath)
}

// setMeta gives the entry behind open handle fd owner, then mode (chown
// clears setuid and setgid), then the xattrs of src (a handle's
// /proc/self/fd name, "" for none) and times, all through fd, never a
// name (#6837).
func setMeta(fd int, st *syscall.Stat_t, src string, times bool) error {
	if err := chownFd(fd, st.Uid, st.Gid); err != nil {
		return err
	}
	if err := syscall.Fchmod(fd, st.Mode&0o7777); err != nil {
		return err
	}
	if src != "" {
		if err := copyXattrs(src, fdPath(fd, "")); err != nil {
			return err
		}
	}
	if !times {
		return nil
	}
	at := syscall.NsecToTimespec(syscall.TimespecToNsec(st.Atim))
	mt := syscall.NsecToTimespec(syscall.TimespecToNsec(st.Mtim))
	return syscall.UtimesNano(fdPath(fd, ""), []syscall.Timespec{at, mt})
}

// readdirnames lists directory handle fd, which it leaves open.
func readdirnames(fd int) ([]string, error) {
	d, err := syscall.Openat(fd, ".", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(d), "")
	defer f.Close()
	return f.Readdirnames(-1)
}

// WriteNew writes b to a new file rel beneath layer root, making missing
// parents 0755 beneath it. It follows no symlink and replaces nothing.
func WriteNew(root, rel string, b []byte) error {
	parts, err := split(rel)
	if err != nil {
		return err
	}
	rfd, err := syscall.Open(root, dirFlags, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: root, Err: err}
	}
	cur := rfd
	defer func() { syscall.Close(cur) }()
	for _, c := range parts[:len(parts)-1] {
		if err := syscall.Mkdirat(cur, c, 0o755); err != nil && !errors.Is(err, syscall.EEXIST) {
			return &os.PathError{Op: "mkdirat", Path: rel, Err: err}
		}
		next, err := syscall.Openat(cur, c, dirFlags, 0)
		if err != nil {
			return fmt.Errorf("%w: %q: %w", ErrUnsafe, rel, err)
		}
		syscall.Close(cur)
		cur = next
	}
	fd, err := syscall.Openat(cur, parts[len(parts)-1], syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return &os.PathError{Op: "create", Path: rel, Err: err}
	}
	f := os.NewFile(uintptr(fd), rel)
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// WriteNewAll writes each of files, by path rel to root, as WriteNew
// does, and stops at the first it cannot write.
func WriteNewAll(root string, files map[string][]byte) error {
	for rel, b := range files {
		if err := WriteNew(root, rel, b); err != nil {
			return err
		}
	}
	return nil
}
