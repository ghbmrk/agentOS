// Package overlay reads, copies, and edits overlayfs upper layers on the host
// (SPEC REV-1, REV-4).
//
// An agent machine's root file system is a read-only image (the lower layer)
// plus a writable upper layer that holds everything the guest changed,
// including whiteouts (deleted paths) and opaque directories. A file-system
// snapshot is a copy of the upper layer, taken while the guest is paused.
// Copies use reflinks where the file system supports them (btrfs, XFS), so a
// snapshot costs metadata only there; elsewhere they are byte copies.
//
// Layers live in broker-held directories that are never mounted into a guest.
package overlay

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// Kind is what a path is in a layer or view.
type Kind uint8

const (
	Absent Kind = iota
	File
	Dir
	Symlink
	Whiteout // overlayfs deletion marker: a 0/0 character device
	Other    // fifo, socket, or device node: compared by mode only
)

func (k Kind) String() string {
	return [...]string{"absent", "file", "dir", "symlink", "whiteout", "other"}[k]
}

// Entry describes one path.
type Entry struct {
	Kind     Kind
	Mode     fs.FileMode // permission and special bits
	Uid, Gid uint32
	Size     int64
	Sum      [32]byte // SHA-256 over a file's data extents and size
	Target   string   // symlink target
	Opaque   bool     // directory hides the layers below it
	Xattrs   string   // canonical list of non-overlay xattrs (e.g. file capabilities)
}

// Same reports whether two entries look the same to a guest.
func (e Entry) Same(o Entry) bool {
	if e.Kind != o.Kind {
		return false
	}
	switch e.Kind {
	case Absent, Whiteout:
		return true
	case File:
		return e.Mode == o.Mode && e.owner() == o.owner() && e.Xattrs == o.Xattrs && e.Size == o.Size && e.Sum == o.Sum
	case Symlink:
		return e.Target == o.Target && e.owner() == o.owner()
	default:
		return e.Mode == o.Mode && e.owner() == o.owner() && e.Xattrs == o.Xattrs
	}
}

func (e Entry) owner() [2]uint32 { return [2]uint32{e.Uid, e.Gid} }

// overlayfs keeps its own xattrs in the user namespace (the mount's
// userxattr option): a machine's root is mounted in its own user namespace
// (#6827 design §2.4), where trusted.* needs a capability over the host's.
// overlayfs hides user.overlay.* from the merged view, so a guest neither
// reads nor sets them; Scan, Put and the copies treat them as before.
const (
	overlayXattrs = "user.overlay."
	opaqueXattr   = overlayXattrs + "opaque"
)

// ErrUnsafe is returned for paths and objects the broker will not handle.
var ErrUnsafe = errors.New("overlay: unsafe path or object")

// split checks rel and returns its components.
func split(rel string) ([]string, error) {
	rel = filepath.Clean(rel)
	if rel == "." || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("%w: %q", ErrUnsafe, rel)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	for _, p := range parts {
		if p == ".." {
			return nil, fmt.Errorf("%w: %q", ErrUnsafe, rel)
		}
	}
	return parts, nil
}

// Stat describes path rel inside layer root, resolving it beneath root
// without following any symlink: a path whose parent is a symlink or any
// other non-directory is Absent, as it is for the kernel's overlay. An
// image's absolute symlink (Debian's /var/run -> /run) therefore never
// leads into the host, and neither does a directory a guest swaps for a
// symlink while it runs (#6834).
func Stat(root, rel string) (Entry, error) {
	dir, name, ok, err := parentOf(root, rel)
	if err != nil || !ok {
		return Entry{}, err
	}
	defer syscall.Close(dir)
	return describeAt(dir, name)
}

// Owner is the uid that owns the file fi describes, and false when fi
// carries no owner. vm.Open reads it to check its state directory's path
// (#3995) without importing syscall itself.
func Owner(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// describeAt describes entry name in directory handle dir; a missing one
// is Absent.
func describeAt(dir int, name string) (Entry, error) {
	h, st, err := handleAt(dir, name)
	if errors.Is(err, syscall.ENOENT) {
		return Entry{}, nil
	}
	if err != nil {
		return Entry{}, err
	}
	defer syscall.Close(h)
	return describe(dir, name, h, &st)
}

// describe describes the entry behind handle h, name in dir, as st shows
// it. Its contents and xattrs are read through h, never by path.
func describe(dir int, name string, h int, st *syscall.Stat_t) (Entry, error) {
	e := Entry{Mode: fileMode(st), Uid: st.Uid, Gid: st.Gid}
	self := fdPath(h, "")
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		e.Kind, e.Size = File, st.Size
		f, err := os.Open(self) // the handle's own file, opened for reading
		if err != nil {
			return e, err
		}
		hs := sha256.New()
		fmt.Fprintf(hs, "size %d\n", e.Size)
		err = dataExtents(f, e.Size, func(off, n int64) error {
			fmt.Fprintf(hs, "extent %d %d\n", off, n)
			_, err := io.Copy(hs, io.NewSectionReader(f, off, n))
			return err
		})
		f.Close()
		if err != nil {
			return e, err
		}
		copy(e.Sum[:], hs.Sum(nil))
		e.Xattrs = guestXattrs(self)
	case syscall.S_IFDIR:
		e.Kind = Dir
		var buf [8]byte
		n, err := syscall.Getxattr(self, opaqueXattr, buf[:])
		e.Opaque = err == nil && n == 1 && buf[0] == 'y'
		e.Xattrs = guestXattrs(self)
	case syscall.S_IFLNK:
		e.Kind = Symlink
		t, err := os.Readlink(fdPath(dir, name))
		if err != nil {
			return e, err
		}
		e.Target = t
	case syscall.S_IFCHR:
		e.Kind = Other
		if st.Rdev == 0 {
			e.Kind = Whiteout
		}
	default:
		e.Kind = Other
	}
	return e, nil
}

// dataExtents calls fn for each data extent of f, skipping holes, so a
// sparse file costs only its data to hash or copy.
func dataExtents(f *os.File, size int64, fn func(off, n int64) error) error {
	const seekData, seekHole = 3, 4
	for off := int64(0); off < size; {
		start, err := f.Seek(off, seekData)
		if errors.Is(err, syscall.ENXIO) {
			return nil // only a hole remains
		}
		if errors.Is(err, syscall.EINVAL) {
			return fn(off, size-off) // no SEEK_DATA support: all data
		}
		if err != nil {
			return err
		}
		end, err := f.Seek(start, seekHole)
		if err != nil {
			return err
		}
		if end > size {
			end = size
		}
		if err := fn(start, end-start); err != nil {
			return err
		}
		off = end
	}
	return nil
}

// guestXattrs lists the extended attributes a guest sees (overlayfs's own
// are excluded), canonically, so ownership-like changes such as setcap
// count as changes.
func guestXattrs(p string) string {
	names := listXattrs(p)
	var out []string
	for _, n := range names {
		if strings.HasPrefix(n, overlayXattrs) {
			continue
		}
		if v, ok := getXattr(p, n); ok {
			out = append(out, n+"="+hex.EncodeToString(v))
		}
	}
	sort.Strings(out)
	return strings.Join(out, ";")
}

func listXattrs(p string) []string {
	sz, err := syscall.Listxattr(p, nil)
	if err != nil || sz == 0 {
		return nil
	}
	buf := make([]byte, sz)
	sz, err = syscall.Listxattr(p, buf)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range strings.Split(strings.TrimRight(string(buf[:sz]), "\x00"), "\x00") {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

func getXattr(p, name string) ([]byte, bool) {
	sz, err := syscall.Getxattr(p, name, nil)
	if err != nil {
		return nil, false
	}
	v := make([]byte, sz)
	sz, err = syscall.Getxattr(p, name, v)
	if err != nil {
		return nil, false
	}
	return v[:sz], true
}

// Scan lists every path in a layer, relative to root, with its entry. It
// never follows symlinks: it walks by directory handles beneath root.
func Scan(root string) (map[string]Entry, error) {
	out := map[string]Entry{}
	fd, err := syscall.Open(root, dirFlags, 0)
	if errors.Is(err, syscall.ENOENT) {
		return out, nil
	}
	if err != nil {
		return out, &os.PathError{Op: "open", Path: root, Err: err}
	}
	return out, scanned(scanDir(fd, "", 0, out))
}

// scanBeneath is Scan of directory rel beneath layer root.
func scanBeneath(root, rel string) (map[string]Entry, error) {
	out := map[string]Entry{}
	dir, name, ok, err := parentOf(root, rel)
	if err != nil || !ok {
		return out, err
	}
	fd, err := syscall.Openat(dir, name, dirFlags, 0)
	syscall.Close(dir)
	if missing(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	return out, scanned(scanDir(fd, "", 0, out))
}

// scanned is a scan's error: none when a path vanished mid-walk.
func scanned(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// scanDir adds every entry beneath directory handle fd, which it closes
// and which lies depth levels below the scan's root, to out under prefix.
// It holds one handle per level, so a tree deeper than MaxTreeDepth is
// ErrTooDeep, as for Measure: a guest can nest directories without end.
func scanDir(fd int, prefix string, depth int, out map[string]Entry) error {
	defer syscall.Close(fd)
	if depth > MaxTreeDepth {
		return ErrTooDeep
	}
	names, err := readdirnames(fd)
	if err != nil {
		return err
	}
	for _, n := range names {
		rel := filepath.Join(prefix, n)
		h, st, err := handleAt(fd, n)
		if err != nil {
			return err
		}
		e, err := describe(fd, n, h, &st)
		syscall.Close(h)
		if err != nil {
			return err
		}
		out[rel] = e
		if e.Kind != Dir {
			continue
		}
		cfd, err := syscall.Openat(fd, n, dirFlags, 0)
		if err != nil {
			return &os.PathError{Op: "openat", Path: rel, Err: err}
		}
		if err := scanDir(cfd, rel, depth+1, out); err != nil {
			return err
		}
	}
	return nil
}

// Usage is what a layer costs on disk: allocated bytes (holes are free)
// and inodes, each hardlinked inode counted once.
type Usage struct{ Bytes, Inodes int64 }

// FreeBytes is the space available to the broker on the file system that
// holds path.
func FreeBytes(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// ErrTooDeep is a layer nested deeper than MaxTreeDepth, or holding a path
// too long for the broker to copy it (L3 MUST-1 on #174): Copy and Scan
// walk by host path. Callers treat it as over the layer's cap, never as no
// use. Its text names no path.
var ErrTooDeep = fmt.Errorf("directories nest more than %d deep, or a path is too long; flatten them", MaxTreeDepth)

// errOtherFS is an entry on another file system than the layer's root: a
// mount inside the layer, which a guest cannot make, so the layer is not
// measured (L3 S1 on #174).
var errOtherFS = errors.New("a mount inside the layer")

// Measure returns a layer's usage without following symlinks or crossing
// into another file system. It may run on a live layer: files that vanish
// mid-walk are skipped. It walks by directory handles, so it holds one
// open directory per level and never fails on a host path's length
// (security R4 on #166); a layer nested deeper than MaxTreeDepth, or with
// a path too long to copy under root, is ErrTooDeep.
func Measure(root string) (Usage, error) { return MeasureUnder(root, len(root)) }

// MeasureUnder is Measure for a layer copied under roots up to longest
// bytes long: a path the copy could not open under the longest of them is
// ErrTooDeep, wherever this copy of the layer is (L3 MUST-A on #174).
func MeasureUnder(root string, longest int) (Usage, error) {
	// root, then "/" and a relative path (plen counts both), stays under
	// the host's limit, which counts the terminating NUL.
	w := measurer{seen: map[[2]uint64]bool{}, room: maxPathLen - 1 - longest}
	// Errors name no host path: they can reach a guest's text (security
	// N2 on #174).
	fd, err := syscall.Open(root, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return w.u, fmt.Errorf("overlay: measure: %w", err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		syscall.Close(fd)
		if err == nil {
			err = syscall.ENOTDIR // a layer is a directory, never a link to one
		}
		return w.u, fmt.Errorf("overlay: measure: %w", err)
	}
	w.dev = st.Dev
	if err = w.handle(fd, 0, 0); err != nil && !errors.Is(err, ErrTooDeep) {
		err = fmt.Errorf("overlay: measure: %w", err)
	}
	return w.u, err
}

type measurer struct {
	u    Usage
	seen map[[2]uint64]bool
	dev  uint64 // the root's file system
	room int    // the longest "/"-led relative path a copy can take
}

// handle counts the entry O_PATH handle fd names, depth levels and plen
// bytes of relative path below the root, and what it holds if it is a
// directory; it closes fd.
func (w *measurer) handle(fd, depth, plen int) error {
	var st syscall.Stat_t
	err := syscall.Fstat(fd, &st)
	if err == nil && uint64(st.Dev) != w.dev {
		err = errOtherFS
	}
	key := [2]uint64{uint64(st.Dev), st.Ino}
	dir := err == nil && st.Mode&syscall.S_IFMT == syscall.S_IFDIR && !w.seen[key]
	if err == nil && !w.seen[key] {
		w.seen[key] = true
		w.u.Inodes++
		w.u.Bytes += st.Blocks * 512
	}
	if err == nil && (plen > w.room || dir && depth > MaxTreeDepth) {
		err = ErrTooDeep
	}
	if !dir || err != nil {
		syscall.Close(fd)
		return err
	}
	// "." through the handle is the directory just stat'd, whatever its
	// name now points at. One handle per level stays open below here.
	dfd, err := syscall.Openat(fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	syscall.Close(fd)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(dfd), "")
	defer f.Close()
	for {
		ents, err := f.ReadDir(256)
		for _, e := range ents {
			cfd, err := syscall.Openat(dfd, e.Name(), oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if errors.Is(err, syscall.ENOENT) {
				continue // removed since its directory was read
			}
			if err != nil {
				return err
			}
			if err := w.handle(cfd, depth+1, plen+1+len(e.Name())); err != nil {
				return err
			}
		}
		switch {
		case err == io.EOF:
			return nil
		case depth > 0 && errors.Is(err, syscall.ENOENT):
			return nil // removed while it was read
		case err != nil:
			return err
		}
	}
}

// View is what a guest sees: an upper layer over a lower one.
type View struct{ Lower, Upper string }

// Lookup returns the entry the guest sees at rel, and the layer root it
// comes from ("" when absent).
func (v View) Lookup(rel string) (Entry, string, error) {
	parts, err := split(rel)
	if err != nil {
		return Entry{}, "", err
	}
	lowerHidden := false
	for i := 1; i < len(parts); i++ {
		e, err := Stat(v.Upper, filepath.Join(parts[:i]...))
		if err != nil {
			return Entry{}, "", err
		}
		switch {
		case e.Kind == Whiteout, e.Kind != Absent && e.Kind != Dir:
			return Entry{}, "", nil
		case e.Kind == Dir && e.Opaque:
			lowerHidden = true
		}
	}
	e, err := Stat(v.Upper, rel)
	if err != nil {
		return Entry{}, "", err
	}
	switch {
	case e.Kind == Whiteout:
		return Entry{}, "", nil
	case e.Kind != Absent:
		e.Opaque = false // a view has no layers below it
		return e, v.Upper, nil
	case lowerHidden:
		return Entry{}, "", nil
	}
	e, err = Stat(v.Lower, rel)
	if err != nil || e.Kind == Absent {
		return Entry{}, "", err
	}
	return e, v.Lower, nil
}

// Change is one path that differs between two views.
type Change struct {
	Path     string
	From, To Entry
}

// Op names the change: added, removed, or modified.
func (c Change) Op() string {
	switch {
	case c.From.Kind == Absent:
		return "added"
	case c.To.Kind == Absent:
		return "removed"
	}
	return "modified"
}

// Diff lists the paths whose view differs between a and b, sorted. Both
// views must share a lower layer (the machine image).
func Diff(a, b View) ([]Change, error) {
	paths := map[string]bool{}
	for _, v := range []View{a, b} {
		ents, err := Scan(v.Upper)
		if err != nil {
			return nil, err
		}
		for rel, e := range ents {
			paths[rel] = true
			// An opaque directory or a whiteout hides lower paths beneath it;
			// those count as changes too.
			if (e.Kind == Dir && e.Opaque) || e.Kind == Whiteout {
				le, err := Stat(v.Lower, rel)
				if err != nil {
					return nil, err
				}
				if le.Kind != Dir {
					continue
				}
				low, err := scanBeneath(v.Lower, rel)
				if err != nil {
					return nil, err
				}
				for r := range low {
					paths[filepath.Join(rel, r)] = true
				}
			}
		}
	}
	var out []Change
	for rel := range paths {
		ea, _, err := a.Lookup(rel)
		if err != nil {
			return nil, err
		}
		eb, _, err := b.Lookup(rel)
		if err != nil {
			return nil, err
		}
		if !ea.Same(eb) {
			out = append(out, Change{Path: rel, From: ea, To: eb})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// Put makes dst's view show at rel what src's view shows there. dst must not
// be mounted. Parent directories missing from dst's upper layer are created
// with the modes src's view gives them.
func Put(dst, src View, rel string) error {
	e, from, err := src.Lookup(rel)
	if err != nil {
		return err
	}
	seen, _, err := dst.Lookup(rel)
	if err != nil {
		return err
	}
	if e.Kind == Absent && seen.Kind == Absent {
		return nil
	}
	if err := ensureParents(dst, src, rel); err != nil {
		return err
	}
	if e.Kind == Absent {
		// Putting a parent may already have removed rel.
		if now, _, err := dst.Lookup(rel); err != nil || now.Kind == Absent {
			return err
		}
	}
	dir, name, err := mustParent(dst.Upper, rel)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	cur, err := describeAt(dir, name)
	if err != nil {
		return err
	}
	if cur.Kind != Absent && !(cur.Kind == Dir && e.Kind == Dir) {
		// RemoveAll opens the handle's /proc/self/fd name, then works
		// by unlinkat and O_NOFOLLOW handles beneath it.
		if err := os.RemoveAll(fdPath(dir, name)); err != nil {
			return err
		}
	}
	lower, err := Stat(dst.Lower, rel)
	if err != nil {
		return err
	}
	if e.Kind == Absent {
		if lower.Kind != Absent {
			return syscall.Mknodat(dir, name, syscall.S_IFCHR, 0)
		}
		return nil
	}
	sdir, sname, err := mustParent(from, rel)
	if err != nil {
		return err
	}
	defer syscall.Close(sdir)
	if e.Kind != Dir {
		_, err := (&copier{}).copyAt(sdir, sname, dir, name, rel)
		return err
	}
	fresh := true
	if err := syscall.Mkdirat(dir, name, 0o755); errors.Is(err, syscall.EEXIST) {
		fresh = false
	} else if err != nil {
		return &os.PathError{Op: "mkdirat", Path: rel, Err: err}
	}
	var dh int
	if fresh {
		dh, err = made(dir, name, syscall.S_IFDIR, dirFlags)
	} else {
		dh, err = syscall.Openat(dir, name, dirFlags, 0)
	}
	if err != nil {
		return err
	}
	defer syscall.Close(dh)
	// The directory's own metadata is part of the change: owner, then
	// mode, then guest xattrs, all through its handle (#6837).
	want := syscall.Stat_t{Uid: e.Uid, Gid: e.Gid, Mode: unixMode(e.Mode)}
	if err := setMeta(dh, &want, "", false); err != nil {
		return err
	}
	sh, _, err := handleAt(sdir, sname)
	if err != nil {
		return err
	}
	syncGuestXattrs(fdPath(sh, ""), fdPath(dh, ""))
	syscall.Close(sh)
	if seen.Kind != Dir && lower.Kind != Absent {
		// The guest saw no directory here, so what the image has below
		// must stay hidden.
		return syscall.Setxattr(fdPath(dh, ""), opaqueXattr, []byte("y"), 0)
	}
	return nil
}

func ensureParents(dst, src View, rel string) error {
	parts, err := split(rel)
	if err != nil {
		return err
	}
	for i := 1; i < len(parts); i++ {
		r := filepath.Join(parts[:i]...)
		cur, err := Stat(dst.Upper, r)
		if err != nil {
			return err
		}
		if cur.Kind == Dir {
			continue
		}
		if err := Put(dst, src, r); err != nil {
			return err
		}
	}
	return nil
}

// Copy copies layer src to a new directory dst. It keeps modes, owners,
// whiteouts, opaque markers, symlinks, guest xattrs, holes, and hardlinks,
// so a copy costs what the source costs on disk. It refuses device nodes,
// FIFOs, and sockets, and drops overlayfs xattrs other than a valid opaque
// marker (redirect, metacopy, origin). It walks both trees by directory
// handles, so a directory swapped for a symlink in either is never
// followed (#6834); src must itself be a directory, never a link to one.
func Copy(src, dst string) error {
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("overlay: %s already exists", dst)
	}
	sp, err := syscall.Open(filepath.Dir(src), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: src, Err: err}
	}
	defer syscall.Close(sp)
	dp, err := syscall.Open(filepath.Dir(dst), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: dst, Err: err}
	}
	defer syscall.Close(dp)
	sname, dname := filepath.Base(src), filepath.Base(dst)
	sfd, err := syscall.Openat(sp, sname, dirFlags, 0)
	if err != nil {
		return fmt.Errorf("%w: layer %s: %w", ErrUnsafe, src, err)
	}
	defer syscall.Close(sfd)
	c := &copier{links: map[[2]uint64]string{}}
	if _, err := c.copyAt(sp, sname, dp, dname, ""); err != nil {
		return err
	}
	dfd, err := syscall.Openat(dp, dname, dirFlags, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(dfd)
	c.root = dfd
	return c.tree(sfd, dfd, "", 0)
}

// copier copies entries between directory handles. root is the copy's
// root and links maps each hardlinked source inode to its first path in
// the copy; a copier without links copies a single entry.
type copier struct {
	root  int
	links map[[2]uint64]string
}

// tree copies what directory handle sfd holds into dfd; rel is its path
// in the copy.
func (c *copier) tree(sfd, dfd int, rel string, depth int) error {
	if depth > MaxTreeDepth {
		return ErrTooDeep // two handles a level, as scanDir
	}
	names, err := readdirnames(sfd)
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		r := filepath.Join(rel, n)
		isDir, err := c.copyAt(sfd, n, dfd, n, r)
		if err != nil || !isDir {
			if err != nil {
				return err
			}
			continue
		}
		cs, err := syscall.Openat(sfd, n, dirFlags, 0)
		if err != nil {
			return &os.PathError{Op: "openat", Path: r, Err: err}
		}
		cd, err := syscall.Openat(dfd, n, dirFlags, 0)
		if err == nil {
			err = c.tree(cs, cd, r, depth+1)
			syscall.Close(cd)
		}
		syscall.Close(cs)
		if err != nil {
			return err
		}
	}
	return nil
}

// copyAt copies entry sname in sdir to a new entry dname in ddir (not a
// directory's contents) and reports whether it was a directory; rel is
// its path in the copy.
func (c *copier) copyAt(sdir int, sname string, ddir int, dname, rel string) (bool, error) {
	h, st, err := handleAt(sdir, sname)
	if err != nil {
		return false, err
	}
	defer syscall.Close(h)
	self := fdPath(h, "")
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		if err := syscall.Mkdirat(ddir, dname, 0o700); err != nil {
			return false, &os.PathError{Op: "mkdirat", Path: dname, Err: err}
		}
		fd, err := made(ddir, dname, syscall.S_IFDIR, dirFlags)
		if err != nil {
			return false, err
		}
		defer syscall.Close(fd)
		return true, setMeta(fd, &st, self, true)
	case syscall.S_IFREG:
		key := [2]uint64{uint64(st.Dev), st.Ino}
		if prev, ok := c.links[key]; ok && st.Nlink > 1 {
			return false, c.link(prev, ddir, dname) // same inode: owner, mode, xattrs shared
		}
		f, err := copyFile(self, ddir, dname, st.Size)
		if err != nil {
			return false, err
		}
		// Set on the file this copy created, before its fd closes.
		err = setMeta(int(f.Fd()), &st, self, true)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return false, err
		}
		if c.links != nil && st.Nlink > 1 {
			c.links[key] = rel
		}
		return false, nil
	case syscall.S_IFLNK:
		t, err := os.Readlink(fdPath(sdir, sname))
		if err != nil {
			return false, err
		}
		if err := os.Symlink(t, fdPath(ddir, dname)); err != nil {
			return false, err
		}
		return false, chownMade(ddir, dname, syscall.S_IFLNK, st.Uid, st.Gid)
	case syscall.S_IFCHR:
		if st.Rdev != 0 {
			return false, fmt.Errorf("%w: %s is a device; only files, directories, symlinks and whiteouts are kept", ErrUnsafe, sname)
		}
		if err := syscall.Mknodat(ddir, dname, syscall.S_IFCHR, 0); err != nil { // whiteout
			return false, &os.PathError{Op: "mknodat", Path: dname, Err: err}
		}
		return false, chownMade(ddir, dname, syscall.S_IFCHR, st.Uid, st.Gid)
	}
	return false, fmt.Errorf("%w: %s is a %v; only files, directories, symlinks and whiteouts are kept", ErrUnsafe, sname, fs.FileMode(st.Mode&syscall.S_IFMT))
}

// chownMade gives the link or whiteout the broker just made at name in
// dir its owner, through a handle on it.
func chownMade(dir int, name string, typ, uid, gid uint32) error {
	fd, err := made(dir, name, typ, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return chownFd(fd, uid, gid)
}

// unixMode is fs.FileMode m's permission and special bits as chmod(2)
// takes them.
func unixMode(m fs.FileMode) uint32 {
	u := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		u |= syscall.S_ISUID
	}
	if m&fs.ModeSetgid != 0 {
		u |= syscall.S_ISGID
	}
	if m&fs.ModeSticky != 0 {
		u |= syscall.S_ISVTX
	}
	return u
}

// link makes dname in ddir a hardlink to prev, a path already in the
// copy, resolved beneath the copy's root.
func (c *copier) link(prev string, ddir int, dname string) error {
	parts := strings.Split(prev, string(filepath.Separator)) // names this copy joined
	pdir, ok, err := beneath(c.root, parts[:len(parts)-1])
	if err == nil && !ok {
		err = fmt.Errorf("%w: %q left the copy", ErrUnsafe, prev)
	}
	if err != nil {
		return err
	}
	defer syscall.Close(pdir)
	return os.Link(fdPath(pdir, parts[len(parts)-1]), fdPath(ddir, dname))
}

const ficlone = 0x40049409 // FICLONE ioctl: share extents (reflink)

// copyFile copies the regular file at src (a handle's /proc/self/fd
// name) to a new file dname in ddir, by reflink where the file system has
// it, otherwise extent by extent so holes stay holes. It returns the new
// file open, so its metadata is set on it and not by name.
func copyFile(src string, ddir int, dname string, size int64) (*os.File, error) {
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	fd, err := syscall.Openat(ddir, dname, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: dname, Err: err}
	}
	out := os.NewFile(uintptr(fd), dname)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, out.Fd(), ficlone, in.Fd()); e == 0 {
		return out, nil
	}
	err = dataExtents(in, size, func(off, n int64) error {
		_, err := io.Copy(io.NewOffsetWriter(out, off), io.NewSectionReader(in, off, n))
		return err
	})
	if err == nil {
		err = out.Truncate(size)
	}
	if err != nil {
		out.Close()
		return nil, err
	}
	return out, nil
}

// copyXattrs copies guest xattrs and a valid opaque marker. Other overlayfs
// xattrs (redirect, metacopy, origin) would let a layer point the kernel
// at paths the broker never checked, so they are dropped.
func copyXattrs(src, dst string) error {
	for _, name := range listXattrs(src) {
		v, ok := getXattr(src, name)
		if !ok {
			continue
		}
		if strings.HasPrefix(name, overlayXattrs) {
			if name != opaqueXattr || string(v) != "y" {
				continue
			}
			if err := syscall.Setxattr(dst, name, v, 0); err != nil {
				return fmt.Errorf("overlay: opaque marker on %s: %w", dst, err)
			}
			continue
		}
		syscall.Setxattr(dst, name, v, 0) // best effort, as cp -a does
	}
	return nil
}

// syncGuestXattrs makes dst's guest xattrs those of src, best effort as
// copyXattrs is. Overlay xattrs on either side are left alone: whether dst
// is opaque is decided by Put, not taken from another layer.
func syncGuestXattrs(src, dst string) {
	want := map[string][]byte{}
	for _, n := range listXattrs(src) {
		if strings.HasPrefix(n, overlayXattrs) {
			continue
		}
		if v, ok := getXattr(src, n); ok {
			want[n] = v
		}
	}
	for _, n := range listXattrs(dst) {
		if _, ok := want[n]; !ok && !strings.HasPrefix(n, overlayXattrs) {
			syscall.Removexattr(dst, n)
		}
	}
	for n, v := range want {
		syscall.Setxattr(dst, n, v, 0)
	}
}

// MountOptions are the overlayfs options for a machine's root: features
// that follow xattr pointers to other paths are off, and overlayfs's own
// xattrs are user.overlay.* (userxattr), as overlayXattrs reads them.
// redirect_dir=off would still follow a redirect (the module's
// redirect_always_follow), which userxattr refuses; nofollow neither
// makes nor follows one.
func MountOptions(lower, upper, work string) string {
	return "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work +
		",redirect_dir=nofollow,metacopy=off,index=off,userxattr"
}
