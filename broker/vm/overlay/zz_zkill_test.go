package overlay

// REQ: PLN-6
//
// The handle helpers beneath a layer (#6834), each failure path checked
// directly: what they return, and that they leave no handle open.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// tooLong is a name no file system takes (ENAMETOOLONG), for root too.
func tooLong() string { return strings.Repeat("n", 300) }

// noLeak runs f three times and fails if a handle stays open after it.
func noLeak(t *testing.T, what string, f func()) {
	t.Helper()
	f() // a first call may open what the runtime keeps (the poller)
	before := openFDs(t)
	for range 3 {
		f()
	}
	if after := openFDs(t); after != before {
		t.Fatalf("%s: %d handles open after, %d before", what, after, before)
	}
}

func openDir(t *testing.T, p string) int {
	t.Helper()
	fd, err := syscall.Open(p, dirFlags, 0)
	must(t, err)
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

func TestBeneathFailuresReturnNoHandle(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "a", "b"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "f"), nil, 0o644))
	rfd := openDir(t, root)
	for _, c := range []struct {
		what    string
		root    int
		parts   []string
		ok, err bool
	}{
		{"a bad root handle", -1, nil, false, true},
		{"a missing component", rfd, []string{"a", "gone"}, false, false},
		{"a file component", rfd, []string{"f"}, false, false},
		{"a name too long", rfd, []string{"a", tooLong()}, false, true},
	} {
		fd, ok, err := beneath(c.root, c.parts)
		if fd != -1 || ok != c.ok || (err != nil) != c.err {
			t.Errorf("beneath with %s = %d, %v, %v", c.what, fd, ok, err)
		}
	}
	fd, ok, err := beneath(rfd, []string{"a", "b"})
	if err != nil || !ok || fd < 0 {
		t.Fatalf("beneath a/b = %d, %v, %v", fd, ok, err)
	}
	syscall.Close(fd)
	noLeak(t, "beneath", func() {
		for _, p := range [][]string{{"a", "b"}, {"a", "gone"}, {"f", "x"}, {"a", tooLong()}} {
			if fd, ok, _ := beneath(rfd, p); ok {
				syscall.Close(fd)
			}
		}
	})
}

func TestParentOfFailuresReturnNoHandle(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "a"), 0o755))
	for _, c := range []struct {
		what, root, rel string
		ok, err, unsafe bool
	}{
		{"a .. path", root, "../x", false, true, true},
		{"a missing root", filepath.Join(root, "gone"), "a/x", false, false, false},
		{"a root name too long", filepath.Join(root, tooLong()), "a/x", false, true, false},
		{"a missing parent", root, "gone/x", false, false, false},
	} {
		dir, _, ok, err := parentOf(c.root, c.rel)
		if dir != -1 || ok != c.ok || (err != nil) != c.err || errors.Is(err, ErrUnsafe) != c.unsafe {
			t.Errorf("parentOf with %s = %d, %v, %v", c.what, dir, ok, err)
		}
		_, _, merr := mustParent(c.root, c.rel)
		if !c.err && !errors.Is(merr, ErrUnsafe) {
			t.Errorf("mustParent with %s = %v, want ErrUnsafe", c.what, merr)
		}
		if c.err && (merr == nil || errors.Is(merr, ErrUnsafe) != c.unsafe) {
			t.Errorf("mustParent with %s = %v", c.what, merr)
		}
	}
	if _, _, _, err := parentOf(filepath.Join(root, tooLong()), "a/x"); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Errorf("parentOf under a root name too long = %v, want ENAMETOOLONG", err)
	}
	dir, name, err := mustParent(root, "a/x")
	if err != nil || name != "x" || dir < 0 {
		t.Fatalf("mustParent a/x = %d, %q, %v", dir, name, err)
	}
	syscall.Close(dir)
	noLeak(t, "parentOf", func() {
		for _, rel := range []string{"a/x", "gone/x", "../x"} {
			if dir, _, ok, _ := parentOf(root, rel); ok {
				syscall.Close(dir)
			}
		}
	})
}

func TestHandleAtAndMadeFailuresReturnNoHandle(t *testing.T) {
	root := t.TempDir()
	must(t, os.WriteFile(filepath.Join(root, "f"), nil, 0o644))
	rfd := openDir(t, root)
	if h, _, err := handleAt(rfd, "gone"); h != -1 || err == nil {
		t.Errorf("handleAt of a missing name = %d, %v", h, err)
	}
	if fd, err := made(rfd, "gone", syscall.S_IFREG, syscall.O_RDONLY); fd != -1 || err == nil {
		t.Errorf("made of a missing name = %d, %v", fd, err)
	}
	if fd, err := made(rfd, "f", syscall.S_IFDIR, syscall.O_RDONLY); fd != -1 || !errors.Is(err, ErrUnsafe) {
		t.Errorf("made of a file as a directory = %d, %v", fd, err)
	}
	noLeak(t, "handleAt and made", func() {
		if h, _, err := handleAt(rfd, "f"); err == nil {
			syscall.Close(h)
		}
		handleAt(rfd, "gone")
		if fd, err := made(rfd, "f", syscall.S_IFREG, syscall.O_RDONLY); err == nil {
			syscall.Close(fd)
		}
		made(rfd, "f", syscall.S_IFDIR, syscall.O_RDONLY)
	})
}

func TestFileModeKeepsTheSpecialBits(t *testing.T) {
	for _, c := range []struct {
		mode uint32
		want fs.FileMode
	}{
		{0o644, 0o644},
		{syscall.S_ISUID | 0o755, fs.ModeSetuid | 0o755},
		{syscall.S_ISGID | 0o750, fs.ModeSetgid | 0o750},
		{syscall.S_ISVTX | 0o777, fs.ModeSticky | 0o777},
		{syscall.S_ISUID | syscall.S_ISGID | syscall.S_ISVTX, fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky},
	} {
		if got := fileMode(&syscall.Stat_t{Mode: syscall.S_IFREG | c.mode}); got != c.want {
			t.Errorf("fileMode(%o) = %v, want %v", c.mode, got, c.want)
		}
	}
}

func TestSetMetaSetsEachPartAndStopsAtAFailure(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	must(t, os.WriteFile(src, nil, 0o644))
	if err := syscall.Setxattr(src, "user.agentos.test", []byte("v"), 0); err != nil {
		t.Skip("no user xattrs here:", err)
	}
	dfd := openDir(t, dir)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	when := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	ts := syscall.NsecToTimespec(when.UnixNano())
	st := syscall.Stat_t{Uid: uid, Gid: gid, Mode: 0o640, Atim: ts, Mtim: ts}

	// All parts: owner, mode, the guest xattr and the times.
	must(t, os.WriteFile(filepath.Join(dir, "a"), nil, 0o600))
	fd, err := syscall.Openat(dfd, "a", syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	must(t, err)
	must(t, setMeta(fd, &st, src, true))
	syscall.Close(fd)
	fi, err := os.Lstat(filepath.Join(dir, "a"))
	must(t, err)
	if fi.Mode().Perm() != 0o640 || !fi.ModTime().Equal(when) {
		t.Errorf("setMeta: mode %v, time %v", fi.Mode(), fi.ModTime())
	}
	if v, ok := getXattr(filepath.Join(dir, "a"), "user.agentos.test"); !ok || string(v) != "v" {
		t.Errorf("setMeta did not copy the guest xattr: %q, %v", v, ok)
	}

	// No source and no times: neither is touched.
	must(t, os.WriteFile(filepath.Join(dir, "b"), nil, 0o600))
	old, err := os.Lstat(filepath.Join(dir, "b"))
	must(t, err)
	fd, err = syscall.Openat(dfd, "b", syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	must(t, err)
	must(t, setMeta(fd, &st, "", false))
	syscall.Close(fd)
	fi, err = os.Lstat(filepath.Join(dir, "b"))
	must(t, err)
	if fi.Mode().Perm() != 0o640 || !fi.ModTime().Equal(old.ModTime()) {
		t.Errorf("setMeta without times: mode %v, time %v (was %v)", fi.Mode(), fi.ModTime(), old.ModTime())
	}
	if _, ok := getXattr(filepath.Join(dir, "b"), "user.agentos.test"); ok {
		t.Error("setMeta without a source copied an xattr")
	}

	// A handle that cannot take a mode (O_PATH): the error, and no times.
	must(t, os.WriteFile(filepath.Join(dir, "c"), nil, 0o600))
	old, err = os.Lstat(filepath.Join(dir, "c"))
	must(t, err)
	h, _, err := handleAt(dfd, "c")
	must(t, err)
	if err := setMeta(h, &st, src, true); err == nil {
		t.Error("setMeta through an O_PATH handle set a mode")
	}
	syscall.Close(h)
	if fi, _ := os.Lstat(filepath.Join(dir, "c")); !fi.ModTime().Equal(old.ModTime()) {
		t.Error("setMeta went on past a failed mode")
	}

	// An owner the caller may not give: the error, and no mode.
	other := st
	other.Uid = uid + 1
	if uid == 0 {
		other.Uid = 4321
	}
	fd, err = syscall.Openat(dfd, "b", syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	must(t, err)
	other.Mode = 0o604
	err = setMeta(fd, &other, "", false)
	syscall.Close(fd)
	fi, _ = os.Lstat(filepath.Join(dir, "b"))
	if uid == 0 {
		if err != nil || fi.Sys().(*syscall.Stat_t).Uid != other.Uid {
			t.Errorf("setMeta as root: %v, owner %d", err, fi.Sys().(*syscall.Stat_t).Uid)
		}
	} else if err == nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("setMeta to another owner: %v, mode %v", err, fi.Mode())
	}
}

func TestReaddirnamesFailsOnABadHandle(t *testing.T) {
	if names, err := readdirnames(-1); err == nil || names != nil {
		t.Errorf("readdirnames(-1) = %v, %v", names, err)
	}
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "x"), nil, 0o644))
	fd := openDir(t, dir)
	noLeak(t, "readdirnames", func() {
		if names, err := readdirnames(fd); err != nil || len(names) != 1 {
			t.Fatalf("readdirnames = %v, %v", names, err)
		}
	})
}

func TestWriteNewFailures(t *testing.T) {
	root := t.TempDir()
	must(t, os.WriteFile(filepath.Join(root, "file"), nil, 0o644))
	must(t, os.WriteFile(filepath.Join(root, "have"), nil, 0o644))
	op := func(err error) string {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return pe.Op
		}
		return ""
	}
	if err := WriteNew(filepath.Join(root, "gone"), "x", nil); op(err) != "open" {
		t.Errorf("WriteNew under a missing root = %v, want the open error", err)
	}
	if err := WriteNew(root, tooLong()+"/x", nil); op(err) != "mkdirat" {
		t.Errorf("WriteNew under a name too long = %v, want the mkdirat error", err)
	}
	if err := WriteNew(root, "file/x", nil); !errors.Is(err, ErrUnsafe) {
		t.Errorf("WriteNew under a file = %v, want ErrUnsafe", err)
	}
	if err := WriteNew(root, "have", nil); op(err) != "create" {
		t.Errorf("WriteNew over a file = %v, want the create error", err)
	}
	n := 0
	noLeak(t, "WriteNew", func() {
		n++
		must(t, WriteNew(root, fmt.Sprintf("d/e/new%d", n), []byte("x")))
		WriteNew(root, "file/x", nil)
		WriteNew(root, "have", nil)
		WriteNew(filepath.Join(root, "gone"), "x", nil)
	})
}

// A write that fails is WriteNew's error, not lost behind the close.
func TestWriteNewReportsAFailedWrite(t *testing.T) {
	root := t.TempDir()
	var old syscall.Rlimit
	must(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old))
	must(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 1, Max: old.Max}))
	err := WriteNew(root, "big", []byte("more than one byte"))
	must(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old))
	if !errors.Is(err, syscall.EFBIG) {
		t.Fatalf("WriteNew past the file size limit = %v, want EFBIG", err)
	}
}

// asUser skips a check that only an unprivileged caller can see fail:
// root passes permission checks (CI's mutation runs are unprivileged).
func asUser(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the permission this checks")
	}
}

func pathOp(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Op
	}
	return ""
}

// mkWhiteout makes a whiteout at p, as overlayfs does; a 0/0 character
// device needs no privilege (Linux 5.8).
func mkWhiteout(t *testing.T, p string) {
	t.Helper()
	if err := syscall.Mknod(p, syscall.S_IFCHR|0o600, 0); err != nil {
		t.Skip("no whiteouts here:", err)
	}
}

func setX(t *testing.T, p, name, v string) {
	t.Helper()
	if err := syscall.Setxattr(p, name, []byte(v), 0); err != nil {
		t.Skip("no user xattrs here:", err)
	}
}

func stat(t *testing.T, root, rel string) Entry {
	t.Helper()
	e, err := Stat(root, rel)
	must(t, err)
	return e
}

func TestSplitCleansAndRefuses(t *testing.T) {
	for rel, want := range map[string]string{"a/./b//c": "a b c", "a/b/../c": "a c", "a/b/..": "a"} {
		if parts, err := split(rel); err != nil || strings.Join(parts, " ") != want {
			t.Errorf("split(%q) = %q, %v; want %q", rel, parts, err, want)
		}
	}
	for _, rel := range []string{".", "", "/x", "../x", "a/../..", "a/../../b"} {
		if parts, err := split(rel); !errors.Is(err, ErrUnsafe) {
			t.Errorf("split(%q) = %q, %v; want ErrUnsafe", rel, parts, err)
		}
	}
}

func TestStatDescribesEachKind(t *testing.T) {
	root := t.TempDir()
	at := func(rel string) string { return filepath.Join(root, rel) }
	must(t, os.WriteFile(at("f"), []byte("abc"), 0o640))
	must(t, os.WriteFile(at("f2"), []byte("abc"), 0o600))
	must(t, os.WriteFile(at("g"), []byte("abd"), 0o640))
	sparse := func(name string, size, dataAt int64) {
		f, err := os.Create(at(name))
		must(t, err)
		if dataAt >= 0 {
			_, err = f.WriteAt([]byte("x"), dataAt)
			must(t, err)
		}
		must(t, f.Truncate(size))
		must(t, f.Close())
	}
	sparse("h10", 10<<20, -1)
	sparse("h20", 20<<20, -1)
	sparse("x0", 1<<20, 0)
	sparse("x1", 1<<20, 512<<10)
	must(t, os.Symlink("f", at("l")))
	must(t, os.Mkdir(at("d"), 0o750))
	setX(t, at("d"), "user.agentos.d", "1")
	setX(t, at("f"), "user.agentos.b", "2")
	setX(t, at("f"), "user.agentos.a", "1")
	mkWhiteout(t, at("w"))
	must(t, syscall.Mkfifo(at("p"), 0o600))

	f, f2, g := stat(t, root, "f"), stat(t, root, "f2"), stat(t, root, "g")
	if f.Kind != File || f.Size != 3 || f.Mode != 0o640 || f.Uid != uint32(os.Getuid()) {
		t.Errorf("f = %+v", f)
	}
	if f.Sum == ([32]byte{}) || f.Sum != f2.Sum || f.Sum == g.Sum {
		t.Errorf("sums: f %x, f2 %x, g %x; want f = f2 != g, none zero", f.Sum, f2.Sum, g.Sum)
	}
	if f.Xattrs != "user.agentos.a=31;user.agentos.b=32" || f2.Xattrs != "" {
		t.Errorf("xattrs: f %q, f2 %q", f.Xattrs, f2.Xattrs)
	}
	if a, b := stat(t, root, "h10"), stat(t, root, "h20"); a.Sum == b.Sum {
		t.Error("holes of different sizes hash the same")
	}
	if a, b := stat(t, root, "x0"), stat(t, root, "x1"); a.Sum == b.Sum {
		t.Error("the same data at different offsets hashes the same")
	}
	if l := stat(t, root, "l"); l.Kind != Symlink || l.Target != "f" {
		t.Errorf("l = %+v", l)
	}
	if d := stat(t, root, "d"); d.Kind != Dir || d.Opaque || d.Xattrs != "user.agentos.d=31" || d.Mode != 0o750 {
		t.Errorf("d = %+v", d)
	}
	if w := stat(t, root, "w"); w.Kind != Whiteout {
		t.Errorf("w = %+v", w)
	}
	if p := stat(t, root, "p"); p.Kind != Other {
		t.Errorf("p = %+v", p)
	}
	if n, err := Stat("/dev", "null"); err != nil || n.Kind != Other {
		t.Errorf("/dev/null = %+v, %v; want Other", n, err)
	}
	if e := stat(t, root, "gone"); e.Kind != Absent {
		t.Errorf("gone = %+v", e)
	}
	if _, err := Stat(root, tooLong()); err == nil {
		t.Error("Stat of a name too long gave no error")
	}
	noLeak(t, "Stat", func() {
		for _, rel := range []string{"f", "x1", "l", "d", "w", "gone", tooLong()} {
			Stat(root, rel)
		}
	})
}

// describe trusts the stat it is given; each kind's read failing is its
// error.
func TestDescribeReportsAFailedRead(t *testing.T) {
	root := t.TempDir()
	must(t, os.Mkdir(filepath.Join(root, "d"), 0o755))
	rfd := openDir(t, root)
	if _, err := describe(rfd, "f", -1, &syscall.Stat_t{Mode: syscall.S_IFREG, Size: 1}); pathOp(err) != "open" {
		t.Errorf("describe of a file with no handle = %v, want the open error", err)
	}
	h, _, err := handleAt(rfd, "d")
	must(t, err)
	defer syscall.Close(h)
	if _, err := describe(rfd, "d", h, &syscall.Stat_t{Mode: syscall.S_IFREG, Size: 10}); err == nil {
		t.Error("describe read a directory as a file's data")
	}
	if _, err := describe(rfd, "gone", h, &syscall.Stat_t{Mode: syscall.S_IFLNK}); err == nil {
		t.Error("describe of a link it cannot read gave no error")
	}
}

func TestDataExtentsStaysWithinSize(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	f, err := os.Create(p)
	must(t, err)
	defer f.Close()
	_, err = f.WriteAt(make([]byte, 8192), 0)
	must(t, err)
	_, err = f.WriteAt([]byte("x"), 4<<20)
	must(t, err)
	type ext struct{ off, n int64 }
	run := func(size int64, fail error) ([]ext, error) {
		var got []ext
		err := dataExtents(f, size, func(off, n int64) error {
			got = append(got, ext{off, n})
			if len(got) > 50 {
				return errors.New("no end")
			}
			return fail
		})
		return got, err
	}
	for _, c := range []struct {
		size int64
		want []ext
	}{
		{4096, []ext{{0, 4096}}}, // data past size
		{8192, []ext{{0, 8192}}}, // data ends at size; a hole past it
		{4<<20 + 1, []ext{{0, 8192}, {4 << 20, 1}}},
		{1 << 20, []ext{{0, 8192}}}, // the next data starts past size
		{4 << 20, []ext{{0, 8192}}}, // the next data starts at size
		{0, nil},
	} {
		got, err := run(c.size, nil)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("extents to %d = %v, %v; want %v", c.size, got, err, c.want)
		}
	}
	stop := errors.New("stop")
	if got, err := run(4<<20+1, stop); err != stop || len(got) != 1 {
		t.Errorf("a failing fn: %v after %v; want stop after one extent", err, got)
	}
	proc, err := os.Open("/proc/self/status") // no SEEK_DATA: all data
	must(t, err)
	defer proc.Close()
	var all []ext
	if err := dataExtents(proc, 100, func(off, n int64) error { all = append(all, ext{off, n}); return nil }); err != nil || fmt.Sprint(all) != "[{0 100}]" {
		t.Errorf("extents without SEEK_DATA = %v, %v", all, err)
	}
	all = nil
	if err := dataExtents(proc, 0, func(off, n int64) error { all = append(all, ext{off, n}); return nil }); err != nil || all != nil {
		t.Errorf("extents of nothing without SEEK_DATA = %v, %v", all, err)
	}
	r, w, err := os.Pipe()
	must(t, err)
	defer r.Close()
	defer w.Close()
	if err := dataExtents(r, 10, func(int64, int64) error { return errors.New("called") }); !errors.Is(err, syscall.ESPIPE) {
		t.Errorf("extents of a pipe = %v, want ESPIPE", err)
	}
}

func TestListXattrs(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	must(t, os.WriteFile(p, nil, 0o644))
	if got := listXattrs(filepath.Join(dir, "gone")); got != nil {
		t.Errorf("listXattrs of a missing file = %q", got)
	}
	if got := listXattrs(p); len(got) != 0 {
		t.Errorf("listXattrs of a bare file = %q", got)
	}
	setX(t, p, "user.agentos.x", "1")
	if got := listXattrs(p); fmt.Sprint(got) != "[user.agentos.x]" {
		t.Errorf("listXattrs = %q", got)
	}
}

func TestScanFailuresAndVanishing(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "a", "b"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "a", "f"), nil, 0o644))
	if got, err := Scan(filepath.Join(root, "gone")); err != nil || got == nil || len(got) != 0 {
		t.Errorf("Scan of a missing layer = %v, %v", got, err)
	}
	if _, err := Scan(filepath.Join(root, "a", "f")); pathOp(err) != "open" {
		t.Errorf("Scan of a file = %v, want the open error", err)
	}
	if got, err := Scan(root); err != nil || len(got) != 3 {
		t.Errorf("Scan = %v, %v", got, err)
	}
	if scanned(fs.ErrNotExist) != nil || scanned(syscall.ENOENT) != nil || scanned(ErrTooDeep) != ErrTooDeep || scanned(nil) != nil {
		t.Error("scanned keeps a vanished path's error or drops another")
	}
	if err := scanDir(-1, "", 0, map[string]Entry{}); err == nil {
		t.Error("scanDir of a bad handle gave no error")
	}
	for rel, n := range map[string]int{"a": 2, "a/b": 0, "gone": 0, "a/f": 0, "gone/x": 0} {
		got, err := scanBeneath(root, rel)
		if err != nil || got == nil || len(got) != n {
			t.Errorf("scanBeneath %s = %v, %v; want %d entries", rel, got, err, n)
		}
	}
	if _, err := scanBeneath(root, "../x"); !errors.Is(err, ErrUnsafe) {
		t.Errorf("scanBeneath of a .. path = %v", err)
	}
	if _, err := scanBeneath(root, "a/"+tooLong()); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Errorf("scanBeneath of a name too long = %v, want ENAMETOOLONG", err)
	}
	noLeak(t, "Scan", func() {
		Scan(root)
		Scan(filepath.Join(root, "a", "f"))
		scanBeneath(root, "a")
		scanBeneath(root, "a/f")
	})
}

// What an unprivileged broker cannot read is Scan's error, not a gap.
func TestScanReportsWhatItCannotRead(t *testing.T) {
	asUser(t)
	for _, c := range []struct {
		what string
		mode os.FileMode
		mk   func(dir string)
	}{
		{"a directory it may list but not search", 0o444, func(d string) { must(t, os.WriteFile(filepath.Join(d, "f"), nil, 0o644)) }},
		{"a directory it may not list", 0o111, func(string) {}},
		{"a file it may not read", 0o755, func(d string) { must(t, os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0)) }},
	} {
		root := t.TempDir()
		d := filepath.Join(root, "d")
		must(t, os.Mkdir(d, 0o755))
		c.mk(d)
		must(t, os.Chmod(d, c.mode))
		_, err := Scan(root)
		_, berr := scanBeneath(root, "d")
		os.Chmod(d, 0o755)
		if !errors.Is(err, syscall.EACCES) {
			t.Errorf("Scan of %s = %v, want EACCES", c.what, err)
		}
		if c.mode != 0o111 && !errors.Is(berr, syscall.EACCES) {
			t.Errorf("scanBeneath of %s = %v, want EACCES", c.what, berr)
		}
	}
}

func TestLookupThroughEachKindOfParent(t *testing.T) {
	low, up := t.TempDir(), t.TempDir()
	v := View{Lower: low, Upper: up}
	write(t, low, "d/x", "low")
	write(t, low, "w/x", "low")
	write(t, low, "f/x", "low")
	write(t, low, "o", "low")
	write(t, low, "k", "low")
	must(t, os.Mkdir(filepath.Join(up, "d"), 0o755))
	mkWhiteout(t, filepath.Join(up, "w"))
	write(t, up, "f", "file")
	write(t, up, "k", "up")
	mkWhiteout(t, filepath.Join(up, "o"))
	for rel, want := range map[string]string{"d/x": low, "w/x": "", "f/x": "", "o": "", "k": up, "gone": "", "d": up} {
		e, from, err := v.Lookup(rel)
		if err != nil || from != want || (want == "") != (e.Kind == Absent) {
			t.Errorf("Lookup %s = %v from %q, %v; want from %q", rel, e.Kind, from, err, want)
		}
	}
	if _, _, err := v.Lookup("../x"); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Lookup of a .. path = %v", err)
	}
	for _, rel := range []string{"f/" + tooLong() + "/x", "d/" + tooLong() + "/x", "d/" + tooLong()} {
		if _, _, err := v.Lookup(rel); err == nil && !strings.HasPrefix(rel, "f/") {
			t.Errorf("Lookup %s gave no error", rel)
		}
	}
	bad := View{Lower: filepath.Join(low, tooLong()), Upper: up}
	if _, _, err := bad.Lookup("d/x"); err == nil {
		t.Error("Lookup in a lower layer it cannot open gave no error")
	}
	if e, from, err := bad.Lookup("k"); err != nil || from != up || e.Kind != File {
		t.Errorf("Lookup of an upper file over a bad lower = %v, %q, %v", e.Kind, from, err)
	}
	badUp := View{Lower: low, Upper: filepath.Join(up, tooLong())}
	for _, rel := range []string{"k", "d/x"} {
		if _, _, err := badUp.Lookup(rel); !errors.Is(err, syscall.ENAMETOOLONG) {
			t.Errorf("Lookup of %s under an upper layer it cannot open = %v, want ENAMETOOLONG", rel, err)
		}
	}
}

func TestDiffSeesBeneathAWhiteoutAndFails(t *testing.T) {
	low := t.TempDir()
	write(t, low, "d/x", "1")
	write(t, low, "d/y", "2")
	write(t, low, "f", "3")
	a := View{Lower: low, Upper: t.TempDir()}
	b := View{Lower: low, Upper: t.TempDir()}
	mkWhiteout(t, filepath.Join(b.Upper, "d"))
	mkWhiteout(t, filepath.Join(b.Upper, "f"))
	write(t, b.Upper, "a", "new")
	ch, err := Diff(a, b)
	must(t, err)
	var got []string
	for _, c := range ch {
		got = append(got, c.Op()+" "+c.Path)
	}
	if want := "added a,removed d,removed d/x,removed d/y,removed f"; strings.Join(got, ",") != want {
		t.Errorf("Diff = %q, want %q", got, want)
	}
	only := View{Lower: low, Upper: t.TempDir()}
	write(t, only.Upper, "n", "new")
	bad := View{Lower: filepath.Join(low, tooLong()), Upper: t.TempDir()}
	for _, c := range [][2]View{{bad, only}, {only, bad}, {bad, b}} {
		if _, err := Diff(c[0], c[1]); err == nil {
			t.Error("Diff with a lower layer it cannot open gave no error")
		}
	}
	if _, err := Diff(View{Lower: low, Upper: filepath.Join(low, "f")}, a); err == nil {
		t.Error("Diff of an upper layer that is a file gave no error")
	}
}

func TestPutEachKindOverEachKind(t *testing.T) {
	low := t.TempDir()
	write(t, low, "lf", "image")
	write(t, low, "ld/x", "image")
	src := View{Lower: low, Upper: t.TempDir()}
	write(t, src.Upper, "f", "file")
	write(t, src.Upper, "p/q/r", "deep")
	must(t, os.Symlink("f", filepath.Join(src.Upper, "l")))
	must(t, os.Mkdir(filepath.Join(src.Upper, "d"), 0o711))
	setX(t, filepath.Join(src.Upper, "d"), "user.agentos.keep", "1")
	mkWhiteout(t, filepath.Join(src.Upper, "lf"))
	must(t, os.Mkdir(filepath.Join(src.Upper, "ld"), 0o755))
	setX(t, filepath.Join(src.Upper, "ld"), "user.agentos.keep", "2")

	dst := View{Lower: low, Upper: t.TempDir()}
	must(t, os.Mkdir(filepath.Join(dst.Upper, "f"), 0o755)) // a dir the file replaces
	write(t, dst.Upper, "f/inside", "x")
	write(t, dst.Upper, "d", "a file the dir replaces")
	must(t, os.Mkdir(filepath.Join(dst.Upper, "p"), 0o700)) // an existing parent keeps its mode
	write(t, dst.Upper, "gone", "dst only")
	mkWhiteout(t, filepath.Join(dst.Upper, "ld"))
	must(t, os.Mkdir(filepath.Join(dst.Upper, "ld2"), 0o755))
	setX(t, filepath.Join(dst.Upper, "ld2"), "user.agentos.drop", "1")

	for _, rel := range []string{"f", "p/q/r", "l", "d", "lf", "gone", "nowhere"} {
		if err := Put(dst, src, rel); err != nil {
			t.Fatalf("Put %s: %v", rel, err)
		}
	}
	want := map[string]string{"f": "file", "p/q/r": "deep", "l": "->f"}
	for rel, w := range want {
		e := stat(t, dst.Upper, rel)
		if got := map[Kind]string{File: "", Symlink: "->" + e.Target}[e.Kind]; e.Kind == File {
			b, _ := os.ReadFile(filepath.Join(dst.Upper, rel))
			got = string(b)
			if got != w {
				t.Errorf("%s = %q, want %q", rel, got, w)
			}
		} else if got != w {
			t.Errorf("%s = %v %q, want %q", rel, e.Kind, got, w)
		}
	}
	if e := stat(t, dst.Upper, "d"); e.Kind != Dir || e.Mode != 0o711 || e.Xattrs != "user.agentos.keep=31" {
		t.Errorf("d = %+v", e)
	}
	if e := stat(t, dst.Upper, "p"); e.Mode != 0o700 {
		t.Errorf("an existing parent was put again: %v", e.Mode)
	}
	if e := stat(t, dst.Upper, "lf"); e.Kind != Whiteout {
		t.Errorf("lf = %v, want a whiteout over the image's file", e.Kind)
	}
	if e := stat(t, dst.Upper, "gone"); e.Kind != Absent {
		t.Errorf("gone = %v, want removed with no whiteout (nothing below)", e.Kind)
	}
	if e := stat(t, dst.Upper, "nowhere"); e.Kind != Absent {
		t.Errorf("nowhere = %v", e.Kind)
	}

	// A directory onto a directory keeps what is inside and syncs xattrs.
	src2 := View{Lower: low, Upper: t.TempDir()}
	must(t, os.Mkdir(filepath.Join(src2.Upper, "ld2"), 0o750))
	setX(t, filepath.Join(src2.Upper, "ld2"), "user.agentos.keep", "3")
	write(t, dst.Upper, "ld2/kept", "x")
	must(t, Put(dst, src2, "ld2"))
	if e := stat(t, dst.Upper, "ld2"); e.Mode != 0o750 || e.Xattrs != "user.agentos.keep=33" {
		t.Errorf("ld2 = %+v", e)
	}
	if e := stat(t, dst.Upper, "ld2/kept"); e.Kind != File {
		t.Error("Put of a directory onto one dropped what was inside")
	}
	noLeak(t, "Put", func() {
		for _, rel := range []string{"f", "p/q/r", "l", "d", "lf", "gone", "ld2"} {
			Put(dst, src, rel)
		}
	})
}

// A directory put where the guest saw no directory but the image has
// something hides the image beneath it: the opaque marker, which only
// root may set (so unprivileged, Put fails rather than leak the image).
func TestPutHidesTheImageBeneathANewDirectory(t *testing.T) {
	low := t.TempDir()
	write(t, low, "x/old", "image")
	write(t, low, "y/old", "image")
	src := View{Lower: low, Upper: t.TempDir()}
	must(t, os.Mkdir(filepath.Join(src.Upper, "n"), 0o755))
	must(t, os.Mkdir(filepath.Join(src.Upper, "y"), 0o755))
	mkWhiteout(t, filepath.Join(src.Upper, "x"))
	dst := View{Lower: low, Upper: t.TempDir()}
	must(t, Put(dst, src, "n")) // nothing below: no marker
	must(t, Put(dst, src, "y")) // the guest saw the image's y: no marker
	mkWhiteout(t, filepath.Join(dst.Upper, "x"))
	src.Upper = t.TempDir()
	must(t, os.Mkdir(filepath.Join(src.Upper, "x"), 0o755))
	err := Put(dst, src, "x")
	if os.Geteuid() != 0 {
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("unprivileged Put of a directory over a hidden image dir = %v, want EPERM (the marker)", err)
		}
		return
	}
	must(t, err)
	if e := stat(t, dst.Upper, "x"); !e.Opaque {
		t.Error("no opaque marker over the image's x")
	}
	for _, rel := range []string{"n", "y"} {
		if e := stat(t, dst.Upper, rel); e.Opaque {
			t.Errorf("%s was marked opaque", rel)
		}
	}
}

func TestPutFailures(t *testing.T) {
	low := t.TempDir()
	write(t, low, "k", "image")
	src := View{Lower: low, Upper: t.TempDir()}
	write(t, src.Upper, "a/f", "x")
	write(t, src.Upper, "k", "x")
	dst := View{Lower: low, Upper: t.TempDir()}
	write(t, dst.Upper, "k", "dst")
	if err := Put(dst, src, "../x"); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Put of a .. path = %v", err)
	}
	badLow := View{Lower: filepath.Join(low, tooLong()), Upper: dst.Upper}
	if err := Put(badLow, src, "a/f"); err == nil {
		t.Error("Put into a view whose lower it cannot open gave no error")
	}
	if err := Put(badLow, src, "k"); err == nil {
		t.Error("Put over an upper file with a lower it cannot open gave no error")
	}
	if err := Put(src, badLow, "a/f"); err == nil {
		t.Error("Put from a view whose lower it cannot open gave no error")
	}
	if err := ensureParents(dst, src, "../x"); !errors.Is(err, ErrUnsafe) {
		t.Errorf("ensureParents of a .. path = %v", err)
	}
	write(t, src.Upper, "a/b/c", "x")
	if err := ensureParents(dst, src, "a/"+tooLong()+"/c"); err == nil {
		t.Error("ensureParents through a name too long gave no error")
	}
	// A destination parent that is a file the broker cannot replace.
	ro := View{Lower: low, Upper: t.TempDir()}
	must(t, os.Mkdir(filepath.Join(ro.Upper, "a"), 0o755))
	write(t, ro.Upper, "a/f", "old")
	if os.Geteuid() != 0 {
		must(t, os.Chmod(filepath.Join(ro.Upper, "a"), 0o555))
		defer os.Chmod(filepath.Join(ro.Upper, "a"), 0o755)
		if err := Put(ro, src, "a/f"); err == nil {
			t.Error("Put into a directory it may not write gave no error")
		}
		write(t, src.Upper, "a/n", "x")
		if err := Put(ro, src, "a/n"); err == nil {
			t.Error("Put of a new file into a directory it may not write gave no error")
		}
		must(t, os.Mkdir(filepath.Join(src.Upper, "a", "nd"), 0o755))
		if err := Put(ro, src, "a/nd"); pathOp(err) != "mkdirat" {
			t.Errorf("Put of a new dir into a directory it may not write = %v, want the mkdirat error", err)
		}
		must(t, os.Chmod(filepath.Join(ro.Upper, "a"), 0o755))
		must(t, os.Mkdir(filepath.Join(ro.Upper, "a", "nd"), 0)) // exists, unreadable
		if err := Put(ro, src, "a/nd"); !errors.Is(err, syscall.EACCES) {
			t.Errorf("Put onto a directory it may not open = %v, want EACCES", err)
		}
	}
}

// Owners come from the source: an unprivileged broker cannot give a
// root-owned directory or file of the host's to the destination, and
// says so; root does.
func TestPutAndCopyCarryTheOwner(t *testing.T) {
	src := View{Lower: "/", Upper: t.TempDir()}
	dst := View{Lower: t.TempDir(), Upper: t.TempDir()}
	for _, rel := range []string{"etc", "etc/passwd"} {
		err := Put(dst, src, rel)
		if os.Geteuid() != 0 {
			if !errors.Is(err, syscall.EPERM) {
				t.Errorf("unprivileged Put of root's %s = %v, want EPERM", rel, err)
			}
			continue
		}
		must(t, err)
		if e := stat(t, dst.Upper, rel); e.Uid != 0 {
			t.Errorf("%s owner %d", rel, e.Uid)
		}
	}
	etc := openDir(t, "/etc")
	ddir := openDir(t, t.TempDir())
	_, err := (&copier{}).copyAt(etc, "passwd", ddir, "p", "p")
	if os.Geteuid() != 0 {
		if !errors.Is(err, syscall.EPERM) {
			t.Errorf("unprivileged copy of root's file = %v, want EPERM", err)
		}
		return
	}
	must(t, err)
}

func TestUnixModeKeepsTheSpecialBits(t *testing.T) {
	for m, want := range map[fs.FileMode]uint32{
		0o755:                  0o755,
		fs.ModeSetuid | 0o4755: syscall.S_ISUID | 0o755,
		fs.ModeSetgid | 0o750:  syscall.S_ISGID | 0o750,
		fs.ModeSticky | 0o777:  syscall.S_ISVTX | 0o777,
		fs.ModeDir | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky: syscall.S_ISUID | syscall.S_ISGID | syscall.S_ISVTX,
	} {
		if got := unixMode(m); got != want {
			t.Errorf("unixMode(%v) = %o, want %o", m, got, want)
		}
	}
}

func TestCopyKeepsWhiteoutsLinksAndXattrs(t *testing.T) {
	src := t.TempDir()
	write(t, src, "b", "linked")
	must(t, os.Link(filepath.Join(src, "b"), filepath.Join(src, "a")))
	must(t, os.Mkdir(filepath.Join(src, "d"), 0o750))
	must(t, os.Link(filepath.Join(src, "b"), filepath.Join(src, "d", "c")))
	mkWhiteout(t, filepath.Join(src, "w"))
	setX(t, filepath.Join(src, "b"), "user.agentos.x", "1")
	must(t, os.Symlink("b", filepath.Join(src, "l")))
	dst := filepath.Join(t.TempDir(), "copy")
	must(t, Copy(src, dst))
	var ino uint64
	for _, rel := range []string{"a", "b", "d/c"} {
		fi, err := os.Lstat(filepath.Join(dst, rel))
		must(t, err)
		st := fi.Sys().(*syscall.Stat_t)
		if ino == 0 {
			ino = st.Ino
		}
		if st.Ino != ino || st.Nlink != 3 {
			t.Errorf("%s: inode %d, %d links; want one inode, 3 links", rel, st.Ino, st.Nlink)
		}
	}
	if e := stat(t, dst, "b"); e.Xattrs != "user.agentos.x=31" {
		t.Errorf("b xattrs %q", e.Xattrs)
	}
	if e := stat(t, dst, "w"); e.Kind != Whiteout {
		t.Errorf("w = %v", e.Kind)
	}
	if e := stat(t, dst, "l"); e.Target != "b" {
		t.Errorf("l = %+v", e)
	}
	if e := stat(t, dst, "d"); e.Mode != 0o750 {
		t.Errorf("d = %v", e.Mode)
	}
	noLeak(t, "Copy", func() {
		d := filepath.Join(t.TempDir(), "c")
		must(t, Copy(src, d))
	})
}

func TestCopyFailures(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	must(t, os.Mkdir(src, 0o755))
	write(t, root, "file", "x")
	if err := Copy(src, filepath.Join(root, "file")); err == nil {
		t.Error("Copy onto an existing path gave no error")
	}
	if err := Copy(filepath.Join(root, "gone", "src"), filepath.Join(root, "c1")); pathOp(err) != "open" {
		t.Errorf("Copy from under a missing dir = %v", err)
	}
	if err := Copy(src, filepath.Join(root, "gone", "c")); pathOp(err) != "open" {
		t.Errorf("Copy to under a missing dir = %v", err)
	}
	if err := Copy(filepath.Join(root, "file"), filepath.Join(root, "c2")); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Copy of a file = %v, want ErrUnsafe", err)
	}
	must(t, syscall.Mkfifo(filepath.Join(src, "p"), 0o600))
	if err := Copy(src, filepath.Join(root, "c3")); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Copy of a FIFO = %v, want ErrUnsafe", err)
	}
	os.Remove(filepath.Join(src, "p"))
	if err := (&copier{}).tree(-1, -1, "", 0); err == nil {
		t.Error("tree of a bad handle gave no error")
	}
	noLeak(t, "Copy failures", func() {
		Copy(filepath.Join(root, "file"), filepath.Join(root, "c4"))
		Copy(src, filepath.Join(root, "gone", "c"))
	})
}

// An unprivileged copy that cannot read what it copies says so.
func TestCopyReportsWhatItCannotRead(t *testing.T) {
	asUser(t)
	for _, c := range []struct {
		what string
		mk   func(src string)
	}{
		{"a directory it may not search", func(s string) {
			write(t, s, "d/f", "x")
			must(t, os.Chmod(filepath.Join(s, "d"), 0o444))
		}},
		{"a directory it may not list", func(s string) { must(t, os.Mkdir(filepath.Join(s, "d"), 0)) }},
		{"a directory it may not list, below", func(s string) {
			must(t, os.MkdirAll(filepath.Join(s, "e", "d"), 0o755))
			must(t, os.Chmod(filepath.Join(s, "e", "d"), 0))
		}},
		{"a file it may not read", func(s string) { must(t, os.WriteFile(filepath.Join(s, "f"), []byte("x"), 0)) }},
	} {
		root := t.TempDir()
		src := filepath.Join(root, "src")
		must(t, os.Mkdir(src, 0o755))
		c.mk(src)
		err := Copy(src, filepath.Join(root, "copy"))
		filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.IsDir() {
				os.Chmod(p, 0o755)
			}
			return nil
		})
		if !errors.Is(err, syscall.EACCES) {
			t.Errorf("Copy of %s = %v, want EACCES", c.what, err)
		}
		if strings.Contains(c.what, "may not list") && pathOp(err) != "openat" {
			t.Errorf("Copy of %s = %v, want the openat error", c.what, err)
		}
	}
	// The copy's own directory is made; a parent it may not write is not.
	root := t.TempDir()
	must(t, os.Mkdir(filepath.Join(root, "src"), 0o755))
	must(t, os.Mkdir(filepath.Join(root, "ro"), 0o555))
	defer os.Chmod(filepath.Join(root, "ro"), 0o755)
	if err := Copy(filepath.Join(root, "src"), filepath.Join(root, "ro", "c")); pathOp(err) != "mkdirat" {
		t.Errorf("Copy into a directory it may not write = %v, want the mkdirat error", err)
	}
}

func TestCopyAtRefusesWhatItWillNotMake(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	write(t, src, "f", "x")
	must(t, os.Mkdir(filepath.Join(src, "d"), 0o755))
	must(t, os.Symlink("f", filepath.Join(src, "l")))
	mkWhiteout(t, filepath.Join(src, "w"))
	for _, n := range []string{"f", "d", "l", "w"} {
		write(t, dst, n, "taken")
	}
	sfd, dfd := openDir(t, src), openDir(t, dst)
	c := &copier{}
	want := map[string]string{"f": "create", "d": "mkdirat", "w": "mknodat"}
	for _, n := range []string{"f", "d", "l", "w"} {
		_, err := c.copyAt(sfd, n, dfd, n, n)
		if op := want[n]; op != "" && pathOp(err) != op || op == "" && !errors.Is(err, syscall.EEXIST) {
			t.Errorf("copyAt of %s onto a taken name = %v", n, err)
		}
	}
	if _, err := c.copyAt(sfd, "gone", dfd, "g", "g"); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("copyAt of a missing name = %v, want ENOENT", err)
	}
	if _, err := c.copyAt(openDir(t, "/dev"), "null", dfd, "n", "n"); !errors.Is(err, ErrUnsafe) {
		t.Errorf("copyAt of a device = %v, want ErrUnsafe", err)
	}
	if _, err := copyFile("/proc/self/fd/-1", dfd, "x", 1); err == nil {
		t.Error("copyFile of a source it cannot open gave no error")
	}
	if f, err := copyFile(fdPath(sfd, "d"), dfd, "fromdir", 10); err == nil {
		f.Close()
		t.Error("copyFile read a directory as data")
	}
	noLeak(t, "copyAt", func() {
		for _, n := range []string{"f", "d", "l", "w", "gone"} {
			c.copyAt(sfd, n, dfd, n, n)
		}
		copyFile(fdPath(sfd, "d"), dfd, "fromdir", 10)
		os.Remove(filepath.Join(dst, "fromdir"))
	})
}

func TestWriteNewAllWritesEveryFileAndStopsAtAFailure(t *testing.T) {
	root := t.TempDir()
	files := map[string][]byte{"a": []byte("1"), "b/c": []byte("2"), "b/d/e": []byte("3")}
	must(t, WriteNewAll(root, files))
	for rel, want := range files {
		if b, err := os.ReadFile(filepath.Join(root, rel)); err != nil || string(b) != string(want) {
			t.Errorf("%s = %q, %v; want %q", rel, b, err, want)
		}
	}
	if err := WriteNewAll(root, map[string][]byte{"a": nil}); err == nil {
		t.Error("WriteNewAll replaced a file")
	}
	if err := WriteNewAll(root, map[string][]byte{"../x": nil}); !errors.Is(err, ErrUnsafe) {
		t.Errorf("WriteNewAll of a .. path = %v", err)
	}
}

// A lower directory a whiteout hides, which Diff may not list: its error.
func TestDiffReportsALowerItCannotList(t *testing.T) {
	asUser(t)
	low := t.TempDir()
	write(t, low, "d/x", "1")
	a := View{Lower: low, Upper: t.TempDir()}
	b := View{Lower: low, Upper: t.TempDir()}
	mkWhiteout(t, filepath.Join(b.Upper, "d"))
	must(t, os.Chmod(filepath.Join(low, "d"), 0o444))
	defer os.Chmod(filepath.Join(low, "d"), 0o755)
	if _, err := Diff(a, b); !errors.Is(err, syscall.EACCES) {
		t.Errorf("Diff over a lower dir it may not list = %v, want EACCES", err)
	}
}

func TestPutStopsAtEachFailure(t *testing.T) {
	low := t.TempDir()
	write(t, low, "x/old", "image")
	src := View{Lower: t.TempDir(), Upper: t.TempDir()}
	must(t, os.Mkdir(filepath.Join(src.Upper, "e"), 0o755))
	write(t, src.Upper, "x/f", "new")
	write(t, src.Upper, "f", "new")

	// Absent on both sides: nothing is made, not even a parent.
	dst := View{Lower: t.TempDir(), Upper: t.TempDir()}
	must(t, Put(dst, src, "e/y"))
	if e := stat(t, dst.Upper, "e"); e.Kind != Absent {
		t.Errorf("Put of an absent path made its parent: %v", e.Kind)
	}

	// A parent that cannot be put fully stops the put beneath it.
	dst = View{Lower: low, Upper: t.TempDir()}
	mkWhiteout(t, filepath.Join(dst.Upper, "x"))
	err := Put(dst, src, "x/f")
	if os.Geteuid() != 0 {
		if !errors.Is(err, syscall.EPERM) {
			t.Errorf("Put beneath a parent it cannot mark opaque = %v, want EPERM", err)
		}
		if e := stat(t, dst.Upper, "x/f"); e.Kind != Absent {
			t.Error("Put went on beneath a parent it could not put")
		}
	} else if must(t, err); !stat(t, dst.Upper, "x").Opaque {
		t.Error("no opaque marker on the put parent")
	}

	// No upper layer at all: refused, nothing made.
	gone := View{Lower: low, Upper: filepath.Join(t.TempDir(), "gone")}
	if err := Put(gone, src, "f"); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Put into a missing upper layer = %v, want ErrUnsafe", err)
	}

	// What it cannot remove is the error, not a create over it.
	if os.Geteuid() != 0 {
		dst = View{Lower: t.TempDir(), Upper: t.TempDir()}
		write(t, dst.Upper, "f/s/z", "old")
		must(t, os.Chmod(filepath.Join(dst.Upper, "f", "s"), 0o555))
		defer os.Chmod(filepath.Join(dst.Upper, "f", "s"), 0o755)
		if err := Put(dst, src, "f"); !errors.Is(err, syscall.EACCES) {
			t.Errorf("Put over a directory it cannot remove = %v, want EACCES", err)
		}
	}
}

// Putting an absent path whose parent the source hides: the parent's put
// (a whiteout) already removed it, and Put stops there.
func TestPutOfAPathItsParentsPutRemoved(t *testing.T) {
	low := t.TempDir()
	write(t, low, "x/old", "image")
	src := View{Lower: low, Upper: t.TempDir()}
	mkWhiteout(t, filepath.Join(src.Upper, "x"))
	dst := View{Lower: low, Upper: t.TempDir()}
	if err := Put(dst, src, "x/old"); err != nil {
		t.Fatalf("Put of a path its hidden parent removed: %v", err)
	}
	if e := stat(t, dst.Upper, "x"); e.Kind != Whiteout {
		t.Errorf("x = %v, want a whiteout", e.Kind)
	}
}

// A parent Lookup cannot read is an error, not an absent path (#6837
// Security): upper f is a file no one may open, over a lower f/x.
func TestLookupReportsAParentItCannotRead(t *testing.T) {
	asUser(t)
	v := View{Lower: t.TempDir(), Upper: t.TempDir()}
	write(t, v.Lower, "f/x", "image")
	write(t, v.Upper, "f", "")
	must(t, os.Chmod(filepath.Join(v.Upper, "f"), 0))
	if _, _, err := v.Lookup("f/x"); !errors.Is(err, syscall.EACCES) {
		t.Errorf("Lookup beneath an unreadable parent = %v, want EACCES", err)
	}
}

// Put of a path absent from src fails, and removes nothing, when it
// cannot read dst's parent (#6837 Security).
func TestPutReportsADestinationItCannotRead(t *testing.T) {
	asUser(t)
	src := View{Lower: t.TempDir(), Upper: t.TempDir()}
	dst := View{Lower: t.TempDir(), Upper: t.TempDir()}
	write(t, dst.Upper, "dir/x", "kept")
	d := filepath.Join(dst.Upper, "dir")
	must(t, os.Chmod(d, 0))
	defer os.Chmod(d, 0o755)
	if err := Put(dst, src, "dir/x"); !errors.Is(err, syscall.EACCES) {
		t.Errorf("Put into an unreadable destination = %v, want EACCES", err)
	}
	must(t, os.Chmod(d, 0o755))
	if _, err := os.Lstat(filepath.Join(d, "x")); err != nil {
		t.Errorf("dir/x after a failed Put: %v", err)
	}
}

// Copy holds no handle per hardlinked inode: an escapee's layer of many
// hardlinked files copies under a small handle limit (#6837 Security).
func TestCopyOfManyHardlinksFitsASmallHandleLimit(t *testing.T) {
	src := t.TempDir()
	for i := range 300 {
		f := filepath.Join(src, fmt.Sprint("f", i))
		write(t, src, fmt.Sprint("f", i), "x")
		must(t, os.Link(f, f+"l"))
	}
	var lim syscall.Rlimit
	must(t, syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim))
	tight := lim
	tight.Cur = uint64(openFDs(t) + 64)
	must(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &tight))
	t.Cleanup(func() { syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim) })
	dst := filepath.Join(t.TempDir(), "copy")
	err := Copy(src, dst)
	must(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim))
	if err != nil {
		t.Fatalf("Copy of 300 hardlinked pairs under a tight handle limit: %v", err)
	}
	var a, b syscall.Stat_t
	must(t, syscall.Lstat(filepath.Join(dst, "f299"), &a))
	must(t, syscall.Lstat(filepath.Join(dst, "f299l"), &b))
	if a.Ino != b.Ino {
		t.Error("f299 and f299l are not one inode in the copy")
	}
}

// A view's entry is never opaque: there is no layer below it (root sets
// the marker; #6837 L3).
func TestLookupClearsTheOpaqueMarker(t *testing.T) {
	needRoot(t)
	v := View{Lower: t.TempDir(), Upper: t.TempDir()}
	must(t, os.Mkdir(filepath.Join(v.Upper, "d"), 0o755))
	must(t, syscall.Setxattr(filepath.Join(v.Upper, "d"), opaqueXattr, []byte("y"), 0))
	e, _, err := v.Lookup("d")
	must(t, err)
	if e.Kind != Dir || e.Opaque {
		t.Errorf("Lookup(d) = %+v, want a directory that is not opaque", e)
	}
}

// Put decides whether dst is opaque; it never copies src's marker (root;
// #6837 L3).
func TestPutLeavesTheSourcesOpaqueMarker(t *testing.T) {
	needRoot(t)
	fork := View{Lower: t.TempDir(), Upper: t.TempDir()}
	dst := View{Lower: fork.Lower, Upper: t.TempDir()}
	for _, up := range []string{fork.Upper, dst.Upper} {
		must(t, os.Mkdir(filepath.Join(up, "etc"), 0o755))
	}
	must(t, syscall.Setxattr(filepath.Join(fork.Upper, "etc"), opaqueXattr, []byte("y"), 0))
	must(t, Put(dst, fork, "etc"))
	if e := stat(t, dst.Upper, "etc"); e.Opaque {
		t.Error("Put copied the source's opaque marker")
	}
}

// Diff lists its changes by path, whatever order the map gives them in.
func TestDiffListsChangesInPathOrder(t *testing.T) {
	low := t.TempDir()
	a := View{Lower: low, Upper: t.TempDir()}
	b := View{Lower: low, Upper: t.TempDir()}
	for i := range 32 {
		write(t, b.Upper, fmt.Sprintf("f%02d", i), "new")
	}
	out, err := Diff(a, b)
	must(t, err)
	if len(out) != 32 {
		t.Fatalf("Diff found %d changes, want 32", len(out))
	}
	for i, c := range out {
		if want := fmt.Sprintf("f%02d", i); c.Path != want {
			t.Fatalf("change %d is %s, want %s", i, c.Path, want)
		}
	}
}
