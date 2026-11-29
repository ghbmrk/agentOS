package overlay_test

// REQ: REV-1, REV-4
//
// Security on #6837 (its probe, kept as a test): an escapee that owns a
// destination upper renames its own file over the name Put just created,
// before Put sets owner and mode. They must land on the file Put made.

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ghbmrk/agentos/broker/vm/overlay"
)

const renamePy = `
import os, sys
d, uid = sys.argv[1], int(sys.argv[2])
os.setgid(uid); os.setuid(uid)
t, f = os.path.join(d, ".evil"), os.path.join(d, "f")
with open(t, "wb") as w: w.write(b"evil")
os.chmod(t, 0o644)
while True:
    try:
        st = os.lstat(f)
    except OSError:
        continue
    if st.st_uid == 0 and (st.st_mode & 0o7777) == 0o600:
        try:
            os.rename(t, f)
        except OSError:
            pass
        with open(t, "wb") as w: w.write(b"evil")
        os.chmod(t, 0o644)
`

// A machine-owned dst upper: the escapee renames its own file over the
// name Put just created, before Put's by-name chown/chmod land.
func TestZZSecPutMetadataLandsOnARenamedFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the escapee runs as another uid, which only root can set")
	}
	lower := t.TempDir()
	src := overlay.View{Lower: lower, Upper: t.TempDir()}
	sf := filepath.Join(src.Upper, "f")
	os.WriteFile(sf, []byte("root binary"), 0o755)
	os.Chown(sf, 0, 0)
	syscall.Chmod(sf, 0o4755)
	dst := overlay.View{Lower: lower, Upper: t.TempDir()}
	os.Chmod(filepath.Dir(dst.Upper), 0o755)
	os.Chown(dst.Upper, 4321, 4321)
	cmd := exec.Command("python3", "-I", "-c", renamePy, dst.Upper, "4321")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	df := filepath.Join(dst.Upper, "f")
	evil, chowned := 0, 0
	defer func() { t.Logf("evil=%d chowned-or-chmodded=%d", evil, chowned) }()
	for i := 0; i < 20000; i++ {
		overlay.Put(dst, src, "f")
		b, err := os.ReadFile(df)
		var st syscall.Stat_t
		if err == nil && string(b) == "evil" && syscall.Lstat(df, &st) == nil {
			evil++
			if st.Uid != 4321 || st.Mode&0o7777 != 0o644 {
				chowned++
				if chowned < 4 {
					t.Logf("evil file uid=%d gid=%d mode=%o", st.Uid, st.Gid, st.Mode)
				}
			}
		}
		if err == nil && syscall.Lstat(df, &st) == nil && string(b) == "evil" && st.Uid == 0 && st.Mode&syscall.S_ISUID != 0 {
			t.Fatalf("round %d: escapee-written file is now uid 0 mode %o", i, st.Mode)
		}
	}
	t.Log("not hit")
}
