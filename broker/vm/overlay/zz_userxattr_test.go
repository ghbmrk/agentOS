package overlay_test

// REQ: IMG-machines-rootless
//
// A machine's root is mounted in the machine's user namespace (#6827
// design §2.4), where overlayfs keeps its own xattrs as user.overlay.*
// (the mount's userxattr). Scan and the mount options must agree on that
// namespace; these checks need no root, so mutgate runs them.

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ghbmrk/agentos/broker/vm/overlay"
)

// An upper directory marked opaque under user.overlay.* is opaque to Scan
// and hides the lower layer from a View; a marker under trusted.* (which a
// userxattr mount ignores) is not the layer's.
func TestTheOpaqueMarkerIsAUserXattr(t *testing.T) {
	upper, lower := t.TempDir(), t.TempDir()
	for _, d := range []string{filepath.Join(upper, "srv"), filepath.Join(lower, "srv")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(lower, "srv/x"), []byte("base"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setxattr(filepath.Join(upper, "srv"), "user.overlay.opaque", []byte("y"), 0); err != nil {
		t.Skipf("user xattrs not supported here: %v", err)
	}
	e, err := overlay.Stat(upper, "srv")
	if err != nil {
		t.Fatal(err)
	}
	if !e.Opaque {
		t.Fatal("user.overlay.opaque is not read as the opaque marker")
	}
	if e.Xattrs != "" {
		t.Fatalf("overlayfs's own marker counted as a guest xattr: %q", e.Xattrs)
	}
	got, _, err := overlay.View{Lower: lower, Upper: upper}.Lookup("srv/x")
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != overlay.Absent {
		t.Fatalf("the lower srv/x shows through an opaque upper srv: %+v", got)
	}

	// A guest-set user xattr is the guest's, and counts.
	if err := syscall.Setxattr(filepath.Join(upper, "srv"), "user.guest", []byte("1"), 0); err != nil {
		t.Fatal(err)
	}
	if e, _ := overlay.Stat(upper, "srv"); !strings.HasPrefix(e.Xattrs, "user.guest=") {
		t.Fatalf("guest xattrs %q, want user.guest only", e.Xattrs)
	}
}

// The mount reads overlayfs's xattrs from user.overlay.* and follows no
// redirect (redirect_dir=off would still follow one, and userxattr refuses
// it), with metacopy and the index off.
func TestMountOptionsUseUserXattrsAndFollowNothing(t *testing.T) {
	opts := strings.Split(overlay.MountOptions("/l", "/u", "/w"), ",")
	want := []string{"lowerdir=/l", "upperdir=/u", "workdir=/w", "redirect_dir=nofollow", "metacopy=off", "index=off", "userxattr"}
	if strings.Join(opts, ",") != strings.Join(want, ",") {
		t.Fatalf("MountOptions = %v, want %v", opts, want)
	}
}
