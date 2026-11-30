package recovery

// REQ: IMG-machines-rootless

import "testing"

// Machine layers keep the opaque marker as user.overlay.opaque, as their
// userxattr mounts read it (#6827), while a backup's PAX record keeps the
// name every earlier backup carries, so old backups restore the same.
func TestTheOpaqueMarkerIsAUserXattrUnderItsOldBackupName(t *testing.T) {
	if opaqueXattr != "user.overlay.opaque" {
		t.Fatalf("layers carry %q, which a userxattr mount ignores", opaqueXattr)
	}
	if opaqueRecord != "SCHILY.xattr.trusted.overlay.opaque" {
		t.Fatalf("backups name the marker %q; earlier backups name it trusted.overlay.opaque", opaqueRecord)
	}
}
