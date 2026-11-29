// Package machineuid is the host uid every machine's runtime runs as, and
// the one way a broker-side process lets it reach a path (#6827, #6835).
//
// Rootless machines (#6827 design §2.1) run runsc, its gofer and its
// sandbox in a user namespace whose uid and gid 0 map to UID, with no
// capability outside it. The gofer connects to a machine's service socket
// (--host-uds=open) as UID, so each service directory and socket names UID
// in a POSIX access ACL: UID gains exactly the permission granted, and the
// owner, group and other bits stay as the caller sets them, so no other
// uid or group gains anything.
package machineuid

import (
	"encoding/binary"
	"os"
	"strconv"
	"syscall"
)

// UID is the host uid, and gid, that uid 0 of every machine's user
// namespace maps to (#6827 design §2.1): inside systemd's container range
// (0x80000..0x6fffffff), clear of DynamicUser and the foreign range. All
// machines share it, as they share root today.
const UID = 0x20000000

// What Chmod grants UID.
const (
	Traverse = 1 // a directory on the way: no listing
	Read     = 5 // a directory the machine mounts: list and traverse
	Connect  = 2 // a socket: connect(2) needs write, nothing else
)

// ACL tags and the header version (linux/posix_acl_xattr.h).
const (
	version  = 2
	userObj  = 0x01
	user     = 0x02
	groupObj = 0x04
	mask     = 0x10
	other    = 0x20
	noID     = 0xffffffff
)

// Chmod sets path's mode bits to mode and grants UID perm on it, in one
// access ACL that replaces any path had. The ACL's mask is the group bits
// with perm, so the owning group keeps exactly mode's group bits. Chmod
// follows no link at path: it holds path's own inode and sets both through
// that handle, and the kernel refuses an ACL and a mode on a link. In a
// user namespace that does not map UID no machine can run as it, so Chmod
// sets the mode alone.
func Chmod(path string, mode os.FileMode, perm uint16) error {
	fd, err := syscall.Open(path, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer syscall.Close(fd)
	inode := "/proc/self/fd/" + strconv.Itoa(fd)
	err = setxattr(inode, "system.posix_acl_access", ACL(mode, perm), 0)
	if err == syscall.EINVAL {
		// The ACL is valid by construction: the kernel refuses only UID,
		// which this namespace does not map (posix_acl_from_xattr).
		err = syscall.Chmod(inode, uint32(mode.Perm()))
	}
	if err != nil {
		return &os.PathError{Op: "chmod", Path: path, Err: err}
	}
	return nil
}

// setxattr is syscall.Setxattr; a test refuses the ACL as a namespace that
// does not map UID does.
var setxattr = syscall.Setxattr

// oPath is O_PATH, which syscall does not name: a handle to the inode
// alone, which a socket and a directory both give (open(2)).
const oPath = 0x200000

// ACL is the access ACL Chmod sets, as the xattr holds it.
func ACL(mode os.FileMode, perm uint16) []byte {
	m := uint16(mode.Perm())
	g := m >> 3 & 7
	b := binary.LittleEndian.AppendUint32(nil, version)
	for _, e := range [][3]uint32{
		{userObj, uint32(m >> 6), noID},
		{user, uint32(perm), UID},
		{groupObj, uint32(g), noID},
		{mask, uint32(g | perm), noID},
		{other, uint32(m & 7), noID},
	} {
		b = binary.LittleEndian.AppendUint16(b, uint16(e[0]))
		b = binary.LittleEndian.AppendUint16(b, uint16(e[1]))
		b = binary.LittleEndian.AppendUint32(b, e[2])
	}
	return b
}
