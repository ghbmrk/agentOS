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
// with perm, so the owning group keeps exactly mode's group bits. Like
// os.Chmod it follows a link: callers grant paths they just made, in
// directories no other uid writes. In a user namespace that does not map
// UID no machine can run as it, so Chmod sets the mode alone.
func Chmod(path string, mode os.FileMode, perm uint16) error {
	err := syscall.Setxattr(path, "system.posix_acl_access", ACL(mode, perm), 0)
	if err == syscall.EINVAL {
		// The ACL is valid by construction: the kernel refuses only UID,
		// which this namespace does not map (posix_acl_from_xattr).
		return os.Chmod(path, mode)
	}
	return err
}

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
