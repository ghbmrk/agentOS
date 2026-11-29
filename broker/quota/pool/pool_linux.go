package pool

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	prjQuota  = 2
	qGetInfo  = 0x800005
	qGetQuota = 0x800007
	qSetQuota = 0x800008

	qifBLimits  = 1
	qifILimits  = 4
	dqBlockSize = 1024 // if_dqblk block limits are in 1 KiB units
)

type dqblk struct {
	Bhardlimit uint64
	Bsoftlimit uint64
	Curspace   uint64
	Ihardlimit uint64
	Isoftlimit uint64
	Curinodes  uint64
	Btime      uint64
	Itime      uint64
	Valid      uint32
	_          uint32
}

type dqinfo struct {
	Bgrace uint64
	Igrace uint64
	Flags  uint32
	Valid  uint32
}

func qcmd(cmd int) uintptr { return uintptr(cmd<<8 | prjQuota) }

func quotactl(f *os.File, cmd int, id uint32, addr unsafe.Pointer) error {
	_, _, e := unix.Syscall6(unix.SYS_QUOTACTL_FD, f.Fd(), qcmd(cmd), uintptr(id), uintptr(addr), 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

func getInfo(f *os.File) error {
	var i dqinfo
	return quotactl(f, qGetInfo, 0, unsafe.Pointer(&i))
}

func setLimits(f *os.File, id uint32, bytes, inodes int64) error {
	d := dqblk{Valid: qifBLimits | qifILimits}
	if bytes > 0 {
		d.Bhardlimit = uint64((bytes + dqBlockSize - 1) / dqBlockSize)
	}
	if inodes > 0 {
		d.Ihardlimit = uint64(inodes)
	}
	return quotactl(f, qSetQuota, id, unsafe.Pointer(&d))
}

// hasLimits reports whether project id has exactly the hard limits bytes
// and inodes and no soft limits (statfs reads a soft limit first). XFS
// reports a project it holds no record of as ENOENT: it has none.
func hasLimits(f *os.File, id uint32, bytes, inodes int64) (bool, error) {
	var d dqblk
	if err := quotactl(f, qGetQuota, id, unsafe.Pointer(&d)); errors.Is(err, unix.ENOENT) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return d.Bhardlimit == uint64(bytes/dqBlockSize) && d.Ihardlimit == uint64(inodes) &&
		d.Bsoftlimit == 0 && d.Isoftlimit == 0, nil
}
