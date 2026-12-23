//go:build darwin

package admin

import (
	"net"
	"syscall"
	"unsafe"
)

const (
	solLocal      = 0 // SOL_LOCAL
	localPeerCred = 1 // LOCAL_PEERCRED : struct xucred
	localPeerPID  = 2 // LOCAL_PEERPID
	xucredVersion = 0
)

type xucred struct {
	Version uint32
	UID     uint32
	NGroups int16
	_       [2]byte
	Groups  [16]uint32
}

func getsockopt(fd, level, name int, p unsafe.Pointer, n *uint32) error {
	_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), uintptr(name), uintptr(p), uintptr(unsafe.Pointer(n)), 0)
	if e != 0 {
		return e
	}
	return nil
}

// peerCred: UID and PID of the process at the other end of a Unix socket (LOCAL_PEERCRED), or ok=false.
func peerCred(c net.Conn) (uid, pid int, ok bool) {
	uc, isUnix := c.(*net.UnixConn)
	if !isUnix {
		return 0, 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	raw.Control(func(fd uintptr) {
		var x xucred
		n := uint32(unsafe.Sizeof(x))
		if getsockopt(int(fd), solLocal, localPeerCred, unsafe.Pointer(&x), &n) != nil {
			return
		}
		if x.Version != xucredVersion {
			return // unknown struct layout: fail closed
		}
		uid, ok = int(x.UID), true
		var p int32
		pn := uint32(4)
		if getsockopt(int(fd), solLocal, localPeerPID, unsafe.Pointer(&p), &pn) == nil {
			pid = int(p)
		}
	})
	return
}
