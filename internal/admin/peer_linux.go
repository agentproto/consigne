//go:build linux

package admin

import (
	"net"
	"syscall"
)

// peerCred: UID and PID of the process at the other end of a Unix socket (SO_PEERCRED), or ok=false.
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
		cr, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err == nil {
			uid, pid, ok = int(cr.Uid), int(cr.Pid), true
		}
	})
	return
}
