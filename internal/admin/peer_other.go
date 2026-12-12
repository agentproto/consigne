//go:build !linux && !darwin

package admin

import "net"

func peerCred(c net.Conn) (uid, pid int, ok bool) { return 0, 0, false }
