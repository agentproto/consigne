package main

import (
	"syscall"
	"unsafe"
)

const (
	browserTerminalGet   = syscall.TCGETS
	browserTerminalFlush = syscall.TCSETS + 2 // TCSETSF
)

func browserTerminalMode(fd int, request uintptr, mode *syscall.Termios) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(mode)))
	if errno != 0 {
		return errno
	}
	return nil
}
