//go:build linux

package main

import (
	"syscall"
	"unsafe"
)

func maskProcessImpl() {
	name := []byte("kworker/u2:1\x00")
	syscall.RawSyscall6(syscall.SYS_PRCTL, 15, uintptr(unsafe.Pointer(&name[0])), 0, 0, 0, 0)
}
