//go:build linux && arm

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// Linux ARM32 encodes sizeof(size_t)==4 in this ioctl number even though the
// kernel writes an unsigned 64-bit byte count to the supplied address.
const blkGetSize64 = 0x80041272

func blockDeviceSize(file *os.File) (uint64, error) {
	var size uint64
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(), blkGetSize64, uintptr(unsafe.Pointer(&size)))
	if errno != 0 {
		return 0, errno
	}
	return size, nil
}
