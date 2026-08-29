//go:build !linux || !arm

package main

import (
	"errors"
	"os"
)

func blockDeviceSize(_ *os.File) (uint64, error) {
	return 0, errors.New("BLKGETSIZE64 is only available in the Linux recovery build")
}
