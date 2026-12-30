//go:build windows
// +build windows

package config

import (
	"os"

	"golang.org/x/sys/windows"
)

// Windows byte-range locks block reads/writes to the locked region from other
// handles. Locking a sentinel byte far beyond EOF still serializes our own
// readers/writers while leaving normal file content readable by unlocked
// readers (matching advisory flock semantics on Unix).
const (
	lockOffsetHigh = 0x7fffffff
	lockOffsetLow  = 0
)

func lockFile(f *os.File) error {
	h := windows.Handle(f.Fd())
	var ol windows.Overlapped
	ol.Offset = lockOffsetLow
	ol.OffsetHigh = lockOffsetHigh

	return windows.LockFileEx(
		h,
		windows.LOCKFILE_EXCLUSIVE_LOCK,
		0,
		1,
		0,
		&ol,
	)
}

func unlockFile(f *os.File) error {
	h := windows.Handle(f.Fd())
	var ol windows.Overlapped
	ol.Offset = lockOffsetLow
	ol.OffsetHigh = lockOffsetHigh

	return windows.UnlockFileEx(
		h,
		0,
		1,
		0,
		&ol,
	)
}
