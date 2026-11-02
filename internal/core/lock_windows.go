//go:build windows

package core

import (
	"os"
	"syscall"
)

// A zero-sharing CreateFile handle excludes other readers/writers/deleters until
// closed and is released by the OS on process death. No administrator rights.
func lockState(path string) (*os.File, error) {
	name, e := syscall.UTF16PtrFromString(path + ".lock")
	if e != nil {
		return nil, e
	}
	h, e := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		if e == syscall.Errno(32) {
			return nil, fail("state_locked")
		}
		return nil, e
	}
	return os.NewFile(uintptr(h), path+".lock"), nil
}
