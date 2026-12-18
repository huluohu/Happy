//go:build !windows

package cloudstorage

import (
	"errors"
	"syscall"
)

func baiduLoopbackFamilyUnavailable(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
}
