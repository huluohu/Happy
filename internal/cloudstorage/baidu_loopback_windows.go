package cloudstorage

import (
	"errors"

	"golang.org/x/sys/windows"
)

func baiduLoopbackFamilyUnavailable(err error) bool {
	return errors.Is(err, windows.WSAEAFNOSUPPORT) || errors.Is(err, windows.WSAEPROTONOSUPPORT) ||
		errors.Is(err, windows.WSAEADDRNOTAVAIL)
}
