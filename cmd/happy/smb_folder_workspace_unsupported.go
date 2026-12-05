//go:build !linux

package main

import (
	"errors"
	filesystem "github.com/go-filesystems/interface"
)

func openSMBManagedFolder(string) (filesystem.Filesystem, error) {
	return nil, errors.New("smb_managed_folder_requires_linux")
}
