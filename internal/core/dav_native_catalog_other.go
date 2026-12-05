//go:build !linux

package core

import (
	"errors"
	"os"
)

func lockNativeDAVCatalog(_ *os.Root) (*os.File, error) {
	return nil, errors.New("dav_catalog_native_unsupported")
}
