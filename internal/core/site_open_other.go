//go:build !linux && !darwin

package core

import "os"

func siteOpen(root *os.Root, name string) (*os.File, error) {
	return nil, fail("site_platform_unavailable")
}
