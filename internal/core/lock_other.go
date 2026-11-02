//go:build !darwin && !linux && !freebsd && !windows

package core

import "os"

// Fail closed until the target OS has a verified exclusive state-store adapter.
func lockState(path string) (*os.File, error) { return nil, fail("platform_lock_unverified") }
