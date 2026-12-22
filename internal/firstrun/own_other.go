//go:build !unix

package firstrun

import "os"

// own cannot assign a service account on this platform.
func own(string, int, int, os.FileMode) error { return errInitPathsInvalid }
