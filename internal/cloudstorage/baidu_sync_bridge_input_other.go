//go:build !linux

package cloudstorage

import "io"

// The actual container CLI is Linux-only. Keep the in-memory bridge tests
// and shared framing buildable on the native supported platforms.
func cancellableBaiduBridgeInput(input io.ReadCloser) (io.ReadCloser, error) {
	return input, nil
}
