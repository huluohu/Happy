//go:build !linux && (!darwin || ios)

package core

import "testing"

func capacityFixtureExpectation(t *testing.T, _ string) (string, string) {
	t.Helper()
	return "unsupported", "platform_unsupported"
}
