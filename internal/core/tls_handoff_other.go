//go:build !linux

package core

import "context"

func ServeTLSHandoff(context.Context, string) error { return fail("tls_handoff_native_linux_required") }
func ClientTLSHandoff(context.Context, string, string, bool) (string, string, error) {
	return "", "", fail("tls_handoff_native_linux_required")
}
